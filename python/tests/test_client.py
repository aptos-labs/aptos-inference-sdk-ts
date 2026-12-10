from __future__ import annotations

import json
from typing import Any

import anyio
import httpcore
import httpx
import openai
import pytest

from aptos_inference_hermes import _client
from aptos_inference_hermes._client import (
    HERMES_TIMEOUT,
    AttestedAsyncOpenAI,
    AttestedOpenAI,
    _naming_the_check,
    async_client_from,
    build_client,
    create_client,
    list_models,
    session_for,
)
from aptos_inference_hermes._errors import (
    ConfigError,
    PinMismatchError,
    ReleaseNotPinnedError,
    check_failure,
)
from aptos_inference_hermes._session import RouterSession
from aptos_inference_hermes._transport import AsyncPinnedTransport, PinnedTransport
from aptos_inference_hermes.verifier._error import VerificationError
from tests.fake_router import DIGEST, FakeRouter, FakeVerifier, Pki

MESSAGES = [{"role": "user", "content": "ping"}]


def make(session: RouterSession, **kwargs: object) -> AttestedOpenAI:
    return build_client(session, api_key="test-key", cache_secret="s3cret", **kwargs)


def test_chat_completion_goes_through_the_pinned_transport(
    fake_router: FakeRouter, session: RouterSession, verifier: FakeVerifier
) -> None:
    client = make(session)
    completion = client.chat.completions.create(model="glm-5.3", messages=MESSAGES)
    assert completion.choices[0].message.content == "pong"
    [request] = fake_router.api_requests()
    assert request.path == "/v1/chat/completions"
    assert request.headers["authorization"] == "Bearer test-key"
    assert json.loads(request.body)["user_cache_secret"] == "s3cret"
    assert len(verifier.calls) == 1


def test_streaming_chat_completion(fake_router: FakeRouter, session: RouterSession) -> None:
    client = make(session)
    stream = client.chat.completions.create(model="glm-5.3", messages=MESSAGES, stream=True)
    text = "".join(chunk.choices[0].delta.content or "" for chunk in stream)
    assert text == "pong"


def test_router_errors_reach_the_caller(fake_router: FakeRouter, session: RouterSession) -> None:
    def unauthorized(router: FakeRouter, request: object) -> tuple[int, dict[str, str], bytes]:
        return 401, {"content-type": "application/json"}, b'{"error":{"message":"bad key"}}'

    fake_router.routes[("POST", "/v1/chat/completions")] = unauthorized
    client = make(session)
    with pytest.raises(openai.AuthenticationError):
        client.chat.completions.create(model="glm-5.3", messages=MESSAGES)
    assert len(fake_router.api_requests()) == 1


def test_verification_failure_stops_the_request(
    fake_router: FakeRouter, session: RouterSession, verifier: FakeVerifier
) -> None:
    verifier.error = ValueError("bad quote")
    client = make(session)
    # openai 2.x, which Hermes pins, wraps the error in APIConnectionError. openai 3.x does not.
    with pytest.raises((openai.APIConnectionError, ValueError)) as caught:
        client.chat.completions.create(model="glm-5.3", messages=MESSAGES)
    error = caught.value
    cause = error.__cause__ if isinstance(error, openai.APIConnectionError) else error
    assert isinstance(cause, ValueError)
    assert str(cause) == "bad quote"
    assert fake_router.api_requests() == []


def _failed_check(error: BaseException, failure: type[Exception], text: str) -> None:
    """`error` is the failure itself (openai 3.x), or a connection error that names it (2.x)."""
    assert check_failure(error).__class__ is failure
    if isinstance(error, openai.APIConnectionError):
        assert str(error) == f"{failure.__name__}: {text}"
        assert isinstance(error.__cause__, failure)
    else:
        assert str(error) == text


def test_a_failed_verification_names_itself(
    fake_router: FakeRouter, session: RouterSession, verifier: FakeVerifier
) -> None:
    verifier.error = VerificationError("dcap", "bad quote")
    with pytest.raises((openai.APIConnectionError, VerificationError)) as caught:
        make(session).chat.completions.create(model="glm-5.3", messages=MESSAGES)
    _failed_check(caught.value, VerificationError, "bad quote")
    assert fake_router.api_requests() == []


def test_an_unpinned_release_names_itself(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier
) -> None:
    router = fake_router.config(release_digests=("cd" * 32,))
    session = RouterSession(router, context_factory=pki.client_context, verify=verifier)
    with pytest.raises((openai.APIConnectionError, ReleaseNotPinnedError)) as caught:
        make(session).chat.completions.create(model="glm-5.3", messages=MESSAGES, stream=True)
    _failed_check(
        caught.value, ReleaseNotPinnedError, f"attested release digest {DIGEST} is not pinned"
    )
    assert fake_router.api_requests() == []


def test_the_async_client_names_a_failed_check(
    fake_router: FakeRouter, session: RouterSession, verifier: FakeVerifier
) -> None:
    verifier.error = VerificationError("policy", "wrong repository")
    async_client = async_client_from(make(session))

    async def run() -> None:
        await async_client.chat.completions.create(model="glm-5.3", messages=MESSAGES)

    with pytest.raises((openai.APIConnectionError, VerificationError)) as caught:
        anyio.run(run)
    _failed_check(caught.value, VerificationError, "wrong repository")
    assert fake_router.api_requests() == []


def test_an_inference_network_failure_keeps_the_openai_error(
    fake_router: FakeRouter, session: RouterSession
) -> None:
    session.current()
    fake_router.close()
    with pytest.raises((openai.APIConnectionError, httpx.ConnectError)) as caught:
        make(session).chat.completions.create(model="glm-5.3", messages=MESSAGES)
    assert check_failure(caught.value) is None
    if isinstance(caught.value, openai.APIConnectionError):
        assert str(caught.value) == "Connection error."


def test_naming_only_changes_a_connection_error_from_a_check() -> None:
    request = httpx.Request("POST", "https://router.test/v1/chat/completions")

    def raised(error: openai.APIConnectionError, cause: BaseException) -> openai.APIConnectionError:
        error.__cause__ = cause
        return error

    named = _naming_the_check(
        raised(openai.APIConnectionError(request=request), PinMismatchError("key changed"))
    )
    assert named is not None
    assert type(named) is openai.APIConnectionError
    assert str(named) == "PinMismatchError: key changed"
    assert named.request is request
    unrelated = raised(openai.APIConnectionError(request=request), httpx.ConnectError("refused"))
    assert _naming_the_check(unrelated) is None
    timeout = raised(openai.APITimeoutError(request=request), PinMismatchError("key changed"))
    assert _naming_the_check(timeout) is None


def _limits(timeout: Any) -> tuple[float | None, ...]:
    """openai 3.x keeps the timeout in its own class, so compare the limits."""
    return (timeout.connect, timeout.read, timeout.write, timeout.pool)


def test_settings_from_hermes(session: RouterSession) -> None:
    client = make(session)
    assert client.max_retries == 0
    assert _limits(client.timeout) == _limits(HERMES_TIMEOUT)
    assert str(client.base_url) == session.router.base_url + "/"
    tuned = make(
        session,
        timeout=42.0,
        max_retries=2,
        default_headers={"x-hermes": "1"},
        default_query={"q": "1"},
        command="ignored",
        ssl_verify=False,
    )
    assert tuned.max_retries == 2
    assert tuned.timeout == 42.0
    assert tuned._custom_headers == {"x-hermes": "1"}
    assert tuned._custom_query == {"q": "1"}


def test_forwards_headers_and_query(fake_router: FakeRouter, session: RouterSession) -> None:
    client = make(session, default_headers={"x-hermes": "1"}, default_query={"q": "1"})
    client.chat.completions.create(model="glm-5.3", messages=MESSAGES)
    [request] = fake_router.api_requests()
    assert request.headers["x-hermes"] == "1"
    assert request.query == {"q": ["1"]}


def test_refuses_an_empty_key(session: RouterSession) -> None:
    with pytest.raises(ConfigError, match="APTOS_INFERENCE_API_KEY"):
        build_client(session, api_key="", cache_secret="")


def test_does_not_send_openai_settings_from_the_environment(
    fake_router: FakeRouter, session: RouterSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
    monkeypatch.setenv("OPENAI_ADMIN_KEY", "openai-admin-key")
    monkeypatch.setenv("OPENAI_ORG_ID", "org-123")
    monkeypatch.setenv("OPENAI_PROJECT_ID", "proj-123")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
    client = make(session)
    client.chat.completions.create(model="glm-5.3", messages=MESSAGES)
    copy = client.with_options(timeout=5.0)
    copy.chat.completions.create(model="glm-5.3", messages=MESSAGES)
    for request in fake_router.api_requests():
        assert request.headers["authorization"] == "Bearer test-key"
        assert "openai-organization" not in request.headers
        assert "openai-project" not in request.headers
        assert "openai-key" not in json.dumps(request.headers)
    assert client.admin_api_key == ""


def test_with_options_keeps_the_pinned_transport(session: RouterSession) -> None:
    client = make(session)
    copy = client.with_options(timeout=5.0, max_retries=1)
    assert isinstance(copy, AttestedOpenAI)
    assert copy._client is client._client
    assert copy.timeout == 5.0
    assert copy.api_key == "test-key"


def test_refuses_an_http_client_without_the_pin(session: RouterSession) -> None:
    with pytest.raises(TypeError, match="PinnedTransport"):
        AttestedOpenAI(api_key="k", http_client=httpx.Client())
    with pytest.raises(TypeError, match="PinnedTransport"):
        AttestedOpenAI(api_key="k")
    mounted = httpx.Client(
        transport=PinnedTransport(session, ""),
        mounts={"https://other.example": httpx.HTTPTransport()},
    )
    with pytest.raises(TypeError, match="PinnedTransport"):
        AttestedOpenAI(api_key="k", http_client=mounted)
    with pytest.raises(TypeError, match="AsyncPinnedTransport"):
        AttestedAsyncOpenAI(api_key="k", http_client=httpx.AsyncClient())


def test_hermes_flags(session: RouterSession) -> None:
    client = make(session)
    assert AttestedOpenAI.HERMES_SKIP_TRANSPORT_WRAP is True
    assert AttestedAsyncOpenAI.HERMES_SKIP_TRANSPORT_WRAP is True
    async_class = type(client).HERMES_ASYNC_CLIENT
    assert callable(async_class)
    assert isinstance(async_class(client), AttestedAsyncOpenAI)


def test_hermes_finds_the_connection_pool(session: RouterSession) -> None:
    client = make(session)
    assert isinstance(client._client._transport, PinnedTransport)
    assert isinstance(client._client._transport._pool, httpcore.ConnectionPool)
    assert client._client._mounts == {}


def test_async_client_keeps_the_settings_and_the_session(
    fake_router: FakeRouter, session: RouterSession, verifier: FakeVerifier
) -> None:
    client = make(
        session,
        timeout=33.0,
        max_retries=1,
        default_headers={"x-hermes": "1"},
        default_query={"q": "1"},
    )
    client.chat.completions.create(model="glm-5.3", messages=MESSAGES)
    async_client = async_client_from(client)
    assert isinstance(async_client._client._transport, AsyncPinnedTransport)
    assert isinstance(async_client._client._transport._pool, httpcore.AsyncConnectionPool)
    assert async_client._client._transport.session is session
    assert async_client.api_key == "test-key"
    assert async_client.timeout == 33.0
    assert async_client.max_retries == 1
    assert async_client._custom_headers == {"x-hermes": "1"}
    assert async_client._custom_query == {"q": "1"}

    async def run() -> tuple[str | None, str]:
        completion = await async_client.chat.completions.create(model="glm-5.3", messages=MESSAGES)
        stream = await async_client.chat.completions.create(
            model="glm-5.3", messages=MESSAGES, stream=True
        )
        text = "".join([chunk.choices[0].delta.content or "" async for chunk in stream])
        await async_client.close()
        return completion.choices[0].message.content, text

    assert anyio.run(run) == ("pong", "pong")
    assert len(verifier.calls) == 1
    for request in fake_router.api_requests():
        assert request.headers["authorization"] == "Bearer test-key"
        assert request.headers["x-hermes"] == "1"
        assert json.loads(request.body)["user_cache_secret"] == "s3cret"


def test_create_client_shares_one_session_per_router(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier, monkeypatch: pytest.MonkeyPatch
) -> None:
    router = fake_router.config()
    _client._sessions[router] = RouterSession(
        router, context_factory=pki.client_context, verify=verifier
    )
    monkeypatch.setenv("APTOS_INFERENCE_USER_CACHE_SECRET", "env-secret")
    first = create_client(base_url=fake_router.base_url, api_key="k1")
    second = create_client(base_url=fake_router.base_url + "/", api_key="k2")
    first.chat.completions.create(model="glm-5.3", messages=MESSAGES)
    second.chat.completions.create(model="glm-5.3", messages=MESSAGES)
    assert len(verifier.calls) == 1
    assert session_for(router) is first._client._transport.session
    assert [json.loads(r.body)["user_cache_secret"] for r in fake_router.api_requests()] == [
        "env-secret",
        "env-secret",
    ]
    assert [r.headers["authorization"] for r in fake_router.api_requests()] == [
        "Bearer k1",
        "Bearer k2",
    ]


def test_create_client_makes_the_cache_secret_file(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier, tmp_path: object
) -> None:
    router = fake_router.config()
    _client._sessions[router] = RouterSession(
        router, context_factory=pki.client_context, verify=verifier
    )
    client = create_client(base_url=fake_router.base_url, api_key="k")
    assert len(client._client._transport.cache_secret) == 64


def test_create_client_rejects_bad_settings(fake_router: FakeRouter) -> None:
    with pytest.raises(ConfigError):
        create_client(base_url="http://127.0.0.1/v1", api_key="k")
    with pytest.raises(ConfigError):
        create_client(
            base_url=fake_router.base_url,
            api_key="k",
            environ={"APTOS_INFERENCE_RELEASE_DIGESTS": "not-a-digest"},
        )


def test_list_models_through_the_pin(
    fake_router: FakeRouter, session: RouterSession, verifier: FakeVerifier
) -> None:
    models = list_models(session, api_key="k")
    assert [model["id"] for model in models] == ["glm-5.3", "vision-test"]
    assert list_models(session, api_key="k") is models
    [request] = fake_router.api_requests()
    assert request.headers["authorization"] == "Bearer k"
    assert "user_cache_secret" not in request.body.decode()
    assert len(verifier.calls) == 1


def test_model_list_cache_isolated_by_credential(
    fake_router: FakeRouter, session: RouterSession
) -> None:
    for key in ("first", "second", "first"):
        list_models(session, api_key=key)
    assert [r.headers["authorization"] for r in fake_router.api_requests()] == [
        "Bearer first",
        "Bearer second",
    ]


def test_list_models_without_a_key(fake_router: FakeRouter, session: RouterSession) -> None:
    list_models(session, api_key="")
    [request] = fake_router.api_requests()
    assert "authorization" not in request.headers


def test_list_models_rejects_a_bad_answer(fake_router: FakeRouter, session: RouterSession) -> None:
    def bad(router: FakeRouter, request: object) -> tuple[int, dict[str, str], bytes]:
        return 200, {"content-type": "application/json"}, b'{"data": "nope"}'

    fake_router.routes[("GET", "/v1/models")] = bad
    with pytest.raises(ValueError, match="not a list"):
        list_models(session, api_key="k")

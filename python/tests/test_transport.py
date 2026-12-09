from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor

import anyio
import httpcore
import httpx
import pytest

from aptos_inference_hermes._config import DEFAULT_BASE_URL, router_for
from aptos_inference_hermes._errors import OriginError, PinMismatchError, RedirectRefusedError
from aptos_inference_hermes._session import SESSION_SECONDS, Attestation, RouterSession
from aptos_inference_hermes._transport import (
    AsyncPinnedTransport,
    PinnedTransport,
    check_origin,
    with_cache_secret,
)
from tests.fake_router import FakeRouter, FakeVerifier, Pki, Recorded

CHAT = {"model": "glm-5.3", "messages": [{"role": "user", "content": "ping"}]}
STREAM_BODY = b"streaming response chunk\n" * 16384


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def timed_session(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier, clock: Clock
) -> RouterSession:
    return RouterSession(
        fake_router.config(), context_factory=pki.client_context, verify=verifier, clock=clock
    )


def client_for(session: RouterSession, secret: str = "") -> httpx.Client:
    return httpx.Client(transport=PinnedTransport(session, secret), follow_redirects=False)


def test_verifies_before_the_first_request(
    fake_router: FakeRouter, session: RouterSession, verifier: FakeVerifier
) -> None:
    with client_for(session) as client:
        response = client.post(f"{fake_router.base_url}/chat/completions", json=CHAT)
    assert response.status_code == 200
    assert [r.path for r in fake_router.requests] == [
        "/.well-known/tinfoil-attestation",
        "/v1/chat/completions",
    ]
    assert len(verifier.calls) == 1


def test_reuses_the_attestation_and_the_connection(
    fake_router: FakeRouter, session: RouterSession, verifier: FakeVerifier
) -> None:
    with client_for(session) as client:
        for _ in range(3):
            assert client.get(f"{fake_router.base_url}/models").status_code == 200
    assert len(verifier.calls) == 1
    assert len(fake_router.api_requests()) == 3
    assert fake_router.connections == 2


def test_injects_the_cache_secret(fake_router: FakeRouter, session: RouterSession) -> None:
    with client_for(session, "s3cret") as client:
        client.post(f"{fake_router.base_url}/chat/completions", json=CHAT)
        client.get(f"{fake_router.base_url}/models")
    chat, models = fake_router.api_requests()
    assert json.loads(chat.body) == {**CHAT, "user_cache_secret": "s3cret"}
    assert int(chat.headers["content-length"]) == len(chat.body)
    assert models.body == b""


def test_keeps_a_cache_secret_that_the_caller_set(
    fake_router: FakeRouter, session: RouterSession
) -> None:
    body = {**CHAT, "user_cache_secret": "mine"}
    with client_for(session, "s3cret") as client:
        client.post(f"{fake_router.base_url}/chat/completions", json=body)
    [chat] = fake_router.api_requests()
    assert json.loads(chat.body)["user_cache_secret"] == "mine"


def test_cache_secret_keeps_the_request_extensions() -> None:
    request = httpx.Request(
        "POST",
        "https://router.example/v1/responses",
        json={"a": 1},
        extensions={"timeout": {"read": 5.0}},
    )
    changed = with_cache_secret(request, "s")
    assert changed is not request
    assert changed.extensions == {"timeout": {"read": 5.0}}
    assert changed.headers["content-length"] == str(len(changed.content))
    assert with_cache_secret(request, "") is request


def test_cache_secret_skips_a_streamed_body() -> None:
    def body() -> Iterator[bytes]:
        yield b'{"a": 1}'

    request = httpx.Request("POST", "https://router.example/v1/responses", content=body())
    assert with_cache_secret(request, "s") is request


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:{port}/v1/models",
        "https://localhost:{port}/v1/models",
        "https://127.0.0.1:1/v1/models",
        "https://user:pass@127.0.0.1:{port}/v1/models",
    ],
)
def test_refuses_another_origin(
    fake_router: FakeRouter, session: RouterSession, verifier: FakeVerifier, url: str
) -> None:
    with client_for(session) as client, pytest.raises(OriginError):
        client.get(url.format(port=fake_router.port))
    assert fake_router.requests == []
    assert verifier.calls == []


def test_check_origin_accepts_the_router(session: RouterSession, fake_router: FakeRouter) -> None:
    check_origin(httpx.URL(f"{fake_router.base_url}/chat/completions"), session)


def test_refuses_a_redirect(fake_router: FakeRouter, session: RouterSession) -> None:
    def redirect(router: FakeRouter, request: Recorded) -> tuple[int, dict[str, str], bytes]:
        return 307, {"location": "https://elsewhere.example/v1/models"}, b""

    fake_router.routes[("GET", "/v1/models")] = redirect
    with client_for(session) as client, pytest.raises(RedirectRefusedError):
        client.get(f"{fake_router.base_url}/models")


def test_passes_error_statuses_through(fake_router: FakeRouter, session: RouterSession) -> None:
    def unavailable(router: FakeRouter, request: Recorded) -> tuple[int, dict[str, str], bytes]:
        return 503, {"content-type": "application/json"}, b'{"error":"busy"}'

    fake_router.routes[("POST", "/v1/chat/completions")] = unavailable
    with client_for(session) as client:
        response = client.post(f"{fake_router.base_url}/chat/completions", json=CHAT)
    assert response.status_code == 503


def test_sends_nothing_when_verification_fails(
    fake_router: FakeRouter, session: RouterSession, verifier: FakeVerifier
) -> None:
    verifier.error = ValueError("bad quote")
    with client_for(session) as client, pytest.raises(ValueError, match="bad quote"):
        client.post(f"{fake_router.base_url}/chat/completions", json=CHAT)
    assert fake_router.api_requests() == []


def test_verifies_again_and_retries_once_after_a_key_change(
    fake_router: FakeRouter, session: RouterSession, verifier: FakeVerifier
) -> None:
    fake_router.close_connections = True
    with client_for(session) as client:
        assert client.get(f"{fake_router.base_url}/models").status_code == 200
        fake_router.rotate()
        response = client.post(f"{fake_router.base_url}/chat/completions", json=CHAT)
    assert response.status_code == 200
    assert len(verifier.calls) == 2
    assert [r.path for r in fake_router.api_requests()] == [
        "/v1/models",
        "/v1/chat/completions",
    ]


def test_does_not_retry_a_body_that_cannot_be_sent_again(
    fake_router: FakeRouter, session: RouterSession
) -> None:
    fake_router.close_connections = True

    def body() -> Iterator[bytes]:
        yield json.dumps(CHAT).encode()

    with client_for(session) as client:
        client.get(f"{fake_router.base_url}/models")
        fake_router.rotate()
        with pytest.raises(PinMismatchError):
            client.post(f"{fake_router.base_url}/chat/completions", content=body())
    assert [r.path for r in fake_router.api_requests()] == ["/v1/models"]


def test_fails_when_the_new_attestation_does_not_match(
    fake_router: FakeRouter, session: RouterSession, pki: Pki
) -> None:
    fake_router.close_connections = True
    with client_for(session) as client:
        client.get(f"{fake_router.base_url}/models")
        old = fake_router.leaf.spki
        fake_router.rotate()
        fake_router.claimed_spki = old
        with pytest.raises(OriginError, match="attestation connection key"):
            client.post(f"{fake_router.base_url}/chat/completions", json=CHAT)
    assert [r.path for r in fake_router.api_requests()] == ["/v1/models"]


def test_verifies_again_when_the_check_expires(
    fake_router: FakeRouter, timed_session: RouterSession, verifier: FakeVerifier, clock: Clock
) -> None:
    with client_for(timed_session) as client:
        client.get(f"{fake_router.base_url}/models")
        clock.now += SESSION_SECONDS
        client.get(f"{fake_router.base_url}/models")
    assert len(verifier.calls) == 2
    paths = [r.path for r in fake_router.requests]
    assert paths == [
        "/.well-known/tinfoil-attestation",
        "/v1/models",
        "/.well-known/tinfoil-attestation",
        "/v1/models",
    ]
    assert fake_router.connections == 3


def test_drops_pooled_connections_when_the_key_changes(
    fake_router: FakeRouter, timed_session: RouterSession, clock: Clock
) -> None:
    with client_for(timed_session) as client:
        client.get(f"{fake_router.base_url}/models")
        fake_router.rotate()
        clock.now += SESSION_SECONDS
        assert client.get(f"{fake_router.base_url}/models").status_code == 200
    assert fake_router.connections == 4


@pytest.fixture
def stream_url(fake_router: FakeRouter) -> str:
    def stream(router: FakeRouter, request: Recorded) -> tuple[int, dict[str, str], bytes]:
        return 200, {}, STREAM_BODY

    fake_router.routes[("GET", "/v1/stream")] = stream
    return f"{fake_router.base_url}/stream"


def test_rotation_keeps_the_open_response_readable(
    fake_router: FakeRouter, timed_session: RouterSession, clock: Clock, stream_url: str
) -> None:
    transport = PinnedTransport(timed_session, "")
    with httpx.Client(transport=transport) as client:
        with client.stream("GET", stream_url) as response:
            chunks = response.iter_raw(chunk_size=8192)
            first = next(chunks)
            [original] = transport._pool.connections
            fake_router.rotate()
            clock.now += SESSION_SECONDS
            assert client.get(f"{fake_router.base_url}/models").status_code == 200
            # Hermes can still reach the original socket to interrupt its response.
            assert original in transport._pool.connections
            assert len(transport._pool.connections) == 2
            assert first + b"".join(chunks) == STREAM_BODY
        assert original not in transport._pool.connections
        assert client.get(f"{fake_router.base_url}/models").status_code == 200
    assert fake_router.connections == 4


def test_delayed_request_uses_the_newly_verified_key(
    fake_router: FakeRouter,
    timed_session: RouterSession,
    clock: Clock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    current = timed_session.current
    paused, resume = threading.Event(), threading.Event()
    main = threading.current_thread()

    def delayed_current() -> Attestation:
        verified = current()
        if threading.current_thread() is not main:
            paused.set()
            if not resume.wait(timeout=5):
                raise TimeoutError("timed out waiting for key rotation")
        return verified

    monkeypatch.setattr(timed_session, "current", delayed_current)
    models = f"{fake_router.base_url}/models"
    with client_for(timed_session) as client, ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(client.get, models)
        try:
            assert paused.wait(timeout=5)
            fake_router.rotate()
            clock.now += SESSION_SECONDS
            assert client.get(models).status_code == 200
        finally:
            resume.set()
        assert pending.result(timeout=5).status_code == 200
    assert fake_router.connections == 3  # Two attestations and one API connection.


def test_transport_exposes_the_pool_for_hermes(session: RouterSession) -> None:
    transport = PinnedTransport(session, "")
    assert isinstance(transport, httpx.HTTPTransport)
    assert isinstance(transport._pool, httpcore.ConnectionPool)
    async_transport = AsyncPinnedTransport(session, "")
    assert isinstance(async_transport, httpx.AsyncHTTPTransport)
    assert isinstance(async_transport._pool, httpcore.AsyncConnectionPool)


def test_ignores_proxy_settings(
    fake_router: FakeRouter, session: RouterSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:9")
    with client_for(session) as client:
        assert client.get(f"{fake_router.base_url}/models").status_code == 200


def async_run(coroutine_function, *args):  # type: ignore[no-untyped-def]
    return anyio.run(coroutine_function, *args)


def test_async_transport_verifies_and_sends(
    fake_router: FakeRouter, session: RouterSession, verifier: FakeVerifier
) -> None:
    async def run() -> list[int]:
        transport = AsyncPinnedTransport(session, "s3cret")
        async with httpx.AsyncClient(transport=transport) as client:
            first = await client.post(f"{fake_router.base_url}/chat/completions", json=CHAT)
            second = await client.get(f"{fake_router.base_url}/models")
            return [first.status_code, second.status_code]

    assert async_run(run) == [200, 200]
    assert len(verifier.calls) == 1
    chat = fake_router.api_requests()[0]
    assert json.loads(chat.body)["user_cache_secret"] == "s3cret"


def test_async_transport_retries_once_after_a_key_change(
    fake_router: FakeRouter, session: RouterSession, verifier: FakeVerifier
) -> None:
    fake_router.close_connections = True

    async def run() -> int:
        transport = AsyncPinnedTransport(session, "")
        async with httpx.AsyncClient(transport=transport) as client:
            await client.get(f"{fake_router.base_url}/models")
            fake_router.rotate()
            response = await client.post(f"{fake_router.base_url}/chat/completions", json=CHAT)
            return response.status_code

    assert async_run(run) == 200
    assert len(verifier.calls) == 2


def test_async_invalidation_allows_other_event_loop_work(monkeypatch: pytest.MonkeyPatch) -> None:
    session = RouterSession(router_for(DEFAULT_BASE_URL, {}))
    attestation = object()
    monkeypatch.setattr(session, "current", lambda: attestation)
    attempts = 0

    async def send(transport: httpx.AsyncHTTPTransport, request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise PinMismatchError("rotated key")
        return httpx.Response(200)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", send)

    async def run() -> None:
        loop = asyncio.get_running_loop()
        resumed = threading.Event()

        def invalidate(previous: object) -> None:
            assert previous is attestation
            loop.call_soon_threadsafe(resumed.set)
            assert resumed.wait(timeout=2), "invalidation blocked the event loop"

        monkeypatch.setattr(session, "invalidate", invalidate)
        async with httpx.AsyncClient(transport=AsyncPinnedTransport(session, "")) as client:
            assert (await client.get(f"{DEFAULT_BASE_URL}/models")).status_code == 200
        assert attempts == 2

    anyio.run(run)


def test_async_rotation_keeps_the_open_response_readable(
    fake_router: FakeRouter, timed_session: RouterSession, clock: Clock, stream_url: str
) -> None:
    async def run() -> None:
        transport = AsyncPinnedTransport(timed_session, "")
        async with httpx.AsyncClient(transport=transport) as client:
            async with client.stream("GET", stream_url) as response:
                chunks = response.aiter_raw(chunk_size=8192)
                first = await anext(chunks)
                [original] = transport._pool.connections
                fake_router.rotate()
                clock.now += SESSION_SECONDS
                assert (await client.get(f"{fake_router.base_url}/models")).status_code == 200
                assert original in transport._pool.connections
                assert len(transport._pool.connections) == 2
                assert first + b"".join([part async for part in chunks]) == STREAM_BODY
            assert original not in transport._pool.connections
            assert (await client.get(f"{fake_router.base_url}/models")).status_code == 200

    async_run(run)
    assert fake_router.connections == 4


def test_async_transport_refuses_origin_redirect_and_failed_verification(
    fake_router: FakeRouter, session: RouterSession, verifier: FakeVerifier
) -> None:
    def redirect(router: FakeRouter, request: Recorded) -> tuple[int, dict[str, str], bytes]:
        return 302, {"location": "https://elsewhere.example/"}, b""

    fake_router.routes[("GET", "/v1/models")] = redirect

    async def run(url: str) -> None:
        async with httpx.AsyncClient(transport=AsyncPinnedTransport(session, "")) as client:
            await client.get(url)

    with pytest.raises(OriginError):
        async_run(run, f"https://localhost:{fake_router.port}/v1/models")
    assert fake_router.requests == []
    with pytest.raises(RedirectRefusedError):
        async_run(run, f"{fake_router.base_url}/models")
    session.invalidate(session.current())
    verifier.error = ValueError("bad quote")
    with pytest.raises(ValueError, match="bad quote"):
        async_run(run, f"{fake_router.base_url}/models")
    assert len(fake_router.api_requests()) == 1

"""The plugin inside Hermes: discovery, the client seams, auxiliary tasks, vision, metadata and
the handling of a failed check.

Each test uses the plugin module that Hermes itself imported, not `aptos_inference_hermes`. Its
error classes are other classes than those of `aptos_inference_hermes`.
"""

from __future__ import annotations

import dataclasses
import importlib
import json
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import anyio
import httpx
import openai
import providers
import pytest

from aptos_inference_hermes._config import DEFAULT_BASE_URL
from tests.fake_router import DIGEST, TAG, FakeRouter, FakeVerifier, Pki

MESSAGES = [{"role": "user", "content": "ping"}]


class Plugin:
    """The profile and the modules of the plugin as Hermes loaded them."""

    def __init__(self) -> None:
        self.profile: Any = providers.get_provider_profile("aptos")
        assert self.profile is not None, "Hermes did not register the plugin"
        self.package_name = type(self.profile).__module__.rsplit(".", 1)[0]
        self.package: ModuleType = sys.modules[self.package_name]
        self.client: ModuleType = sys.modules[f"{self.package_name}._client"]
        self.config: ModuleType = sys.modules[f"{self.package_name}._config"]
        self.errors: ModuleType = sys.modules[f"{self.package_name}._errors"]
        self.session: ModuleType = sys.modules[f"{self.package_name}._session"]
        self.verifier_errors = importlib.import_module(f"{self.package_name}.verifier._error")

    def use_session(
        self, fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier, **router: Any
    ) -> None:
        """Serve the fake router to the plugin. `router` changes the session's settings."""
        key = self.config.router_for(fake_router.base_url, {})
        session = self.session.RouterSession(
            dataclasses.replace(key, **router), context_factory=pki.client_context, verify=verifier
        )
        self.client._sessions[key] = session


@pytest.fixture
def plugin(monkeypatch: pytest.MonkeyPatch) -> Plugin:
    found = Plugin()
    monkeypatch.setattr(found.client, "_sessions", {})
    monkeypatch.setattr(found.client, "_model_lists", {})
    return found


@pytest.fixture
def on_fake_router(
    plugin: Plugin,
    fake_router: FakeRouter,
    pki: Pki,
    verifier: FakeVerifier,
    monkeypatch: pytest.MonkeyPatch,
) -> Plugin:
    """Point the plugin at the local router with `APTOS_INFERENCE_BASE_URL`."""
    plugin.use_session(fake_router, pki, verifier)
    monkeypatch.setenv("APTOS_INFERENCE_BASE_URL", fake_router.base_url)
    monkeypatch.setattr(plugin.profile, "hostnames", ("127.0.0.1",))
    monkeypatch.setattr(providers, "_HOST_PROFILE_MEMO", {})
    return plugin


def _agent(provider: str) -> SimpleNamespace:
    return SimpleNamespace(
        provider=provider,
        _client_log_context=lambda: "",
        _build_keepalive_http_client=lambda *args, **kwargs: None,
    )


def _main_client(provider: str, api_key: str, base_url: str) -> Any:
    from agent.agent_runtime_helpers import create_openai_client

    return create_openai_client(
        _agent(provider), {"api_key": api_key, "base_url": base_url}, reason="test", shared=False
    )


def test_hermes_discovers_the_plugin(plugin: Plugin) -> None:
    profile = plugin.profile
    assert type(profile).__name__ == "AptosProfile"
    assert plugin.package_name.startswith("_hermes_user_provider_")
    assert profile.name == "aptos"
    assert profile.base_url == DEFAULT_BASE_URL
    assert profile.base_url_env_var == "APTOS_INFERENCE_BASE_URL"
    assert profile.env_vars == ("APTOS_INFERENCE_API_KEY",)
    assert profile.api_mode == "chat_completions"
    assert profile.auth_type == "api_key"
    assert profile.strict_client is True
    assert profile.supports_health_check is False
    assert profile.hostnames == (DEFAULT_BASE_URL.split("/")[2],)
    assert profile.fallback_models == ("glm-5.3",)
    assert profile.model_capabilities["glm-5.3"]["context_window"] == 262144
    assert "supports_vision" not in profile.model_capabilities["glm-5.3"]


def test_hermes_imports_the_whole_plugin_folder(plugin: Plugin) -> None:
    folder = Path(plugin.package.__file__).parent
    assert (folder / "plugin.yaml").is_file()
    assert (folder / "verifier" / "trusted_root.json").is_file()
    verifier = sys.modules.get(f"{plugin.package_name}.verifier")
    if verifier is None:
        __import__(f"{plugin.package_name}.verifier")
        verifier = sys.modules[f"{plugin.package_name}.verifier"]
    assert callable(verifier.verify_router_document)


def test_the_profile_is_in_the_provider_registry(plugin: Plugin) -> None:
    from hermes_cli.auth import PROVIDER_REGISTRY

    assert "aptos" in PROVIDER_REGISTRY


def test_hosts_map_to_the_profile(plugin: Plugin) -> None:
    assert providers.profile_for_host(DEFAULT_BASE_URL) is plugin.profile
    assert providers.profile_for_host(DEFAULT_BASE_URL, metadata=True) is plugin.profile


def test_main_agent_builds_the_attested_client(plugin: Plugin) -> None:
    client = _main_client("aptos", "test-key", DEFAULT_BASE_URL)
    assert type(client) is plugin.client.AttestedOpenAI
    assert type(client._client._transport).__name__ == "PinnedTransport"
    assert client.max_retries == 0
    assert client.api_key == "test-key"


def test_main_agent_matches_the_profile_by_base_url(plugin: Plugin) -> None:
    client = _main_client("", "test-key", DEFAULT_BASE_URL)
    assert type(client) is plugin.client.AttestedOpenAI


def test_main_agent_does_not_fall_back_when_the_plugin_fails(plugin: Plugin) -> None:
    with pytest.raises(plugin.errors.ConfigError, match="APTOS_INFERENCE_API_KEY"):
        _main_client("aptos", "", DEFAULT_BASE_URL)
    with pytest.raises(plugin.errors.ConfigError, match="https"):
        _main_client("aptos", "test-key", "http://127.0.0.1:1/v1")


def test_main_agent_client_talks_to_the_attested_router(
    on_fake_router: Plugin, fake_router: FakeRouter, verifier: FakeVerifier
) -> None:
    client = _main_client("aptos", "test-key", fake_router.base_url)
    completion = client.chat.completions.create(model="glm-5.3", messages=MESSAGES)
    assert completion.choices[0].message.content == "pong"
    [request] = fake_router.api_requests()
    assert request.headers["authorization"] == "Bearer test-key"
    assert len(verifier.calls) == 1


def test_auxiliary_tasks_use_the_attested_clients(
    on_fake_router: Plugin, fake_router: FakeRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent.auxiliary_client import resolve_provider_client

    monkeypatch.setenv("APTOS_INFERENCE_API_KEY", "aux-key")
    client, model = resolve_provider_client("aptos", "glm-5.3", task="title_generation")
    assert type(client) is on_fake_router.client.AttestedOpenAI
    assert model == "glm-5.3"
    client.chat.completions.create(model=model, messages=MESSAGES)

    async_client, _ = resolve_provider_client("aptos", "glm-5.3", async_mode=True)
    assert type(async_client) is on_fake_router.client.AttestedAsyncOpenAI

    async def run() -> str | None:
        completion = await async_client.chat.completions.create(model="glm-5.3", messages=MESSAGES)
        return completion.choices[0].message.content

    assert anyio.run(run) == "pong"
    assert [r.headers["authorization"] for r in fake_router.api_requests()] == [
        "Bearer aux-key",
        "Bearer aux-key",
    ]


def test_auxiliary_route_does_not_fall_back(plugin: Plugin) -> None:
    from agent.auxiliary_client import _api_key_profile_supplied_client

    for chain in (False, True):
        with pytest.raises(plugin.errors.ConfigError):
            _api_key_profile_supplied_client(
                "aptos", api_key="", base_url=DEFAULT_BASE_URL, auxiliary_chain=chain
            )


def test_wrappers_keep_the_attested_client(plugin: Plugin) -> None:
    from agent.auxiliary_client import _maybe_wrap_anthropic, _to_async_client

    client = _main_client("aptos", "test-key", DEFAULT_BASE_URL)
    assert _maybe_wrap_anthropic(client, "glm-5.3", "test-key", DEFAULT_BASE_URL) is client
    async_client, model = _to_async_client(client, "glm-5.3")
    assert type(async_client) is plugin.client.AttestedAsyncOpenAI
    assert type(async_client._client._transport).__name__ == "AsyncPinnedTransport"
    assert model == "glm-5.3"


def test_vision_model_from_the_environment(plugin: Plugin, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent.auxiliary_client import _resolve_provider_vision_default

    monkeypatch.setenv("APTOS_INFERENCE_VISION_MODEL", "vision-from-env")
    assert _resolve_provider_vision_default("aptos") == "vision-from-env"


def test_vision_model_from_the_router_model_list(
    on_fake_router: Plugin, fake_router: FakeRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent.auxiliary_client import _resolve_provider_vision_default

    monkeypatch.setenv("APTOS_INFERENCE_API_KEY", "list-key")
    assert _resolve_provider_vision_default("aptos") == "vision-test"
    [request] = fake_router.api_requests()
    assert request.path == "/v1/models"
    assert request.headers["authorization"] == "Bearer list-key"


def test_no_vision_model_when_the_router_is_unreachable(
    plugin: Plugin, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APTOS_INFERENCE_API_KEY", "list-key")
    monkeypatch.setenv("APTOS_INFERENCE_BASE_URL", "https://127.0.0.1:1/v1")
    assert plugin.profile.default_vision_model() is None
    monkeypatch.delenv("APTOS_INFERENCE_BASE_URL")
    assert plugin.profile.default_vision_model() is None


def test_no_model_list_request_without_a_key(
    on_fake_router: Plugin, fake_router: FakeRouter, verifier: FakeVerifier
) -> None:
    assert on_fake_router.profile.default_vision_model() is None
    assert on_fake_router.profile.fetch_models(base_url=fake_router.base_url) is None
    assert fake_router.requests == []
    assert verifier.calls == []


@pytest.mark.parametrize("has_key", [True, False])
def test_documented_vision_route(
    on_fake_router: Plugin, fake_router: FakeRouter, monkeypatch: pytest.MonkeyPatch, has_key: bool
) -> None:
    import hermes_yaml
    from agent import auxiliary_client as aux
    from agent.auxiliary_task_config import session_auxiliary_scope

    readme = (Path(__file__).resolve().parents[2] / "README.md").read_text()
    config = hermes_yaml.safe_load(readme.split("```yaml\n", 1)[1].split("```", 1)[0])
    vision = config["auxiliary"]["vision"]
    assert vision["base_url"] == DEFAULT_BASE_URL
    vision.update(model="vision-test", base_url=fake_router.base_url)
    monkeypatch.setenv("OPENROUTER_API_KEY", "other-provider-key")
    monkeypatch.setattr(
        aux, "_vision_auto_route", lambda *args: pytest.fail("automatic vision route")
    )
    if has_key:
        monkeypatch.setenv("APTOS_INFERENCE_API_KEY", "vision-key")
    messages = [
        {
            "role": "user",
            "content": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,AA=="}}],
        }
    ]
    runtime = {"provider": "aptos", "model": "glm-5.3", "base_url": fake_router.base_url}
    with session_auxiliary_scope(config["auxiliary"]):
        if not has_key:
            with pytest.raises(aux.AuxiliaryClientUnavailable):
                aux.call_llm(task="vision", messages=messages, main_runtime=runtime)
            assert fake_router.requests == []
            return
        response = aux.call_llm(task="vision", messages=messages, main_runtime=runtime)
    assert response.choices[0].message.content == "pong"
    [request] = fake_router.api_requests()
    assert request.headers["authorization"] == "Bearer vision-key"
    assert json.loads(request.body)["model"] == "vision-test"
    assert json.loads(request.body)["messages"] == messages
    assert len(fake_router.attestation_requests()) == 1


def test_hermes_profile_scopes_isolate_clients_and_metadata(
    plugin: Plugin,
    fake_router: FakeRouter,
    pki: Pki,
    verifier: FakeVerifier,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent.secret_scope import reset_secret_scope, set_secret_scope

    cfg = plugin.config
    monkeypatch.setenv(cfg.API_KEY_ENV, "launch-key")
    monkeypatch.setenv(cfg.RELEASE_DIGESTS_ENV, "ff" * 32)

    @contextmanager
    def profile_scope(name: str, digest: str, **settings: str) -> Iterator[Any]:
        env = {
            cfg.BASE_URL_ENV: fake_router.base_url,
            cfg.CONFIG_REPO_ENV: f"org/router@{TAG}",
            cfg.RELEASE_DIGESTS_ENV: digest,
            cfg.CACHE_SECRET_ENV: name + "-secret",
            **settings,
        }
        router = cfg.router_for(fake_router.base_url, env)
        plugin.client._sessions[router] = plugin.session.RouterSession(
            router, context_factory=pki.client_context, verify=verifier
        )
        token = set_secret_scope(env, profile_home=str(tmp_path / name))
        try:
            yield router
        finally:
            reset_secret_scope(token)

    with profile_scope(
        "first", DIGEST, **{cfg.API_KEY_ENV: "first-key", cfg.VISION_MODEL_ENV: "vision-1"}
    ) as router:
        assert plugin.profile.default_vision_model() == "vision-1"
        assert plugin.profile.fetch_models() == ["glm-5.3", "vision-test"]
        [request_sent] = fake_router.api_requests()
        assert request_sent.headers["authorization"] == "Bearer first-key"
        client = plugin.profile.create_client(api_key="first-key")
        assert client._client._transport.session.router == router
        assert client._client._transport.cache_secret == "first-secret"
        async_client = plugin.client.async_client_from(client)
    for name in ("second", "first"):
        with profile_scope(name, "cd" * 32):
            assert plugin.profile.fetch_models() is None
            assert plugin.profile.default_vision_model() is None
            assert plugin.profile.fetch_models(api_key="new-key") is None
            with pytest.raises(openai.APIConnectionError) as error:
                client.with_options(max_retries=0).chat.completions.create(
                    model="glm-5.3", messages=MESSAGES
                )
            assert isinstance(error.value.__cause__, plugin.errors.ConfigError)

            async def request() -> None:
                await async_client.chat.completions.create(model="glm-5.3", messages=MESSAGES)

            with pytest.raises(openai.APIConnectionError) as error:
                anyio.run(request)
            assert isinstance(error.value.__cause__, plugin.errors.ConfigError)
            assert fake_router.api_requests() == [request_sent]


def test_unbound_gateway_can_register_without_using_launch_settings(
    plugin: Plugin, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent.secret_scope import reset_multiplex_context, set_multiplex_context

    monkeypatch.setenv(plugin.config.BASE_URL_ENV, "https://launch.example/v1")
    monkeypatch.setenv(plugin.config.VISION_MODEL_ENV, "launch-profile-only")
    build_profile = sys.modules[type(plugin.profile).__module__].build_profile
    token = set_multiplex_context(True)
    try:
        profile = build_profile()
        assert profile.base_url == DEFAULT_BASE_URL
        assert profile.hostnames == (DEFAULT_BASE_URL.split("/")[2],)
        assert profile.default_vision_model() is None
        with pytest.raises(plugin.errors.ConfigError, match="active Hermes profile"):
            profile.create_client(api_key="key")
    finally:
        reset_multiplex_context(token)


def test_context_length_needs_no_network(plugin: Plugin, monkeypatch: pytest.MonkeyPatch) -> None:
    import agent.model_metadata as metadata

    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("Hermes probed the router without the plugin")

    monkeypatch.setattr(metadata, "fetch_endpoint_model_metadata", refuse)
    for model in ("glm-5.3", "any-other-model"):
        length = metadata.get_model_context_length(
            model, base_url=DEFAULT_BASE_URL, api_key="test-key", provider="aptos"
        )
        assert length == 262144


def test_models_probe_goes_through_the_plugin(
    on_fake_router: Plugin, fake_router: FakeRouter
) -> None:
    from hermes_cli.models import probe_api_models

    result = probe_api_models("probe-key", fake_router.base_url)
    assert result["models"] == ["glm-5.3", "vision-test"]
    [request] = fake_router.api_requests()
    assert request.headers["authorization"] == "Bearer probe-key"


def test_models_probe_never_falls_back_to_plain_http(plugin: Plugin) -> None:
    models, probed, base = plugin.profile.probe_models(
        base_url="https://127.0.0.1:1/v1", api_key="k", timeout=1.0
    )
    assert models is None
    assert probed == "https://127.0.0.1:1/v1/models"
    assert base == "https://127.0.0.1:1/v1"


def test_fetch_models_uses_the_pinned_session(
    on_fake_router: Plugin, fake_router: FakeRouter, verifier: FakeVerifier
) -> None:
    models = on_fake_router.profile.fetch_models(api_key="k", base_url=fake_router.base_url)
    assert models == ["glm-5.3", "vision-test"]
    assert len(verifier.calls) == 1


# A failed check, as the Hermes turn loop sees it.


class _AgentWithFallback:
    """A Hermes agent with one fallback provider. Only the fallback seam and the error summary
    are real. Every other helper does nothing."""

    log_prefix = ""
    verbose = False
    provider = "aptos"
    _fallback_chain = (object(),)
    _fallback_index = 0
    _auto_recovery_cycles = 0
    _credential_pool = None
    _interrupt_requested = False

    def __init__(self) -> None:
        from agent.api_error_summary import ApiErrorSummaryMixin

        self._summarize_api_error = ApiErrorSummaryMixin._summarize_api_error
        self.fallbacks: list[dict[str, Any]] = []

    def _has_pending_fallback(self) -> bool:
        return True

    def _try_activate_fallback(self, **kwargs: Any) -> bool:
        self.fallbacks.append(kwargs)
        return True

    def __getattr__(self, name: str) -> Any:
        return lambda *args, **kwargs: None


def _settle(
    plugin: Plugin, error: BaseException, monkeypatch: pytest.MonkeyPatch, *, retry_count: int = 0
) -> tuple[Any, Any, _AgentWithFallback]:
    """Classify `error` for the provider `aptos` and let Hermes decide what the turn does next.

    The action is "return" when Hermes ends the turn, "fallthrough" when it waited and sends the
    request again, and "break" when it switches to the fallback provider. The wait is zero.
    """
    from agent.error_classifier import classify_api_error
    from agent.turn_api_error import settle_unrecovered_error

    monkeypatch.setattr(
        "agent.conversation_loop._credential_refresh_profile", lambda agent: plugin.profile
    )
    monkeypatch.setattr("agent.turn_api_error.compute_error_backoff", lambda *a, **k: 0.0)
    agent = _AgentWithFallback()
    classified = classify_api_error(error, provider="aptos", model="glm-5.3")
    retry = SimpleNamespace(
        provider_stale_refresh_attempted=False,
        primary_recovery_attempted=False,
        restart_with_redirected_messages=False,
    )
    verdict = settle_unrecovered_error(
        agent, api_error=error, classified=classified, _retry=retry, status_code=None,
        error_msg=str(error), is_context_length_error=False, is_rate_limited=False,
        _is_zai_coding_overload=False, _provider="aptos", _base=DEFAULT_BASE_URL,
        _model="glm-5.3", messages=[], api_messages=[], api_kwargs={}, active_system_prompt="",
        conversation_history=None, approx_tokens=10, retry_count=retry_count, max_retries=3,
        compression_attempts=0, api_call_count=1,
    )  # fmt: skip
    return classified, verdict, agent


def _failed_request(plugin: Plugin, fake_router: FakeRouter) -> BaseException:
    client = _main_client("aptos", "test-key", fake_router.base_url)
    with pytest.raises(Exception) as caught:
        client.chat.completions.create(model="glm-5.3", messages=MESSAGES)
    assert fake_router.api_requests() == []
    return caught.value


def _connection_error(cause: BaseException) -> openai.APIConnectionError:
    """The error that openai 2.x raises when the transport raises `cause`."""
    request = httpx.Request("POST", f"{DEFAULT_BASE_URL}/chat/completions")
    error = openai.APIConnectionError(request=request)
    error.__cause__ = cause
    return error


def test_a_failed_verification_ends_the_turn_without_fallback(
    on_fake_router: Plugin,
    fake_router: FakeRouter,
    verifier: FakeVerifier,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent.error_classifier import FailoverReason

    verifier.error = on_fake_router.verifier_errors.VerificationError("dcap", "bad quote")
    error = _failed_request(on_fake_router, fake_router)
    classified, verdict, agent = _settle(on_fake_router, error, monkeypatch)

    assert classified.reason is FailoverReason.unknown
    assert classified.retryable is False
    assert classified.should_fallback is False
    assert classified.should_rotate_credential is False
    assert classified.error_context["hook_declines_fallback"] is True
    assert classified.error_context["hook_declines_rotation"] is True
    assert classified.message == "VerificationError: bad quote"
    assert verdict.action == "return"
    assert agent.fallbacks == []
    assert verdict.result["failure_retryable"] is False
    assert "retrying won't help" in verdict.result["final_response"]
    assert "Provider said: VerificationError: bad quote" in verdict.result["final_response"]


def test_an_unpinned_release_ends_the_turn_without_fallback(
    plugin: Plugin,
    fake_router: FakeRouter,
    pki: Pki,
    verifier: FakeVerifier,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plugin.use_session(fake_router, pki, verifier, release_digests=("cd" * 32,))
    error = _failed_request(plugin, fake_router)
    classified, verdict, agent = _settle(plugin, error, monkeypatch)

    assert classified.retryable is False
    assert verdict.action == "return"
    assert agent.fallbacks == []
    reason = f"ReleaseNotPinnedError: attested release digest {DIGEST} is not pinned"
    assert f"Provider said: {reason}" in verdict.result["final_response"]


def test_hermes_retries_a_pin_mismatch(plugin: Plugin, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent.error_classifier import FailoverReason

    error = _connection_error(plugin.errors.PinMismatchError("the router key changed"))
    classified, verdict, agent = _settle(plugin, error, monkeypatch)
    assert classified.reason is FailoverReason.timeout
    assert classified.retryable is True
    assert classified.should_fallback is False
    assert classified.error_context["hook_declines_fallback"] is True
    assert verdict.action == "fallthrough"
    assert agent.fallbacks == []

    _, exhausted, agent = _settle(plugin, error, monkeypatch, retry_count=3)
    assert exhausted.action == "return"
    assert agent.fallbacks == []


@pytest.mark.parametrize(("status", "retried"), [(503, True), (429, True), (404, False)])
def test_hermes_retries_an_unavailable_attestation_only_when_it_can_pass(
    plugin: Plugin, monkeypatch: pytest.MonkeyPatch, status: int, retried: bool
) -> None:
    error = _connection_error(plugin.errors.AttestationUnavailableError(status))
    classified, verdict, _ = _settle(plugin, error, monkeypatch)
    assert classified.retryable is retried
    assert verdict.action == ("fallthrough" if retried else "return")


def test_vision_attestation_retries_only_on_aptos_with_a_different_main_provider(
    on_fake_router: Plugin,
    fake_router: FakeRouter,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent import auxiliary_client as aux
    from agent.auxiliary_task_config import session_auxiliary_scope

    monkeypatch.setenv("APTOS_INFERENCE_API_KEY", "vision-key")
    monkeypatch.setenv("OPENROUTER_API_KEY", "main-key")
    monkeypatch.setattr(aux, "_transient_retry_count", lambda: 1)
    monkeypatch.setattr(aux, "_TRANSIENT_RETRY_BACKOFF_BASE", 0)
    monkeypatch.setattr(
        aux,
        "_try_main_agent_model_fallback",
        lambda *a, **kw: pytest.fail("Hermes tried the main provider"),
    )
    fake_router.attestation_status = 503
    vision = {
        "provider": "aptos",
        "model": "vision-test",
        "base_url": fake_router.base_url,
        "fallback_chain": [],
    }
    main_runtime = {
        "provider": "openrouter",
        "model": "openai/gpt-4o",
        "base_url": "https://openrouter.ai/api/v1",
    }
    with (
        session_auxiliary_scope({"vision": vision}),
        pytest.raises(openai.APIConnectionError) as caught,
    ):
        aux.call_llm(task="vision", messages=MESSAGES, main_runtime=main_runtime)

    assert isinstance(caught.value.__cause__, on_fake_router.errors.AttestationUnavailableError)
    assert len(fake_router.attestation_requests()) == 2
    assert fake_router.api_requests() == []


def test_other_errors_keep_the_hermes_classification(plugin: Plugin) -> None:
    from agent.error_classifier import classify_api_error

    error = _connection_error(httpx.ConnectError("connection refused"))
    with_hook = classify_api_error(error, provider="aptos", model="glm-5.3")
    without_hook = classify_api_error(error, provider="openrouter", model="glm-5.3")
    assert (with_hook.reason, with_hook.retryable) == (without_hook.reason, without_hook.retryable)
    assert "hook_declines_fallback" not in with_hook.error_context

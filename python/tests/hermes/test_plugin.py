"""The plugin inside Hermes: discovery, the client seams, auxiliary tasks, vision and metadata.

Each test uses the plugin module that Hermes itself imported, not `aptos_inference_hermes`.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import anyio
import providers
import pytest

from aptos_inference_hermes._config import DEFAULT_BASE_URL
from aptos_inference_hermes._session import RouterSession
from tests.fake_router import FakeRouter, FakeVerifier, Pki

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

    def use_session(self, fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier) -> None:
        router = self.config.router_for(fake_router.base_url, {})
        session = RouterSession(router, context_factory=pki.client_context, verify=verifier)
        self.client._sessions[router] = session


@pytest.fixture
def plugin(monkeypatch: pytest.MonkeyPatch) -> Plugin:
    found = Plugin()
    monkeypatch.setattr(found.client, "_sessions", {})
    monkeypatch.setattr(found.client, "_api_keys", {})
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
    monkeypatch.setenv("APTOS_INFERENCE_BASE_URL", "https://127.0.0.1:1/v1")
    assert plugin.profile.default_vision_model() is None
    monkeypatch.delenv("APTOS_INFERENCE_BASE_URL")
    assert plugin.profile.default_vision_model() is None


def test_vision_requests_stay_on_the_router(
    on_fake_router: Plugin, fake_router: FakeRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent.auxiliary_client import _vision_main_provider_client

    monkeypatch.setenv("APTOS_INFERENCE_API_KEY", "vision-key")
    client, model = _vision_main_provider_client("aptos", "glm-5.3", {}, None, None)
    assert type(client) is on_fake_router.client.AttestedOpenAI
    assert model == "vision-test"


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

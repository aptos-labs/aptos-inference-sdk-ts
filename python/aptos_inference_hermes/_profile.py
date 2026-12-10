"""The Hermes provider profile `aptos`.

The profile owns every path on which Hermes would send the API key to the router: the chat
clients, the model list, the `/models` probe, and the context-length lookup. Each one goes
through a connection that is pinned to the attested router.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import httpx
from agent.secret_scope import (
    UnscopedSecretError,
    current_secret_scope_home,
    get_secret_str,
    serves_routed_profile,
)
from hermes_constants import get_hermes_home
from providers.base import ProviderProfile

from ._client import create_client, list_models, session_for
from ._config import (
    API_KEY_ENV,
    BASE_URL_ENV,
    CACHE_SECRET_ENV,
    CONFIG_REPO_ENV,
    DEFAULT_BASE_URL,
    RELEASE_DIGESTS_ENV,
    VISION_MODEL_ENV,
    default_base_url,
    parse_base_url,
    router_for,
)
from ._errors import ConfigError, classify_api_error

logger = logging.getLogger(__name__)

PROVIDER_NAME = "aptos"
DEFAULT_MODEL = "glm-5.3"
CONTEXT_WINDOW = 262144


def _settings() -> dict[str, str]:
    names = (API_KEY_ENV, BASE_URL_ENV, CACHE_SECRET_ENV, CONFIG_REPO_ENV, RELEASE_DIGESTS_ENV)
    try:
        return {name: get_secret_str(name) for name in names}
    except UnscopedSecretError as error:
        raise ConfigError("Aptos requests require an active Hermes profile") from error


def _profile_home() -> str:
    return current_secret_scope_home() or str(get_hermes_home())


def _base_url(requested: str | None, env: dict[str, str]) -> str:
    configured = default_base_url(env)
    if requested and env[BASE_URL_ENV]:
        if parse_base_url(str(requested)) == parse_base_url(configured):
            return configured
        raise ConfigError(f"the requested router differs from {BASE_URL_ENV} for this profile")
    return str(requested or configured)


class AptosProfile(ProviderProfile):
    """Provider profile whose clients verify the router before the first request."""

    def create_client(self, **client_kwargs: Any) -> Any:
        env = _settings()
        home = _profile_home()
        base_url = _base_url(client_kwargs.pop("base_url", None), env)
        api_key = str(client_kwargs.pop("api_key", None) or "")

        def check_profile(_request: httpx.Request) -> None:
            # Hermes can reuse a client across turns, including its credential and trust policy.
            if _profile_home() != home or _settings() != env:
                raise ConfigError("Aptos profile settings changed. Restart the gateway or CLI.")

        return create_client(
            base_url=base_url,
            api_key=api_key,
            environ=env,
            cache_home=Path(home) if serves_routed_profile() else None,
            check_profile=check_profile,
            **client_kwargs,
        )

    def fetch_models(
        self, *, api_key: str | None = None, base_url: str | None = None, timeout: float = 8.0
    ) -> list[str] | None:
        try:
            env = _settings()
            router = router_for(_base_url(base_url, env), env)
            key = api_key or env[API_KEY_ENV]
            if not key:
                logger.debug("%s: no API key, so no model list", self.name)
                return None
            models = list_models(session_for(router), api_key=key, timeout=timeout)
        except Exception as error:
            logger.warning("%s: the router model list is not available: %s", self.name, error)
            return None
        return [model["id"] for model in models]

    def probe_models(
        self, *, base_url: str, api_key: str | None = None, timeout: float = 5.0
    ) -> tuple[list[str] | None, str, str]:
        resolved = base_url.rstrip("/")
        models = self.fetch_models(api_key=api_key, base_url=base_url, timeout=timeout)
        return models, f"{resolved}/models", resolved

    def get_model_context_length(self, model: str) -> int | None:
        return CONTEXT_WINDOW

    def live_context_length(
        self, model: str, *, api_key: str = "", base_url: str = ""
    ) -> int | None:
        return CONTEXT_WINDOW

    def default_vision_model(self) -> str | None:
        try:
            configured = get_secret_str(VISION_MODEL_ENV).strip()
        except UnscopedSecretError:
            # Multiplex discovery can run before Hermes selects a profile.
            return None
        if configured:
            return configured
        try:
            env = _settings()
            router = router_for(default_base_url(env), env)
            key = env[API_KEY_ENV]
            if not key:
                logger.debug("%s: no API key, so no vision model", self.name)
                return None
            models = list_models(session_for(router), api_key=key)
        except Exception as error:
            logger.warning("%s: no vision model found: %s", self.name, error)
            return None
        for model in models:
            if model.get("multimodal") is True:
                return str(model["id"])
        return None


def build_profile() -> AptosProfile:
    """Build the profile. `APTOS_INFERENCE_BASE_URL` replaces the router URL."""
    try:
        base_url = default_base_url({BASE_URL_ENV: get_secret_str(BASE_URL_ENV)})
    except UnscopedSecretError:
        # Discovery can run before the gateway binds a home. Use only the public default.
        base_url = DEFAULT_BASE_URL
    host, _ = parse_base_url(base_url)
    return AptosProfile(
        name=PROVIDER_NAME,
        display_name="Aptos confidential inference",
        description="Attested router. The plugin verifies the router and pins its TLS key.",
        env_vars=(API_KEY_ENV,),
        base_url=DEFAULT_BASE_URL,
        base_url_env_var=BASE_URL_ENV,
        api_mode="chat_completions",
        auth_type="api_key",
        supports_health_check=False,
        fallback_models=(DEFAULT_MODEL,),
        model_capabilities={
            DEFAULT_MODEL: {"context_window": CONTEXT_WINDOW, "supports_tools": True}
        },
        hostnames=(host,),
        strict_client=True,
        classify_api_error=classify_api_error,
    )

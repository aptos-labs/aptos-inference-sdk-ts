"""The Hermes provider profile `aptos`.

The profile owns every path on which Hermes would send the API key to the router: the chat
clients, the model list, the `/models` probe, and the context-length lookup. Each one goes
through a connection that is pinned to the attested router.
"""

from __future__ import annotations

import logging
import os
from typing import Any

from providers.base import ProviderProfile

from ._client import create_client, known_api_key, list_models, session_for
from ._config import (
    API_KEY_ENV,
    BASE_URL_ENV,
    VISION_MODEL_ENV,
    default_base_url,
    parse_base_url,
    router_for,
)
from ._errors import classify_api_error

logger = logging.getLogger(__name__)

PROVIDER_NAME = "aptos"
DEFAULT_MODEL = "glm-5.3"
CONTEXT_WINDOW = 262144


class AptosProfile(ProviderProfile):
    """Provider profile whose clients verify the router before the first request."""

    def create_client(self, **client_kwargs: Any) -> Any:
        base_url = str(client_kwargs.pop("base_url", None) or self.base_url)
        api_key = str(client_kwargs.pop("api_key", None) or "")
        return create_client(base_url=base_url, api_key=api_key, **client_kwargs)

    def _runtime_base_url(self) -> str:
        """`APTOS_INFERENCE_BASE_URL` at call time, as Hermes reads it, else the profile URL."""
        return os.environ.get(BASE_URL_ENV, "").strip() or self.base_url

    def fetch_models(
        self, *, api_key: str | None = None, base_url: str | None = None, timeout: float = 8.0
    ) -> list[str] | None:
        try:
            router = router_for(base_url or self._runtime_base_url())
            key = api_key or known_api_key(router, os.environ)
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
        configured = os.environ.get(VISION_MODEL_ENV, "").strip()
        if configured:
            return configured
        try:
            router = router_for(self._runtime_base_url())
            key = known_api_key(router, os.environ)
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
    base_url = default_base_url()
    host, _ = parse_base_url(base_url)
    return AptosProfile(
        name=PROVIDER_NAME,
        display_name="Aptos confidential inference",
        description="Attested router. The plugin verifies the router and pins its TLS key.",
        env_vars=(API_KEY_ENV,),
        base_url=base_url,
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

"""OpenAI clients whose HTTP transport is pinned to the attested router."""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable, Mapping
from hashlib import sha256
from pathlib import Path
from typing import Any

import httpx
import openai

from ._cache_secret import resolve_cache_secret
from ._config import API_KEY_ENV, Router, router_for
from ._errors import ConfigError, check_failure
from ._session import RouterSession
from ._transport import AsyncPinnedTransport, PinnedTransport

# The timeout of the Hermes keep-alive client. Hermes ends stalled streams itself, so reads
# have no limit.
HERMES_TIMEOUT = httpx.Timeout(connect=15.0, read=None, write=15.0, pool=10.0)
MODEL_LIST_SECONDS = 10 * 60
FORWARDED = ("timeout", "default_headers", "default_query")

_lock = threading.Lock()
_sessions: dict[Router, RouterSession] = {}
_model_lists: dict[tuple[Router, bytes], tuple[float, list[dict[str, Any]]]] = {}


def session_for(router: Router) -> RouterSession:
    """Return the process-wide session of a router. All clients share its attestation."""
    with _lock:
        session = _sessions.get(router)
        if session is None:
            session = _sessions[router] = RouterSession(router)
        return session


def reset() -> None:
    """Forget all sessions and model lists. For tests."""
    with _lock:
        _sessions.clear()
        _model_lists.clear()


def _check_transport(http_client: object, expected: type) -> Any:
    transport = getattr(http_client, "_transport", None)
    if not isinstance(transport, expected) or getattr(http_client, "_mounts", None):
        raise TypeError(f"the http_client must send through a {expected.__name__}")
    return transport


def _naming_the_check(error: openai.APIConnectionError) -> openai.APIConnectionError | None:
    """A copy of `error` whose message names the failed check, or None when no check failed.

    openai 2.x gives every transport error the message "Connection error.", and Hermes shows
    only that message.
    """
    failure = check_failure(error.__cause__)
    if failure is None or isinstance(error, openai.APITimeoutError):
        return None
    return openai.APIConnectionError(
        message=f"{type(failure).__name__}: {failure}", request=error.request
    )


class AttestedOpenAI(openai.OpenAI):
    """`openai.OpenAI` with a transport that is pinned to the attested router."""

    HERMES_SKIP_TRANSPORT_WRAP = True

    def __init__(self, *, http_client: httpx.Client | None = None, **kwargs: Any) -> None:
        transport: PinnedTransport = _check_transport(http_client, PinnedTransport)
        kwargs.setdefault("base_url", transport.session.router.base_url)
        kwargs["admin_api_key"] = ""
        super().__init__(http_client=http_client, **kwargs)
        self.organization = None
        self.project = None

    def request(self, *args: Any, **kwargs: Any) -> Any:
        try:
            return super().request(*args, **kwargs)
        except openai.APIConnectionError as error:
            named = _naming_the_check(error)
            if named is None:
                raise
            raise named from error.__cause__

    @staticmethod
    def HERMES_ASYNC_CLIENT(sync_client: AttestedOpenAI) -> AttestedAsyncOpenAI:
        """Hermes calls this to turn a sync client into an async one for auxiliary tasks."""
        return async_client_from(sync_client)


class AttestedAsyncOpenAI(openai.AsyncOpenAI):
    """`openai.AsyncOpenAI` with a transport that is pinned to the attested router."""

    HERMES_SKIP_TRANSPORT_WRAP = True

    def __init__(self, *, http_client: httpx.AsyncClient | None = None, **kwargs: Any) -> None:
        transport: AsyncPinnedTransport = _check_transport(http_client, AsyncPinnedTransport)
        kwargs.setdefault("base_url", transport.session.router.base_url)
        kwargs["admin_api_key"] = ""
        super().__init__(http_client=http_client, **kwargs)
        self.organization = None
        self.project = None

    async def request(self, *args: Any, **kwargs: Any) -> Any:
        try:
            return await super().request(*args, **kwargs)
        except openai.APIConnectionError as error:
            named = _naming_the_check(error)
            if named is None:
                raise
            raise named from error.__cause__


def build_client(
    session: RouterSession,
    *,
    api_key: str,
    cache_secret: str,
    check_profile: Callable[[httpx.Request], None] | None = None,
    **client_kwargs: Any,
) -> AttestedOpenAI:
    """Build a client from the keyword arguments that Hermes gives `create_client`."""
    if not api_key:
        raise ConfigError(f"{API_KEY_ENV} is not set")
    forwarded = {key: client_kwargs[key] for key in FORWARDED if client_kwargs.get(key) is not None}
    max_retries = client_kwargs.get("max_retries")
    http_client = httpx.Client(
        transport=PinnedTransport(session, cache_secret),
        event_hooks={"request": [check_profile]} if check_profile else None,
        timeout=HERMES_TIMEOUT,
        follow_redirects=False,
        trust_env=False,
    )
    return AttestedOpenAI(
        api_key=api_key,
        base_url=session.router.base_url,
        http_client=http_client,
        max_retries=0 if max_retries is None else int(max_retries),
        **forwarded,
    )


def create_client(
    *,
    base_url: str,
    api_key: str,
    environ: Mapping[str, str] | None = None,
    cache_home: Path | None = None,
    **kwargs: Any,
) -> AttestedOpenAI:
    """Build a client for the router at `base_url` with the process-wide session."""
    env = os.environ if environ is None else environ
    router = router_for(base_url, env)
    return build_client(
        session_for(router),
        api_key=api_key,
        cache_secret=resolve_cache_secret(environ=env, home=cache_home),
        **kwargs,
    )


def async_client_from(sync_client: AttestedOpenAI) -> AttestedAsyncOpenAI:
    """Build an async client with the same router, key, headers, query and timeouts."""
    transport: PinnedTransport = _check_transport(sync_client._client, PinnedTransport)
    request_hooks = tuple(sync_client._client.event_hooks["request"])

    async def check_profile(request: httpx.Request) -> None:
        for hook in request_hooks:
            hook(request)

    http_client = httpx.AsyncClient(
        event_hooks={"request": [check_profile]},
        transport=AsyncPinnedTransport(transport.session, transport.cache_secret),
        timeout=sync_client._client.timeout,
        follow_redirects=False,
        trust_env=False,
    )
    return AttestedAsyncOpenAI(
        api_key=sync_client.api_key,
        base_url=sync_client.base_url,
        http_client=http_client,
        timeout=sync_client.timeout,
        max_retries=sync_client.max_retries,
        default_headers=dict(sync_client._custom_headers),
        default_query=dict(sync_client._custom_query),
    )


def list_models(
    session: RouterSession, *, api_key: str, timeout: float = 8.0
) -> list[dict[str, Any]]:
    """GET the model list of the router through a pinned connection. Cached for 10 minutes."""
    router = session.router
    cache_key = (router, sha256(api_key.encode()).digest())
    with _lock:
        cached = _model_lists.get(cache_key)
    if cached is not None and time.monotonic() < cached[0]:
        return cached[1]
    headers = {"authorization": f"Bearer {api_key}"} if api_key else {}
    with httpx.Client(
        transport=PinnedTransport(session, ""),
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
    ) as client:
        response = client.get(f"{router.base_url}/models", headers=headers)
        response.raise_for_status()
        data = response.json()
    items = data.get("data") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError("the model list is not a list")
    models = [item for item in items if isinstance(item, dict) and isinstance(item.get("id"), str)]
    with _lock:
        now = time.monotonic()
        for key, (expires, _) in list(_model_lists.items()):
            if expires <= now:
                del _model_lists[key]
        _model_lists[cache_key] = (now + MODEL_LIST_SECONDS, models)
    return models

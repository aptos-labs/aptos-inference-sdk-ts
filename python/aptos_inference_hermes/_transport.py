"""httpx transports that send each request to the attested router only.

Each transport is a real `httpx.HTTPTransport` (or the async one), so the Hermes interrupt
code finds its connection pool at `_pool`.
"""

from __future__ import annotations

import threading

import anyio.to_thread
import httpx

from ._cache_secret import inject_cache_secret
from ._errors import OriginError, PinMismatchError, RedirectRefusedError
from ._session import Attestation, RouterSession
from ._tls import pinned_context


def check_origin(url: httpx.URL, session: RouterSession) -> None:
    """Refuse a request URL that is not on the verified router origin."""
    router = session.router
    if url.userinfo:
        raise OriginError("request URL must not carry userinfo")
    if url.scheme != "https" or url.host != router.host or (url.port or 443) != router.port:
        raise OriginError("request URL is not the verified origin")


def with_cache_secret(request: httpx.Request, secret: str) -> httpx.Request:
    """Return the request with `user_cache_secret` in its JSON body, when the SDK adds it."""
    if secret == "" or not isinstance(request.stream, httpx.ByteStream):
        return request
    try:
        body = request.content.decode("utf-8")
    except UnicodeDecodeError:
        return request
    injected = inject_cache_secret(body, request.url.path, secret)
    if injected is None:
        return request
    try:
        content = injected.encode("utf-8")
    except UnicodeEncodeError:
        return request
    headers = request.headers.copy()
    headers.pop("content-length", None)
    return httpx.Request(
        request.method, request.url, headers=headers, content=content, extensions=request.extensions
    )


def _replayable(request: httpx.Request) -> bool:
    return isinstance(request.stream, httpx.ByteStream)


def _is_redirect(response: httpx.Response) -> bool:
    return 300 <= response.status_code < 400


_REDIRECT = "the enclave refused to be followed to another URL"


class PinnedTransport(httpx.HTTPTransport):
    """Verifies the router before the first request and pins each connection to its key."""

    def __init__(self, session: RouterSession, cache_secret: str) -> None:
        self.session = session
        self.cache_secret = cache_secret
        self._pin: str | None = None
        self._pin_lock = threading.Lock()
        context = pinned_context(session.context_factory(), self._expected_pin)
        super().__init__(verify=context, trust_env=False, retries=0)

    def _expected_pin(self) -> str:
        pin = self._pin
        if pin is None:
            raise PinMismatchError("the router is not verified")
        return pin

    def _use(self, attestation: Attestation) -> None:
        with self._pin_lock:
            if self._pin == attestation.pin:
                return
            previous, self._pin = self._pin, attestation.pin
        if previous is not None:
            self._pool.close()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        check_origin(request.url, self.session)
        request = with_cache_secret(request, self.cache_secret)
        attestation = self.session.current()
        self._use(attestation)
        try:
            response = super().handle_request(request)
        except PinMismatchError:
            self.session.invalidate(attestation)
            if not _replayable(request):
                raise
            self._use(self.session.current())
            response = super().handle_request(request)
        if _is_redirect(response):
            response.close()
            raise RedirectRefusedError(_REDIRECT)
        return response


class AsyncPinnedTransport(httpx.AsyncHTTPTransport):
    """The async form of `PinnedTransport`. It verifies the router in a worker thread."""

    def __init__(self, session: RouterSession, cache_secret: str) -> None:
        self.session = session
        self.cache_secret = cache_secret
        self._pin: str | None = None
        context = pinned_context(session.context_factory(), self._expected_pin)
        super().__init__(verify=context, trust_env=False, retries=0)

    def _expected_pin(self) -> str:
        pin = self._pin
        if pin is None:
            raise PinMismatchError("the router is not verified")
        return pin

    async def _use(self, attestation: Attestation) -> None:
        if self._pin == attestation.pin:
            return
        previous, self._pin = self._pin, attestation.pin
        if previous is not None:
            await self._pool.aclose()

    async def _current(self) -> Attestation:
        return await anyio.to_thread.run_sync(self.session.current)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        check_origin(request.url, self.session)
        request = with_cache_secret(request, self.cache_secret)
        attestation = await self._current()
        await self._use(attestation)
        try:
            response = await super().handle_async_request(request)
        except PinMismatchError:
            self.session.invalidate(attestation)
            if not _replayable(request):
                raise
            await self._use(await self._current())
            response = await super().handle_async_request(request)
        if _is_redirect(response):
            await response.aclose()
            raise RedirectRefusedError(_REDIRECT)
        return response

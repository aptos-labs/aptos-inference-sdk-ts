"""Keep connections for different attested keys in one httpcore pool.

An old connection stays in the pool while its response is open, so Hermes can interrupt it.
httpcore closes the connection once it becomes idle.
"""

from __future__ import annotations

import httpcore

from ._errors import PinMismatchError
from ._session import RouterSession


class _PinnedConnection:
    """Shared selection rules for httpcore's sync and async HTTP/1.1 connections."""

    def __init__(
        self,
        origin: httpcore.Origin,
        session: RouterSession,
        network_backend: httpcore.NetworkBackend | httpcore.AsyncNetworkBackend,
        keepalive_expiry: float | None,
    ) -> None:
        self._session = session
        attestation = session.cached
        self._pin = attestation.pin if attestation is not None else None
        context = attestation.tls_context if attestation is not None else None
        super().__init__(
            origin=origin,
            ssl_context=context,
            network_backend=network_backend,
            keepalive_expiry=keepalive_expiry,
        )

    def _has_current_pin(self) -> bool:
        current = self._session.cached
        return current is not None and current.pin == self._pin

    def is_available(self) -> bool:
        return self._has_current_pin() and super().is_available()

    def has_expired(self) -> bool:
        return super().has_expired() or (self.is_idle() and not self._has_current_pin())

    def _check_before_send(self) -> None:
        # Verification can finish between pool assignment and dispatch. Let httpcore
        # reassign the request before it consumes the body.
        if self._has_current_pin():
            return
        if self._connection is None:
            self._connect_failed = True
        if self._session.cached is None:
            raise PinMismatchError("the router needs a new attestation")
        raise httpcore.ConnectionNotAvailable()


class _Connection(_PinnedConnection, httpcore.HTTPConnection):
    def handle_request(self, request: httpcore.Request) -> httpcore.Response:
        self._check_before_send()
        return super().handle_request(request)


class _AsyncConnection(_PinnedConnection, httpcore.AsyncHTTPConnection):
    async def handle_async_request(self, request: httpcore.Request) -> httpcore.Response:
        self._check_before_send()
        return await super().handle_async_request(request)


class _Pool:
    def __init__(self, session: RouterSession) -> None:
        self._session = session
        # The connection and keepalive limits of httpx.HTTPTransport.
        super().__init__(max_connections=100, max_keepalive_connections=20, keepalive_expiry=5.0)


class PinnedPool(_Pool, httpcore.ConnectionPool):
    def create_connection(self, origin: httpcore.Origin) -> httpcore.HTTPConnection:
        return _Connection(origin, self._session, self._network_backend, self._keepalive_expiry)


class AsyncPinnedPool(_Pool, httpcore.AsyncConnectionPool):
    def create_connection(self, origin: httpcore.Origin) -> httpcore.AsyncHTTPConnection:
        return _AsyncConnection(
            origin, self._session, self._network_backend, self._keepalive_expiry
        )

"""Router attestation: fetch the document, verify it, and keep the attested TLS key.

The rules are the rules of the `tls` transport in `packages/sdk/src/secure-client.ts`.
"""

from __future__ import annotations

import secrets
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx

from ._config import Router
from ._errors import (
    AttestationConnectionError,
    AttestationUnavailableError,
    OriginError,
    PinMismatchError,
    ReleaseNotPinnedError,
)
from ._tls import SpkiRecorder, equal_hex, pinned_context, recording_context

ATTESTATION_PATH = "/.well-known/tinfoil-attestation"
MAX_DOCUMENT_BYTES = 4 * 1024 * 1024
SESSION_SECONDS = 60 * 60
FETCH_TIMEOUT = httpx.Timeout(30.0, connect=15.0)


Verify = Callable[[bytes, bytes, str, int], Any]
Fetch = Callable[[str, Callable[[], ssl.SSLContext]], tuple[bytes, str | None]]


@dataclass(frozen=True)
class Attestation:
    """A verified router: its evidence, its TLS key, and the time when the check expires."""

    evidence: Any
    pin: str
    expires_at: float
    tls_context: ssl.SSLContext


def fetch_document(
    url: str, context_factory: Callable[[], ssl.SSLContext]
) -> tuple[bytes, str | None]:
    """GET the attestation document. Returns it with the TLS key of the connection."""
    recorder = SpkiRecorder()
    transport = httpx.HTTPTransport(
        verify=recording_context(context_factory(), recorder), trust_env=False, retries=0
    )
    with (
        httpx.Client(
            transport=transport, timeout=FETCH_TIMEOUT, follow_redirects=False, trust_env=False
        ) as client,
        client.stream("GET", url) as response,
    ):
        if not 200 <= response.status_code < 300:
            raise AttestationUnavailableError(response.status_code)
        body = bytearray()
        for chunk in response.iter_bytes():
            body += chunk
            if len(body) > MAX_DOCUMENT_BYTES:
                raise OriginError("attestation document exceeds 4 MiB")
    return bytes(body), recorder.fingerprint


def _default_verify() -> Verify:
    from .verifier import verify_router_document

    return verify_router_document


class RouterSession:
    """Verifies one router and caches the result for all clients of the process.

    `current()` verifies again when the check has expired. One thread verifies at a time,
    and the other threads wait for its result.
    """

    def __init__(
        self,
        router: Router,
        *,
        context_factory: Callable[[], ssl.SSLContext] = ssl.create_default_context,
        verify: Verify | None = None,
        fetch: Fetch = fetch_document,
        clock: Callable[[], float] = time.time,
        nonce: Callable[[], bytes] = lambda: secrets.token_bytes(32),
    ) -> None:
        self.router = router
        self.context_factory = context_factory
        self._verify = verify
        self._fetch = fetch
        self._clock = clock
        self._nonce = nonce
        self._lock = threading.Lock()
        self._current: Attestation | None = None

    @property
    def cached(self) -> Attestation | None:
        """Read the current verdict without starting a verification or waiting for network I/O."""
        attestation = self._current
        if attestation is not None and self._clock() < attestation.expires_at:
            return attestation
        return None

    def current(self) -> Attestation:
        """Return the current attestation. Verify the router first when there is none."""
        with self._lock:
            existing = self.cached
            if existing is not None:
                return existing
            self._current = None
            attestation = self._open()
            self._current = attestation
            return attestation

    def invalidate(self, attestation: Attestation) -> None:
        """Drop `attestation` when it is still the current one."""
        with self._lock:
            if self._current is attestation:
                self._current = None

    def _open(self) -> Attestation:
        nonce = self._nonce()
        url = f"{self.router.origin}{ATTESTATION_PATH}?nonce={nonce.hex()}"
        try:
            document, seen = self._fetch(url, self.context_factory)
        except httpx.RequestError as error:
            # httpcore re-raises ConnectError from None at the pool boundary. Its first
            # argument retains the TLS exception that the network backend wrapped.
            cause = error.__cause__
            if isinstance(cause, ssl.SSLCertVerificationError) or (
                cause and any(isinstance(arg, ssl.SSLCertVerificationError) for arg in cause.args)
            ):
                raise OriginError(f"attestation TLS verification failed: {error}") from error
            if isinstance(
                error, httpx.NetworkError | httpx.TimeoutException | httpx.RemoteProtocolError
            ):
                raise AttestationConnectionError(f"attestation request failed: {error}") from error
            raise OriginError(f"attestation request failed: {error}") from error
        verify = self._verify if self._verify is not None else _default_verify()
        evidence = verify(document, nonce, self.router.repo, int(self._clock()))
        tag = self.router.tag
        if tag is not None and evidence.release_tag != tag:
            raise OriginError(f"attested release {evidence.release_tag} is not {tag}")
        digests = self.router.release_digests
        if digests is not None and evidence.release_digest.lower() not in digests:
            raise ReleaseNotPinnedError(evidence.release_digest)
        if seen is None or not equal_hex(seen, evidence.tls_public_key):
            raise OriginError("the attestation connection key is not the attested key")
        expires_at = min(float(evidence.collateral_expires_at), self._clock() + SESSION_SECONDS)
        pin = evidence.tls_public_key

        def expected_pin() -> str:
            current = self.cached
            if current is None or current.pin != pin:
                raise PinMismatchError("the router key changed before the TLS handshake completed")
            return pin

        context = pinned_context(self.context_factory(), expected_pin)
        return Attestation(evidence=evidence, pin=pin, expires_at=expires_at, tls_context=context)

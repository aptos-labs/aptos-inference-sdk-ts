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
from ._errors import AttestationUnavailableError, OriginError, ReleaseNotPinnedError
from ._tls import SpkiRecorder, equal_hex, recording_context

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

    def current(self) -> Attestation:
        """Return the current attestation. Verify the router first when there is none."""
        with self._lock:
            existing = self._current
            if existing is not None and self._clock() < existing.expires_at:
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
        document, seen = self._fetch(url, self.context_factory)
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
        return Attestation(evidence=evidence, pin=evidence.tls_public_key, expires_at=expires_at)

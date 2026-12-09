"""TLS contexts that check the router key inside the handshake.

The check runs after the CA and host name checks of the base context, and before the
connection sends a request byte. httpcore calls `wrap_socket` for a direct TLS connection
and `wrap_bio` for TLS inside TLS. anyio calls `wrap_bio` and then `do_handshake`.
The contexts wrap these methods on the instance, so the check also runs when Hermes has
replaced `ssl.SSLContext` with the truststore context.
"""

from __future__ import annotations

import hashlib
import hmac
import ssl
import threading
from collections.abc import Callable
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from ._errors import OriginError, PinMismatchError


def spki_sha256(certificate_der: bytes) -> str:
    """SHA-256 of the DER SubjectPublicKeyInfo of a certificate, in lower-case hex."""
    public_key = x509.load_der_x509_certificate(certificate_der).public_key()
    spki = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(spki).hexdigest()


def equal_hex(left: str, right: str) -> bool:
    """Compare two hex strings in constant time. A value that is not hex is never equal."""
    try:
        a, b = bytes.fromhex(left), bytes.fromhex(right)
    except ValueError:
        return False
    return len(a) == len(b) and hmac.compare_digest(a, b)


class SpkiRecorder:
    """Keeps the key of the first certificate. A connection with another key fails."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._fingerprint: str | None = None

    @property
    def fingerprint(self) -> str | None:
        return self._fingerprint

    def check(self, certificate_der: bytes | None) -> None:
        fingerprint = spki_sha256(_require(certificate_der))
        with self._lock:
            if self._fingerprint is None:
                self._fingerprint = fingerprint
            elif not equal_hex(self._fingerprint, fingerprint):
                raise OriginError("connection changed certificates")


def recording_context(base: ssl.SSLContext, recorder: SpkiRecorder) -> ssl.SSLContext:
    """Return `base` with a handshake check that records the server key."""
    return _check_after_handshake(base, recorder.check)


def pinned_context(base: ssl.SSLContext, expected: Callable[[], str]) -> ssl.SSLContext:
    """Return `base` with a handshake check against the key that `expected()` returns."""

    def check(certificate_der: bytes | None) -> None:
        if not equal_hex(spki_sha256(_require(certificate_der)), expected()):
            raise PinMismatchError("certificate is not the attested key")

    return _check_after_handshake(base, check)


def _require(certificate_der: bytes | None) -> bytes:
    if not certificate_der:
        raise PinMismatchError("the server sent no certificate")
    return certificate_der


def _check_after_handshake(
    context: ssl.SSLContext, check: Callable[[bytes | None], None]
) -> ssl.SSLContext:
    if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
        raise ValueError("the base context must check the certificate and the host name")
    wrap_socket = context.wrap_socket
    wrap_bio = context.wrap_bio

    def checked_wrap_socket(*args: Any, **kwargs: Any) -> ssl.SSLSocket:
        if kwargs.get("do_handshake_on_connect") is False:
            raise ValueError("the pinned context needs the handshake in wrap_socket")
        sock = wrap_socket(*args, **kwargs)
        try:
            check(sock.getpeercert(binary_form=True))
        except BaseException:
            sock.close()
            raise
        return sock

    def checked_wrap_bio(*args: Any, **kwargs: Any) -> ssl.SSLObject:
        obj = wrap_bio(*args, **kwargs)
        handshake = obj.do_handshake

        def checked_handshake() -> None:
            handshake()
            check(obj.getpeercert(binary_form=True))

        obj.do_handshake = checked_handshake  # type: ignore[method-assign]
        return obj

    context.wrap_socket = checked_wrap_socket  # type: ignore[method-assign]
    context.wrap_bio = checked_wrap_bio  # type: ignore[method-assign]
    return context

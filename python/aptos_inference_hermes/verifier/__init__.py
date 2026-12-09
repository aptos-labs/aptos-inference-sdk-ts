"""A Python port of the TypeScript router verifier in `packages/verifier`.

It accepts and rejects the same attestation documents as the TypeScript code. It uses only the
standard library and `cryptography`, and it makes no network calls.
"""

from __future__ import annotations

from ._error import VerificationCategory, VerificationError
from ._verify import CodeMeasurement, RouterEvidence
from ._verify import verify_router_document as _verify

__all__ = [
    "CodeMeasurement",
    "RouterEvidence",
    "VerificationCategory",
    "VerificationError",
    "verify_router_document",
]


def verify_router_document(document: bytes, nonce: bytes, repo: str, now: float) -> RouterEvidence:
    """Verify a router attestation document and return its evidence.

    `now` is the current time in seconds since the epoch. Raises `VerificationError`.
    """
    try:
        return _verify(document, nonce, repo, now)
    except VerificationError:
        raise
    except Exception as error:
        # Parsing and cryptography libraries can raise their own exceptions. Hermes must
        # treat a failure inside this offline check as a permanent verification failure.
        raise VerificationError("encoding", f"cannot verify router attestation: {error}") from error

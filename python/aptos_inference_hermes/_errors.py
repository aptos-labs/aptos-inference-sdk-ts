"""Errors of the plugin.

No class here derives from `OSError`. httpcore turns an `OSError` raised during the TLS
handshake into a generic connect error, and the transport must still see a pin mismatch.
"""

from __future__ import annotations

from typing import Any

# Statuses of the attestation request that a router restart or an overload can cause.
_TRANSIENT_STATUSES = frozenset({408, 429})

# The Hermes verdict for a failed check that a new attempt cannot pass: end the turn, and do not
# send the request to a fallback provider or rotate the key. For the reason `unknown`, Hermes
# shows its default text and the error message.
FINAL_FAILURE: dict[str, Any] = {
    "reason": "unknown",
    "retryable": False,
    "should_fallback": False,
    "should_rotate_credential": False,
}


class AptosInferenceError(Exception):
    """Base class of the plugin errors."""


class ConfigError(AptosInferenceError):
    """A plugin setting is not valid."""


class OriginError(AptosInferenceError):
    """A request or an attestation does not belong to the configured router."""


class AttestationUnavailableError(OriginError):
    """The router answered the attestation request with an error status."""

    def __init__(self, status_code: int) -> None:
        super().__init__(f"attestation request failed: {status_code}")
        self.status_code = status_code


class AttestationConnectionError(AptosInferenceError):
    """The attestation request failed before the complete document arrived."""


class RedirectRefusedError(AptosInferenceError):
    """The router answered with a redirect. The plugin never follows one."""


class PinMismatchError(AptosInferenceError):
    """The TLS key of a connection is not the attested key."""


class ReleaseNotPinnedError(AptosInferenceError):
    """The attested release digest is not in the accepted list."""

    def __init__(self, release_digest: str) -> None:
        super().__init__(f"attested release digest {release_digest} is not pinned")
        self.release_digest = release_digest


def check_failure(error: BaseException | None) -> Exception | None:
    """Return the plugin or verifier error that caused `error`, else None.

    Follows `__cause__` only. openai 2.x raises its connection error from the transport error,
    and openai 3.x raises the transport error itself.
    """
    from .verifier._error import VerificationError

    for _ in range(8):
        if error is None:
            return None
        if isinstance(error, AptosInferenceError | VerificationError):
            return error
        error = error.__cause__
    return None


def is_permanent(failure: Exception) -> bool:
    """True when the same request cannot pass the check if it is sent again.

    A transport interruption, a pin mismatch or an attestation status of 408, 429 or 5xx
    can clear on a later attempt against the same router.
    """
    if isinstance(failure, PinMismatchError | AttestationConnectionError):
        return False
    if isinstance(failure, AttestationUnavailableError):
        status = failure.status_code
        return not (500 <= status < 600 or status in _TRANSIENT_STATUSES)
    return True


def classify_api_error(error: BaseException, **_: Any) -> dict[str, Any] | None:
    """The `classify_api_error` hook of the Hermes provider profile.

    It classifies attestation and configuration failures. Hermes handles other errors itself.
    """
    failure = check_failure(error)
    if failure is None:
        return None
    if is_permanent(failure):
        return dict(FINAL_FAILURE)
    # Hermes retries transient connection failures on the same provider. An explicit
    # fallback veto also keeps its auxiliary recovery ladder from switching providers.
    return {**FINAL_FAILURE, "reason": "timeout", "retryable": True}

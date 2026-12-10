"""Which failed checks end a Hermes turn, and how the plugin finds them in an error."""

from __future__ import annotations

import httpx
import openai
import pytest

from aptos_inference_hermes._errors import (
    FINAL_FAILURE,
    AttestationConnectionError,
    AttestationUnavailableError,
    ConfigError,
    OriginError,
    PinMismatchError,
    RedirectRefusedError,
    ReleaseNotPinnedError,
    check_failure,
    classify_api_error,
    is_permanent,
)
from aptos_inference_hermes.verifier._error import VerificationError

REQUEST = httpx.Request("POST", "https://router.test/v1/chat/completions")

PERMANENT = [
    ConfigError("APTOS_INFERENCE_RELEASE_DIGESTS has a bad value"),
    OriginError("attested release v2 is not v1"),
    ReleaseNotPinnedError("ab" * 32),
    RedirectRefusedError("the enclave refused to be followed to another URL"),
    VerificationError("dcap", "bad quote"),
    AttestationUnavailableError(302),
    AttestationUnavailableError(401),
    AttestationUnavailableError(404),
]
TRANSIENT = [
    AttestationConnectionError("router disconnected"),
    PinMismatchError("the TLS key of the connection is not the attested key"),
    AttestationUnavailableError(408),
    AttestationUnavailableError(429),
    AttestationUnavailableError(500),
    AttestationUnavailableError(502),
    AttestationUnavailableError(503),
]


def connection_error(cause: BaseException) -> openai.APIConnectionError:
    """The error that openai 2.x raises when the transport raises `cause`."""
    try:
        try:
            raise cause
        except BaseException as error:
            raise openai.APIConnectionError(request=REQUEST) from error
    except openai.APIConnectionError as raised:
        return raised


@pytest.mark.parametrize("failure", PERMANENT, ids=repr)
def test_a_permanent_failure_ends_the_turn(failure: Exception) -> None:
    assert is_permanent(failure)
    for error in (failure, connection_error(failure)):
        verdict = classify_api_error(
            error, status_code=None, error_code="", message="connection error.", body={}, model="m"
        )
        assert verdict == FINAL_FAILURE


@pytest.mark.parametrize("failure", TRANSIENT, ids=repr)
def test_hermes_retries_a_transient_failure(failure: Exception) -> None:
    assert not is_permanent(failure)
    for error in (failure, connection_error(failure)):
        assert classify_api_error(error) == {
            "reason": "timeout",
            "retryable": True,
            "should_fallback": False,
            "should_rotate_credential": False,
        }


def test_the_final_verdict_ends_the_turn_without_fallback_or_key_rotation() -> None:
    assert FINAL_FAILURE == {
        "reason": "unknown",
        "retryable": False,
        "should_fallback": False,
        "should_rotate_credential": False,
    }


def test_each_verdict_is_a_new_dict() -> None:
    verdict = classify_api_error(ConfigError("bad"))
    assert verdict is not None
    verdict["retryable"] = True
    assert FINAL_FAILURE["retryable"] is False


def test_other_errors_are_left_to_hermes() -> None:
    for error in (
        connection_error(httpx.ConnectError("refused")),
        openai.APITimeoutError(request=REQUEST),
        ValueError("bad quote"),
        RuntimeError("Cannot send a request, as the client has been closed."),
    ):
        assert check_failure(error) is None
        assert classify_api_error(error) is None


def test_check_failure_follows_the_cause_chain() -> None:
    failure = ReleaseNotPinnedError("ab" * 32)
    assert check_failure(failure) is failure
    assert check_failure(connection_error(failure)) is failure
    outer = RuntimeError("wrapped twice")
    outer.__cause__ = connection_error(failure)
    assert check_failure(outer) is failure
    assert check_failure(None) is None


def test_check_failure_ignores_the_context_of_another_error() -> None:
    """A timeout while the transport handles a pin mismatch is a timeout, not a mismatch."""
    try:
        try:
            raise PinMismatchError("key changed")
        except PinMismatchError:
            raise httpx.ConnectTimeout("timed out") from None
    except httpx.ConnectTimeout as timeout:
        assert isinstance(timeout.__context__, PinMismatchError)
        assert check_failure(timeout) is None
        assert check_failure(connection_error(timeout)) is None


def test_check_failure_stops_on_a_cause_loop() -> None:
    first, second = RuntimeError("a"), RuntimeError("b")
    first.__cause__, second.__cause__ = second, first
    assert check_failure(first) is None


def test_attestation_unavailable_error() -> None:
    error = AttestationUnavailableError(503)
    assert isinstance(error, OriginError)
    assert error.status_code == 503
    assert str(error) == "attestation request failed: 503"

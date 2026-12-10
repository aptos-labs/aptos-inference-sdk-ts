"""The session with the real verifier, on router documents captured from production.

`fetch` replays a captured document, so these tests need no network. The nonce and the clock are
the values of the capture. The captures are the corpus of the TypeScript verifier.
"""

from __future__ import annotations

import datetime
import re
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from unittest.mock import patch

import pytest

from aptos_inference_hermes._config import Router
from aptos_inference_hermes._errors import (
    FINAL_FAILURE,
    OriginError,
    ReleaseNotPinnedError,
    classify_api_error,
)
from aptos_inference_hermes._session import ATTESTATION_PATH, SESSION_SECONDS, RouterSession
from aptos_inference_hermes.verifier import _dcap, verify_router_document
from aptos_inference_hermes.verifier._error import VerificationError
from tests.conftest import REPO_ROOT

CORPUS = REPO_ROOT / "packages" / "verifier" / "test" / "corpus"


def _epoch(text: str) -> float:
    return datetime.datetime.fromisoformat(text).timestamp()


@dataclass(frozen=True)
class Capture:
    file: str
    nonce: bytes
    repo: str
    now: float
    tag: str
    digest: str

    def document(self) -> bytes:
        return (CORPUS / self.file).read_bytes()

    def tls_public_key(self) -> str:
        evidence = verify_router_document(self.document(), self.nonce, self.repo, int(self.now))
        return str(evidence.tls_public_key)


V0013 = Capture(
    file="router-v0.0.13.json",
    nonce=bytes([0x11]) * 32,
    repo="aptos-labs/confidential-inference-router",
    now=_epoch("2026-11-07T00:54:16+00:00"),
    tag="v0.0.13",
    digest="bed70f58ec1c97a0b829aae6832086bee624ee90b597b33f0c446e842ea38512",
)
V0013_TLS_KEY = "301bc674c8254dbaba3645a7dbcc50f74d777fd467750ecb09e45d6d821edf04"

V0175 = Capture(
    file="router-v0.0.175-aptos.3.json",
    nonce=bytes.fromhex("245b9731c3434bc3a72d409002e3f33edd53725734c2f2d231986ddbbfecf53e"),
    repo="aptos-labs/confidential-model-router",
    now=_epoch("2026-11-12T07:37:00+00:00"),
    tag="v0.0.175-aptos.3",
    digest="bc2d710fc43205a233c73be3576de72b7dcf1415ad2a3537e70c7797118a60d4",
)


class Replay:
    """A `fetch` that returns the captured document and the connection key that it reports."""

    def __init__(self, capture: Capture, connection_key: str | None) -> None:
        self.document = capture.document()
        self.connection_key = connection_key
        self.urls: list[str] = []

    def __call__(
        self, url: str, context_factory: Callable[[], ssl.SSLContext]
    ) -> tuple[bytes, str | None]:
        self.urls.append(url)
        return self.document, self.connection_key


def make_session(
    capture: Capture,
    connection_key: str | None,
    *,
    repo: str | None = None,
    tag: str | None = None,
    digests: tuple[str, ...] | None = None,
    now: float | None = None,
    nonce: bytes | None = None,
) -> tuple[RouterSession, Replay]:
    replay = Replay(capture, connection_key)
    router = Router(
        host="router.test",
        port=443,
        repo=repo or capture.repo,
        tag=tag,
        release_digests=digests,
    )
    session = RouterSession(
        router,
        fetch=replay,
        clock=lambda: capture.now if now is None else now,
        nonce=lambda: capture.nonce if nonce is None else nonce,
    )
    return session, replay


def test_accepts_the_captured_v0013_document() -> None:
    session, replay = make_session(V0013, V0013_TLS_KEY)
    attestation = session.current()
    assert attestation.pin == V0013_TLS_KEY
    assert attestation.evidence.release_tag == V0013.tag
    assert attestation.evidence.release_digest == V0013.digest
    assert replay.urls == [f"https://router.test{ATTESTATION_PATH}?nonce={'11' * 32}"]
    collateral = float(attestation.evidence.collateral_expires_at)
    assert attestation.expires_at == min(collateral, V0013.now + SESSION_SECONDS)


def test_accepts_the_connection_key_in_any_case() -> None:
    session, _ = make_session(V0013, V0013_TLS_KEY.upper())
    assert session.current().pin == V0013_TLS_KEY


def test_rejects_another_connection_key() -> None:
    session, _ = make_session(V0013, "00" * 32)
    with pytest.raises(OriginError, match="attestation connection key is not the attested key"):
        session.current()


def test_rejects_a_connection_without_a_key() -> None:
    session, _ = make_session(V0013, None)
    with pytest.raises(OriginError, match="attestation connection key is not the attested key"):
        session.current()


def test_rejects_a_document_for_another_nonce_and_caches_nothing() -> None:
    session, replay = make_session(V0013, V0013_TLS_KEY, nonce=bytes([0x22]) * 32)
    for _ in range(2):
        with pytest.raises(VerificationError) as caught:
            session.current()
        assert caught.value.category == "envelope"
    assert len(replay.urls) == 2


def test_certificate_parser_failure_ends_the_turn() -> None:
    session, _ = make_session(V0013, V0013_TLS_KEY)
    failure = ValueError("certificate cannot be decoded")
    with (
        patch.object(_dcap, "load_certificate", side_effect=failure),
        pytest.raises(VerificationError, match="certificate cannot be decoded") as caught,
    ):
        session.current()
    assert caught.value.__cause__ is failure
    assert classify_api_error(caught.value) == FINAL_FAILURE


def test_rejects_the_previous_router_repository() -> None:
    session, _ = make_session(V0175, None, repo=V0013.repo)
    with pytest.raises(VerificationError) as caught:
        session.current()
    assert caught.value.category == "provenance"


def test_rejects_expired_collateral() -> None:
    session, _ = make_session(V0013, V0013_TLS_KEY, now=V0013.now + 40 * 24 * 60 * 60)
    with pytest.raises(VerificationError) as caught:
        session.current()
    assert caught.value.category == "dcap"


def test_accepts_the_pinned_tag_and_digest() -> None:
    key = V0175.tls_public_key()
    session, _ = make_session(V0175, key, tag=V0175.tag, digests=("cd" * 32, V0175.digest))
    attestation = session.current()
    assert attestation.pin == key
    assert attestation.evidence.release_digest == V0175.digest


def test_rejects_a_release_that_is_not_pinned() -> None:
    session, _ = make_session(V0175, V0175.tls_public_key(), digests=(V0013.digest,))
    with pytest.raises(ReleaseNotPinnedError) as caught:
        session.current()
    assert caught.value.release_digest == V0175.digest


def test_rejects_another_release_tag() -> None:
    session, _ = make_session(V0175, V0175.tls_public_key(), tag="v0.0.175-aptos.2")
    expected = re.escape(f"attested release {V0175.tag} is not v0.0.175-aptos.2")
    with pytest.raises(OriginError, match=expected):
        session.current()

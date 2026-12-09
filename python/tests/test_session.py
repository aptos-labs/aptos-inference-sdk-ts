from __future__ import annotations

import ssl
import threading
from collections.abc import Callable

import httpx
import pytest

from aptos_inference_hermes._errors import (
    AttestationConnectionError,
    AttestationUnavailableError,
    OriginError,
    ReleaseNotPinnedError,
)
from aptos_inference_hermes._session import (
    ATTESTATION_PATH,
    MAX_DOCUMENT_BYTES,
    SESSION_SECONDS,
    RouterSession,
    fetch_document,
)
from tests.fake_router import DIGEST, TAG, FakeRouter, FakeVerifier, Pki

# OpenSSL and the truststore verifier (once a Hermes test has loaded it) word this differently.
UNTRUSTED = r"CERTIFICATE_VERIFY_FAILED|not trusted|does not match"


class Clock:
    def __init__(self, now: float = 1_800_000_000.5) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def make_session(
    fake_router: FakeRouter,
    pki: Pki,
    verifier: FakeVerifier,
    clock: Callable[[], float] | None = None,
    **router: object,
) -> RouterSession:
    return RouterSession(
        fake_router.config(**router),
        context_factory=pki.client_context,
        verify=verifier,
        clock=clock or Clock(),
    )


def test_verifies_and_returns_the_attested_key(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier
) -> None:
    clock = Clock()
    session = make_session(fake_router, pki, verifier, clock)
    attestation = session.current()
    assert attestation.pin == fake_router.leaf.spki
    assert attestation.evidence.release_tag == TAG
    [request] = fake_router.attestation_requests()
    assert request.method == "GET"
    assert request.path == ATTESTATION_PATH
    [(nonce, repo, now)] = verifier.calls
    assert request.query == {"nonce": [nonce.hex()]}
    assert len(nonce) == 32
    assert repo == "aptos-labs/confidential-model-router"
    assert now == int(clock.now)
    assert "authorization" not in request.headers


def test_each_verification_uses_a_new_nonce(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier
) -> None:
    clock = Clock()
    session = make_session(fake_router, pki, verifier, clock)
    session.current()
    clock.now += SESSION_SECONDS
    session.current()
    nonces = [call[0] for call in verifier.calls]
    assert len(nonces) == 2
    assert nonces[0] != nonces[1]


def test_caches_until_the_check_expires(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier
) -> None:
    clock = Clock()
    session = make_session(fake_router, pki, verifier, clock)
    first = session.current()
    assert first.expires_at == clock.now + SESSION_SECONDS
    clock.now += SESSION_SECONDS - 1
    assert session.current() is first
    clock.now += 1
    second = session.current()
    assert second is not first
    assert len(verifier.calls) == 2


def test_collateral_expiry_shortens_the_check(fake_router: FakeRouter, pki: Pki) -> None:
    clock = Clock()
    verifier = FakeVerifier(collateral_seconds=600)
    session = make_session(fake_router, pki, verifier, clock)
    attestation = session.current()
    assert attestation.expires_at == int(clock.now) + 600


def test_rejects_a_document_for_another_key(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier
) -> None:
    fake_router.claimed_spki = pki.issue().spki
    session = make_session(fake_router, pki, verifier)
    with pytest.raises(OriginError, match="attestation connection key is not the attested key"):
        session.current()


def test_rejects_another_release_tag(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier
) -> None:
    session = make_session(fake_router, pki, verifier, tag="v9.9.9")
    with pytest.raises(OriginError, match=f"attested release {TAG} is not v9.9.9"):
        session.current()


def test_accepts_the_pinned_release_tag(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier
) -> None:
    session = make_session(fake_router, pki, verifier, tag=TAG)
    assert session.current().pin == fake_router.leaf.spki


def test_rejects_a_release_that_is_not_pinned(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier
) -> None:
    session = make_session(fake_router, pki, verifier, release_digests=("cd" * 32,))
    with pytest.raises(ReleaseNotPinnedError) as caught:
        session.current()
    assert caught.value.release_digest == DIGEST


def test_accepts_a_pinned_release_in_any_case(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier
) -> None:
    fake_router.digest = DIGEST.upper()
    session = make_session(fake_router, pki, verifier, release_digests=("cd" * 32, DIGEST))
    assert session.current().pin == fake_router.leaf.spki


@pytest.mark.parametrize("status", [404, 429, 500, 503])
def test_rejects_a_failed_attestation_request(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier, status: int
) -> None:
    fake_router.attestation_status = status
    session = make_session(fake_router, pki, verifier)
    with pytest.raises(AttestationUnavailableError, match=f"attestation request failed: {status}"):
        session.current()
    assert verifier.calls == []


def test_a_failed_attestation_request_is_an_origin_error(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier
) -> None:
    fake_router.attestation_status = 503
    session = make_session(fake_router, pki, verifier)
    with pytest.raises(OriginError) as caught:
        session.current()
    assert isinstance(caught.value, AttestationUnavailableError)
    assert caught.value.status_code == 503


def test_does_not_follow_a_redirect(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier
) -> None:
    fake_router.attestation_status = 302
    fake_router.attestation_headers = {"location": f"{fake_router.base_url}/elsewhere"}
    session = make_session(fake_router, pki, verifier)
    with pytest.raises(AttestationUnavailableError, match="attestation request failed: 302"):
        session.current()
    assert len(fake_router.requests) == 1


def test_rejects_a_document_over_4_mib(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier
) -> None:
    fake_router.padding = MAX_DOCUMENT_BYTES
    session = make_session(fake_router, pki, verifier)
    with pytest.raises(OriginError, match="exceeds 4 MiB"):
        session.current()
    assert verifier.calls == []


def test_accepts_a_document_just_under_4_mib(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier
) -> None:
    fake_router.padding = MAX_DOCUMENT_BYTES - 1024
    session = make_session(fake_router, pki, verifier)
    assert session.current().pin == fake_router.leaf.spki


def test_attestation_network_error_keeps_its_cause(
    fake_router: FakeRouter,
    pki: Pki,
    verifier: FakeVerifier,
) -> None:
    session = make_session(fake_router, pki, verifier)
    fake_router.close()
    with pytest.raises(AttestationConnectionError) as caught:
        session.current()
    assert isinstance(caught.value.__cause__, httpx.ConnectError)


def test_rejects_an_untrusted_certificate(fake_router: FakeRouter, verifier: FakeVerifier) -> None:
    session = make_session(fake_router, Pki(), verifier)
    with pytest.raises(OriginError, match=UNTRUSTED) as caught:
        session.current()
    assert isinstance(caught.value.__cause__, httpx.ConnectError)
    assert fake_router.requests == []


def test_fetch_returns_the_connection_key(fake_router: FakeRouter, pki: Pki) -> None:
    url = f"https://127.0.0.1:{fake_router.port}{ATTESTATION_PATH}?nonce=00"
    document, seen = fetch_document(url, pki.client_context)
    assert seen == fake_router.leaf.spki
    assert b'"nonce": "00"' in document


def test_fetch_ignores_proxy_settings(
    fake_router: FakeRouter, pki: Pki, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:9")
    url = f"https://127.0.0.1:{fake_router.port}{ATTESTATION_PATH}?nonce=00"
    _, seen = fetch_document(url, pki.client_context)
    assert seen == fake_router.leaf.spki


def test_verification_errors_propagate_and_are_not_cached(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier
) -> None:
    verifier.error = ValueError("bad quote")
    session = make_session(fake_router, pki, verifier)
    with pytest.raises(ValueError, match="bad quote"):
        session.current()
    verifier.error = None
    assert session.current().pin == fake_router.leaf.spki
    assert len(verifier.calls) == 2


def test_one_verification_for_concurrent_callers(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier
) -> None:
    session = make_session(fake_router, pki, verifier)
    barrier = threading.Barrier(8)
    results: list[object] = []

    def call() -> None:
        barrier.wait()
        results.append(session.current())

    threads = [threading.Thread(target=call) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(verifier.calls) == 1
    assert len({id(result) for result in results}) == 1


def test_invalidate_drops_only_the_current_attestation(
    fake_router: FakeRouter, pki: Pki, verifier: FakeVerifier
) -> None:
    clock = Clock()
    session = make_session(fake_router, pki, verifier, clock)
    first = session.current()
    clock.now += SESSION_SECONDS
    second = session.current()
    session.invalidate(first)
    assert session.current() is second
    session.invalidate(second)
    assert session.current() is not second
    assert len(verifier.calls) == 3


def test_uses_the_default_context_factory(fake_router: FakeRouter, verifier: FakeVerifier) -> None:
    session = RouterSession(fake_router.config(), verify=verifier)
    assert session.context_factory is ssl.create_default_context

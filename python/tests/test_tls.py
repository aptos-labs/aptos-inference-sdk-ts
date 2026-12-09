from __future__ import annotations

import datetime
import hashlib
import ssl

import anyio
import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from aptos_inference_hermes._errors import OriginError, PinMismatchError
from aptos_inference_hermes._tls import (
    SpkiRecorder,
    equal_hex,
    pinned_context,
    recording_context,
    spki_sha256,
)
from tests.fake_router import FakeRouter, Pki

# OpenSSL and the truststore verifier (once a Hermes test has loaded it) word this differently.
UNTRUSTED = r"CERTIFICATE_VERIFY_FAILED|not trusted|does not match"


def _der_element(data: bytes, offset: int) -> tuple[int, int, int]:
    """Return (tag, start of contents, end of element) of the DER element at `offset`."""
    tag = data[offset]
    length = data[offset + 1]
    start = offset + 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[start : start + count], "big")
        start += count
    return tag, start, start + length


def _raw_spki(certificate_der: bytes) -> bytes:
    """The SubjectPublicKeyInfo bytes as they appear in the certificate."""
    _, cert_start, _ = _der_element(certificate_der, 0)
    _, tbs_start, tbs_end = _der_element(certificate_der, cert_start)
    offset = tbs_start
    fields = []
    while offset < tbs_end:
        tag, _, end = _der_element(certificate_der, offset)
        fields.append((tag, offset, end))
        offset = end
    if fields[0][0] == 0xA0:
        fields = fields[1:]
    _, spki_start, spki_end = fields[5]
    return certificate_der[spki_start:spki_end]


def _self_signed(key: object) -> bytes:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "spki test")])
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())  # type: ignore[attr-defined]
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
    )
    algorithm = None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    certificate = builder.sign(key, algorithm)  # type: ignore[arg-type]
    return certificate.public_bytes(serialization.Encoding.DER)


@pytest.mark.parametrize(
    "key",
    [
        ec.generate_private_key(ec.SECP256R1()),
        ec.generate_private_key(ec.SECP384R1()),
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
        ed25519.Ed25519PrivateKey.generate(),
    ],
    ids=["p256", "p384", "rsa2048", "ed25519"],
)
def test_spki_sha256_hashes_the_certificate_bytes(key: object) -> None:
    der = _self_signed(key)
    assert spki_sha256(der) == hashlib.sha256(_raw_spki(der)).hexdigest()


def test_equal_hex() -> None:
    assert equal_hex("ab" * 32, "AB" * 32)
    assert not equal_hex("ab" * 32, "ab" * 31 + "ac")
    assert not equal_hex("ab" * 32, "ab" * 31)
    assert not equal_hex("zz", "zz")
    assert not equal_hex("", "ab")


def test_recorder_keeps_the_first_key_and_rejects_a_change(pki: Pki) -> None:
    first = x509.load_pem_x509_certificate(pki.issue().cert_pem)
    second = x509.load_pem_x509_certificate(pki.issue().cert_pem)
    recorder = SpkiRecorder()
    recorder.check(first.public_bytes(serialization.Encoding.DER))
    recorder.check(first.public_bytes(serialization.Encoding.DER))
    with pytest.raises(OriginError, match="changed certificates"):
        recorder.check(second.public_bytes(serialization.Encoding.DER))
    assert recorder.fingerprint == spki_sha256(first.public_bytes(serialization.Encoding.DER))


def test_recorder_needs_a_certificate() -> None:
    with pytest.raises(PinMismatchError, match="no certificate"):
        SpkiRecorder().check(None)


def _get(context: ssl.SSLContext, fake_router: FakeRouter) -> httpx.Response:
    transport = httpx.HTTPTransport(verify=context)
    with httpx.Client(transport=transport) as client:
        return client.get(f"{fake_router.base_url}/models")


def test_pinned_context_accepts_the_attested_key(fake_router: FakeRouter, pki: Pki) -> None:
    context = pinned_context(pki.client_context(), lambda: fake_router.leaf.spki)
    assert _get(context, fake_router).status_code == 200
    assert len(fake_router.api_requests()) == 1


def test_pinned_context_refuses_another_key_before_any_request(
    fake_router: FakeRouter, pki: Pki
) -> None:
    context = pinned_context(pki.client_context(), lambda: "00" * 32)
    with pytest.raises(PinMismatchError, match="not the attested key"):
        _get(context, fake_router)
    assert fake_router.connections == 1
    assert fake_router.requests == []


def test_pinned_context_keeps_the_ca_check(fake_router: FakeRouter) -> None:
    other_ca = Pki()
    context = pinned_context(other_ca.client_context(), lambda: fake_router.leaf.spki)
    with pytest.raises(httpx.ConnectError, match=UNTRUSTED):
        _get(context, fake_router)
    assert fake_router.requests == []


def test_pinned_context_keeps_the_host_name_check(fake_router: FakeRouter, pki: Pki) -> None:
    leaf = pki.issue(("other.example",))
    fake_router.leaf = leaf
    fake_router.context = leaf.server_context()
    context = pinned_context(pki.client_context(), lambda: leaf.spki)
    with pytest.raises(httpx.ConnectError, match=UNTRUSTED):
        _get(context, fake_router)
    assert fake_router.requests == []


def test_pinned_context_reads_the_pin_at_each_handshake(fake_router: FakeRouter, pki: Pki) -> None:
    expected = ["00" * 32]
    context = pinned_context(pki.client_context(), lambda: expected[0])
    with pytest.raises(PinMismatchError):
        _get(context, fake_router)
    expected[0] = fake_router.leaf.spki
    assert _get(context, fake_router).status_code == 200


def test_pinned_context_async(fake_router: FakeRouter, pki: Pki) -> None:
    async def get(expected: str) -> int:
        context = pinned_context(pki.client_context(), lambda: expected)
        transport = httpx.AsyncHTTPTransport(verify=context)
        async with httpx.AsyncClient(transport=transport) as client:
            response = await client.get(f"{fake_router.base_url}/models")
            return response.status_code

    with pytest.raises(PinMismatchError):
        anyio.run(get, "00" * 32)
    assert fake_router.requests == []
    assert anyio.run(get, fake_router.leaf.spki) == 200


def test_recording_context_records_the_server_key(fake_router: FakeRouter, pki: Pki) -> None:
    recorder = SpkiRecorder()
    assert _get(recording_context(pki.client_context(), recorder), fake_router).status_code == 200
    assert recorder.fingerprint == fake_router.leaf.spki


def test_base_context_must_check_certificates() -> None:
    context = ssl.create_default_context()
    context.check_hostname = False
    with pytest.raises(ValueError, match="must check"):
        pinned_context(context, lambda: "00")
    context.verify_mode = ssl.CERT_NONE
    with pytest.raises(ValueError, match="must check"):
        pinned_context(context, lambda: "00")


def test_wrap_socket_refuses_a_deferred_handshake(pki: Pki) -> None:
    context = pinned_context(pki.client_context(), lambda: "00")
    with pytest.raises(ValueError, match="handshake"):
        context.wrap_socket(None, do_handshake_on_connect=False)  # type: ignore[arg-type]


def test_pin_check_with_truststore(fake_router: FakeRouter, pki: Pki) -> None:
    """Hermes replaces ssl.SSLContext with the truststore context. The pin must still hold."""
    truststore = pytest.importorskip("truststore")
    context = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=pki.ca_pem.decode())
    good = pinned_context(context, lambda: fake_router.leaf.spki)
    try:
        status = _get(good, fake_router).status_code
    except httpx.ConnectError as error:
        pytest.skip(f"the platform verifier does not trust the test CA here: {error}")
    assert status == 200

    bad_context = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    bad_context.load_verify_locations(cadata=pki.ca_pem.decode())
    bad = pinned_context(bad_context, lambda: "00" * 32)
    before = len(fake_router.requests)
    with pytest.raises(PinMismatchError):
        _get(bad, fake_router)

    async def get_async() -> None:
        async_context = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        async_context.load_verify_locations(cadata=pki.ca_pem.decode())
        transport = httpx.AsyncHTTPTransport(
            verify=pinned_context(async_context, lambda: "00" * 32)
        )
        async with httpx.AsyncClient(transport=transport) as client:
            await client.get(f"{fake_router.base_url}/models")

    with pytest.raises(PinMismatchError):
        anyio.run(get_async)
    assert len(fake_router.requests) == before

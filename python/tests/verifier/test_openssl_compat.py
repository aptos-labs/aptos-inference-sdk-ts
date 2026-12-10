"""Python-only tests for the OpenSSL and `@peculiar/x509` behavior that the port copies.

Node 22.22.0 (OpenSSL 3.5.4, macOS arm64) and the TypeScript CRL reader gave each expected
result here.
"""

from __future__ import annotations

import base64
import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from aptos_inference_hermes.verifier import VerificationError
from aptos_inference_hermes.verifier._dcap import read_crl
from aptos_inference_hermes.verifier._der import parse_der, sequence
from aptos_inference_hermes.verifier._x509 import encode_tlv, load_certificate, public_key

KEY = ec.generate_private_key(ec.SECP256R1())
NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "abcd")])
START = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
CERT = (
    x509.CertificateBuilder()
    .subject_name(NAME)
    .issuer_name(NAME)
    .public_key(KEY.public_key())
    .serial_number(1)
    .not_valid_before(START)
    .not_valid_after(START + datetime.timedelta(days=30))
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .sign(KEY, hashes.SHA256())
)
DER = CERT.public_bytes(serialization.Encoding.DER)
PEM = CERT.public_bytes(serialization.Encoding.PEM)


def loads(data: bytes) -> bool:
    try:
        load_certificate(data)
    except ValueError:
        return False
    return True


def with_subject_value(tag: int, content: bytes) -> bytes:
    """The certificate with a new 4-byte value for the subject common name."""
    marker = bytes.fromhex("550403") + b"\x0c\x04abcd"
    at = DER.rindex(marker) + 3
    return DER[:at] + bytes([tag, len(content)]) + content + DER[at + 6 :]


PLAIN = b"\x00\x00\x00A"


@pytest.mark.parametrize(
    ("tag", "content", "expected"),
    [
        (0x0C, PLAIN, True),
        (0x2C, b"\x04\x02\x00A", True),
        (0x1D, PLAIN, True),
        (0x30, b"\x04\x02\x00A", True),
        (0x10, PLAIN, False),
        (0x1A, PLAIN, False),
        (0x02, PLAIN, False),
        (0x8C, PLAIN, False),
        (0x03, b"\x07\x00\x00A", True),
        (0x03, b"\x08\x00\x00A", False),
        (0x2C, b"\x04\x02\xffA", False),
        (0x1E, b"\xd8\x3d\xde\x00", False),
    ],
)
def test_reads_a_name_value_as_openssl_does(tag: int, content: bytes, expected: bool) -> None:
    assert loads(with_subject_value(tag, content)) is expected


LINES = PEM.split(b"\n")
BEGIN, BODY, END = LINES[0], LINES[1:-2], LINES[-2]
B64 = base64.b64encode(DER)


def pem(*lines: bytes) -> bytes:
    return b"\n".join([*lines, b""])


PEM_CASES = {
    "plain": (PEM, True),
    "trailing spaces, tabs and CR": (pem(*(line + b" \t\r" for line in LINES[:-1])), True),
    "UTF-8 BOM before BEGIN": (b"\xef\xbb\xbf" + PEM, True),
    "text before BEGIN": (b"some text\n" + PEM, True),
    "vertical tab instead of newline after BEGIN": (BEGIN + b"\x0b" + b"\n".join(LINES[1:]), False),
    "header line": (pem(BEGIN, b"Proc-Type: 4,ENCRYPTED", b"", *BODY, END), False),
    "blank line after BEGIN": (pem(BEGIN, b"", *BODY, END), True),
    "two blank lines after BEGIN": (pem(BEGIN, b"", b"", *BODY, END), False),
    "76-character lines": (
        pem(BEGIN, *(B64[i : i + 76] for i in range(0, len(B64), 76)), END),
        True,
    ),
    "76-character lines after a blank line": (
        pem(BEGIN, b"", *(B64[i : i + 76] for i in range(0, len(B64), 76)), END),
        False,
    ),
    "one long line": (pem(BEGIN, B64, END), True),
    "X509 CERTIFICATE label": (PEM.replace(b" CERTIFICATE-", b" X509 CERTIFICATE-"), True),
    "TRUSTED CERTIFICATE label": (PEM.replace(b" CERTIFICATE-", b" TRUSTED CERTIFICATE-"), True),
    "another block first": (b"-----BEGIN OTHER-----\nAAAA\n-----END OTHER-----\n" + PEM, True),
    "mismatched END label": (PEM.replace(b"END CERTIFICATE", b"END OTHER"), False),
    "padding inside the body": (pem(BEGIN, BODY[0][:-2] + b"==", *BODY[1:], END), False),
    "NUL in a body line": (
        pem(BEGIN, BODY[0][:20] + b"\x00" + BODY[0][21:], *BODY[1:], END),
        False,
    ),
    "space inside a body line": (
        pem(BEGIN, BODY[0][:20] + b" " + BODY[0][20:], *BODY[1:], END),
        True,
    ),
    "minus sign in a body line": (
        pem(BEGIN, BODY[0][:20] + b"-" + BODY[0][20:], *BODY[1:], END),
        False,
    ),
    "bytes after the certificate": (pem(BEGIN, base64.b64encode(DER + b"\x05\x00"), END), False),
    "no newline after END": (PEM[:-1], True),
    "high byte after END": (PEM[:-1] + b"\x85", True),
    "carriage returns only": (PEM.replace(b"\n", b"\r"), False),
}


@pytest.mark.parametrize("case", PEM_CASES)
def test_reads_pem_as_openssl_does(case: str) -> None:
    data, expected = PEM_CASES[case]
    assert loads(data) is expected


def test_reads_der_with_bytes_after_the_certificate() -> None:
    assert loads(DER + b"\x05\x00")


class TestCrlOuterAlgorithm:
    CRL = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(NAME)
        .last_update(START)
        .next_update(START + datetime.timedelta(days=1))
        .add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(7).revocation_date(START).build()
        )
        .sign(KEY, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )
    NOW = (START + datetime.timedelta(hours=1)).timestamp()

    def with_outer_algorithm(self, algorithm: bytes) -> bytes:
        top = parse_der(self.CRL)
        tbs, _, signature = sequence(top)
        body = top.value
        return encode_tlv(
            0x30, body[tbs.start : tbs.end] + algorithm + body[signature.start : signature.end]
        )

    def test_reads_a_crl_whose_outer_algorithm_is_another_oid(self) -> None:
        crl = read_crl(
            self.with_outer_algorithm(bytes.fromhex("300a06082a8648cf3d040302")),
            public_key(CERT),
            CERT,
            self.NOW,
        )
        assert crl.serials == [7]

    def test_rejects_an_outer_oid_without_its_last_byte(self) -> None:
        with pytest.raises(VerificationError) as caught:
            read_crl(
                self.with_outer_algorithm(bytes.fromhex("300906072a8648ce3d0483")),
                public_key(CERT),
                CERT,
                self.NOW,
            )
        assert (caught.value.category, caught.value.message) == ("dcap", "malformed CRL")

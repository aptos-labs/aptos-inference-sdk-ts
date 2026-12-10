"""Node.js `crypto` and `X509Certificate` behavior, built on `cryptography`.

The TypeScript verifier calls `X509Certificate.verify` (OpenSSL `X509_verify`),
`X509Certificate.checkIssued` (OpenSSL `X509_check_issued`) and `crypto.verify("sha256", ...)`.
The functions here give the same answers. Name matching uses the canonical form of OpenSSL
`X509_NAME_cmp`: case and runs of white space in text values do not count.
"""

from __future__ import annotations

from typing import TypeAlias, TypeVar

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed448,
    ed25519,
    padding,
    rsa,
    x448,
    x25519,
)

from ._der import Der, parse_der
from ._error import VerificationError

PublicKey: TypeAlias = (
    ec.EllipticCurvePublicKey
    | rsa.RSAPublicKey
    | ed25519.Ed25519PublicKey
    | ed448.Ed448PublicKey
    | x25519.X25519PublicKey
    | x448.X448PublicKey
)
# Node also loads DSA keys. This port refuses them: `cryptography` 51 deprecates DSA and a later
# release removes it, and no Intel or Sigstore certificate uses DSA.
_KEY_TYPES = (
    ec.EllipticCurvePublicKey,
    rsa.RSAPublicKey,
    ed25519.Ed25519PublicKey,
    ed448.Ed448PublicKey,
    x25519.X25519PublicKey,
    x448.X448PublicKey,
)

_EXTENSION_ERRORS = (ValueError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType)
_E = TypeVar("_E", bound=x509.ExtensionType)


def load_certificate(data: bytes) -> x509.Certificate:
    """`new X509Certificate(data)`.

    Node tries `PEM_read_bio_X509_AUX` first and then `d2i_X509_bio`. The PEM reader and the
    DER rules below follow OpenSSL, because the `cryptography` PEM reader accepts text that
    OpenSSL rejects.
    """
    der = _pem_certificate_der(data)
    if der is not None:
        cert = _load_der(der, whole=True)
        if cert is not None:
            return cert
    cert = _load_der(data, whole=False)
    if cert is None:
        raise ValueError("the certificate cannot be decoded")
    return cert


def _load_der(data: bytes, *, whole: bool) -> x509.Certificate | None:
    """`d2i_X509_AUX` (`whole`: no bytes may follow) or `d2i_X509_bio` (one object is read).

    OpenSSL also converts every name to its canonical form while it decodes, so a name with a
    string that is not valid fails here, as in OpenSSL.
    """
    try:
        top = parse_der(data)
    except VerificationError:
        return None
    if whole and top.end != len(data):
        return None
    try:
        cert = x509.load_der_x509_certificate(data[: top.end])
        for name in _tbs_names(cert):
            _canonical_name(name)
    except (ValueError, IndexError, VerificationError, x509.InvalidVersion):
        return None
    return cert


_PEM_NAMES = (b"TRUSTED CERTIFICATE", b"CERTIFICATE", b"X509 CERTIFICATE")
_LINE_LIMIT = 254
_BASE64_DIGITS = {
    byte: index
    for index, byte in enumerate(
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    )
}
_B64_WS = 0xE0
_B64_EOLN = 0xF0
_B64_CR = 0xF1
_B64_EOF = 0xF2
_B64_ERROR = 0xFF


def _pem_certificate_der(data: bytes) -> bytes | None:
    """The DER that `PEM_read_bio_X509_AUX` reads, or None where OpenSSL fails."""
    position = 0
    while True:
        result = _pem_read(data, position)
        if result is None:
            return None
        name, header, body, position = result
        if name in _PEM_NAMES:
            # A header must name a cipher, and the decryption then needs a password.
            return None if header else body


def _c_string(data: bytes) -> bytes:
    return data.split(b"\x00", 1)[0]


def _bio_gets(data: bytes, position: int) -> tuple[bytes, int]:
    """`BIO_gets(bio, buf, 255)` on a memory BIO."""
    end = min(len(data), position + _LINE_LIMIT)
    newline = data.find(b"\n", position, end)
    if newline >= 0:
        end = newline + 1
    return data[position:end], end


def _sanitize_line(line: bytes, first_call: bool) -> bytes:
    """OpenSSL `sanitize_line` with `PEM_FLAG_EAY_COMPATIBLE`, where `char` is signed.

    It drops trailing bytes at or below a space and bytes from 0x80 up, then adds one newline.
    """
    if first_call and len(line) > 3 and line.startswith(b"\xef\xbb\xbf"):
        line = line[3:]
    end = len(line)
    while end > 0 and (line[end - 1] <= 0x20 or line[end - 1] >= 0x80):
        end -= 1
    return line[:end] + b"\n"


def _pem_read(data: bytes, position: int) -> tuple[bytes, bytes, bytes, int] | None:
    """OpenSSL `PEM_read_bio_ex`: the name, header, decoded body and next position."""
    first_call = True
    while True:
        chunk, position = _bio_gets(data, position)
        if not chunk:
            return None
        line = _sanitize_line(chunk, first_call)
        first_call = False
        if line[:11] == b"-----BEGIN " and line[-6:] == b"-----\n" and len(line) >= 17:
            break
    name = _c_string(line[11:-6])
    header = bytearray()
    body = bytearray()
    target = header
    state = "maybe"
    partial = False
    short_line = False
    while True:
        chunk, position = _bio_gets(data, position)
        if not chunk:
            return None
        previous_partial = partial
        partial = len(chunk) == _LINE_LIMIT and chunk[-1] != 0x0A
        if state == "maybe" and b":" in chunk:
            state = "header"
        line = _sanitize_line(chunk, False)
        if line[0] == 0x0A:
            if not previous_partial:
                if state == "post":
                    return None
                state = "post"
                target = body
            continue
        if line[:9] == b"-----END ":
            rest = line[9:]
            if rest[: len(name)] != name or rest[len(name) : len(name) + 6] != b"-----\n":
                return None
            if state == "maybe":
                header, body = body, header
            break
        if short_line:
            return None
        target += _c_string(line)
        if state == "post":
            if len(line) > 65:
                return None
            if len(line) < 65:
                short_line = True
    if not body:
        return None
    decoded = _evp_decode(bytes(body))
    if decoded is None:
        return None
    return name, _c_string(bytes(header)), decoded, position


def _ascii_to_bin(byte: int) -> int:
    """The OpenSSL `data_ascii2bin` table."""
    if byte in (0x09, 0x20):
        return _B64_WS
    if byte == 0x0A:
        return _B64_EOLN
    if byte == 0x0D:
        return _B64_CR
    if byte == 0x2D:
        return _B64_EOF
    if byte == 0x3D:
        return 0
    return _BASE64_DIGITS.get(byte, _B64_ERROR)


def _is_base64(value: int) -> bool:
    return (value | 0x13) != 0xF3


def _decode_block(chars: list[int]) -> bytes:
    bits = 0
    for char in chars:
        bits = (bits << 6) | _ascii_to_bin(char)
    return bits.to_bytes(len(chars) // 4 * 3, "big")


def _evp_decode(data: bytes) -> bytes | None:
    """`EVP_DecodeUpdate` and `EVP_DecodeFinal` over the whole body, or None on an error."""
    out = bytearray()
    chars: list[int] = []
    padding = 0
    for byte in data:
        value = _ascii_to_bin(byte)
        if value == _B64_ERROR:
            return None
        if byte == 0x3D:
            padding += 1
        elif padding > 0 and _is_base64(value):
            return None
        if padding > 2:
            return None
        if value == _B64_EOF:
            break
        if _is_base64(value):
            chars.append(byte)
        if len(chars) == 64:
            out += _decode_block(chars)[: 48 - padding]
            chars = []
    if chars and len(chars) % 4 == 0:
        block = _decode_block(chars)
        if padding > len(block):
            return None
        out += block[: len(block) - padding]
        chars = []
    # `EVP_DecodeFinal` fails when characters of an incomplete group remain.
    if chars:
        return None
    return bytes(out)


def load_spki(data: bytes) -> PublicKey:
    """`createPublicKey({ key: data, format: "der", type: "spki" })`."""
    key = serialization.load_der_public_key(data)
    if not isinstance(key, _KEY_TYPES):
        raise ValueError("unsupported public key type")
    return key


def public_key(cert: x509.Certificate) -> PublicKey:
    key = cert.public_key()
    if not isinstance(key, _KEY_TYPES):
        raise ValueError("unsupported public key type")
    return key


def raw(cert: x509.Certificate) -> bytes:
    """`X509Certificate.raw`: the DER encoding."""
    return cert.public_bytes(serialization.Encoding.DER)


def spki(key: PublicKey) -> bytes:
    return key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def keys_equal(left: PublicKey, right: PublicKey) -> bool:
    """`KeyObject.equals`."""
    return spki(left) == spki(right)


def not_before(cert: x509.Certificate) -> float:
    """`Date.parse(cert.validFrom) / 1000`."""
    return cert.not_valid_before_utc.timestamp()


def not_after(cert: x509.Certificate) -> float:
    """`Date.parse(cert.validTo) / 1000`."""
    return cert.not_valid_after_utc.timestamp()


def serial(cert: x509.Certificate) -> int:
    """`BigInt("0x" + cert.serialNumber)`. Node prints a negative serial with a minus sign,
    which `BigInt` rejects."""
    if cert.serial_number < 0:
        raise ValueError("negative certificate serial number")
    return cert.serial_number


def unsigned_serial(value: int) -> int:
    """The DER content octets of an INTEGER read as an unsigned number, as `@peculiar/x509`
    reports a CRL entry serial."""
    if value >= 0:
        return value
    size = (~value).bit_length() // 8 + 1
    return value + (1 << (8 * size))


def verify_sha256(key: PublicKey, data: bytes, signature: bytes) -> bool:
    """`crypto.verify("sha256", data, key, signature)`.

    Node raises for Ed25519 and Ed448 keys, because they take no digest name, and for X25519
    and X448 keys, because they cannot sign.
    """
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        elif isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise ValueError("invalid digest for this key type")
    except InvalidSignature:
        return False
    return True


def cert_verify(cert: x509.Certificate, key: PublicKey) -> bool:
    """`X509Certificate.verify(key)`: OpenSSL `X509_verify`."""
    try:
        der = raw(cert)
        top = parse_der(der)
        outer = _children(top)
        tbs_fields = _children(outer[0])
        inner = tbs_fields[2] if tbs_fields[0].tag == 0xA0 else tbs_fields[1]
        if _tlv_of(outer[0], inner) != _tlv_of(top, outer[1]):
            return False
        params = cert.signature_algorithm_parameters
        hash_algorithm = cert.signature_hash_algorithm
    except (VerificationError, IndexError, UnsupportedAlgorithm, ValueError):
        return False
    tbs = cert.tbs_certificate_bytes
    signature = cert.signature
    oid = cert.signature_algorithm_oid
    try:
        if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(params, ec.ECDSA):
            key.verify(signature, tbs, params)
        elif isinstance(key, rsa.RSAPublicKey) and isinstance(
            params, (padding.PKCS1v15, padding.PSS)
        ):
            if hash_algorithm is None:
                return False
            key.verify(signature, tbs, params, hash_algorithm)
        elif (
            isinstance(key, ed25519.Ed25519PublicKey) and oid == x509.SignatureAlgorithmOID.ED25519
        ) or (isinstance(key, ed448.Ed448PublicKey) and oid == x509.SignatureAlgorithmOID.ED448):
            key.verify(signature, tbs)
        else:
            return False
    except InvalidSignature:
        return False
    return True


def check_issued(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    """`cert.checkIssued(issuer)`: OpenSSL `X509_check_issued(issuer, cert) == X509_V_OK`.

    The checks: the issuer name, the authority key identifier, the signature algorithm against
    the issuer key type, and the key usage of the issuer.
    """
    try:
        cert_issuer, _ = _tbs_names(cert)
        issuer_issuer, issuer_subject = _tbs_names(issuer)
    except (VerificationError, IndexError):
        return False
    if not _names_equal(issuer_subject, cert_issuer):
        return False
    try:
        cert_extensions = cert.extensions
        issuer_extensions = issuer.extensions
    except _EXTENSION_ERRORS:
        return False
    akid = _extension(cert_extensions, x509.AuthorityKeyIdentifier)
    if akid is not None:
        skid = _extension(issuer_extensions, x509.SubjectKeyIdentifier)
        if (
            akid.key_identifier is not None
            and skid is not None
            and akid.key_identifier != skid.digest
        ):
            return False
        if (
            akid.authority_cert_serial_number is not None
            and akid.authority_cert_serial_number != issuer.serial_number
        ):
            return False
        for general_name in akid.authority_cert_issuer or []:
            if isinstance(general_name, x509.DirectoryName):
                if not _names_equal(general_name.value.public_bytes(), issuer_issuer):
                    return False
                break
    try:
        issuer_key = issuer.public_key()
    except (ValueError, UnsupportedAlgorithm):
        return False
    if not _signature_matches_key(cert, issuer_key):
        return False
    usage = _extension(issuer_extensions, x509.KeyUsage)
    if usage is not None:
        proxy = any(item.oid.dotted_string == _PROXY_CERT_INFO for item in cert_extensions)
        if proxy:
            return bool(usage.digital_signature)
        return bool(usage.key_cert_sign)
    return True


def name_key(name: x509.Name) -> list[list[tuple[str, object]]]:
    """The parts of a name that the `@peculiar/x509` name text shows: type and text, in order."""
    return [[(item.oid.dotted_string, item.value) for item in rdn] for rdn in name.rdns]


_PROXY_CERT_INFO = "1.3.6.1.5.5.7.1.14"

# Signature algorithm OID -> the key type that OpenSSL `check_sig_alg_match` expects.
_SIGNATURE_KEY_TYPES = {
    **dict.fromkeys(
        (
            "1.2.840.10045.4.1",
            "1.2.840.10045.4.3.1",
            "1.2.840.10045.4.3.2",
            "1.2.840.10045.4.3.3",
            "1.2.840.10045.4.3.4",
            "2.16.840.1.101.3.4.3.9",
            "2.16.840.1.101.3.4.3.10",
            "2.16.840.1.101.3.4.3.11",
            "2.16.840.1.101.3.4.3.12",
        ),
        "ec",
    ),
    **dict.fromkeys(
        (
            "1.2.840.113549.1.1.2",
            "1.2.840.113549.1.1.3",
            "1.2.840.113549.1.1.4",
            "1.2.840.113549.1.1.5",
            "1.2.840.113549.1.1.10",
            "1.2.840.113549.1.1.11",
            "1.2.840.113549.1.1.12",
            "1.2.840.113549.1.1.13",
            "1.2.840.113549.1.1.14",
            "1.2.840.113549.1.1.15",
            "1.2.840.113549.1.1.16",
            "1.3.14.3.2.29",
            "2.16.840.1.101.3.4.3.13",
            "2.16.840.1.101.3.4.3.14",
            "2.16.840.1.101.3.4.3.15",
            "2.16.840.1.101.3.4.3.16",
        ),
        "rsa",
    ),
    "1.3.101.112": "ed25519",
    "1.3.101.113": "ed448",
}

_KEY_CLASSES: dict[str, type] = {
    "ec": ec.EllipticCurvePublicKey,
    "rsa": rsa.RSAPublicKey,
    "ed25519": ed25519.Ed25519PublicKey,
    "ed448": ed448.Ed448PublicKey,
}


def _signature_matches_key(cert: x509.Certificate, key: object) -> bool:
    kind = _SIGNATURE_KEY_TYPES.get(cert.signature_algorithm_oid.dotted_string)
    return kind is not None and isinstance(key, _KEY_CLASSES[kind])


def _extension(extensions: x509.Extensions, kind: type[_E]) -> _E | None:
    for item in extensions:
        if isinstance(item.value, kind):
            return item.value
    return None


def _children(der: Der) -> list[Der]:
    out: list[Der] = []
    offset = 0
    while offset < len(der.value):
        child = parse_der(der.value, offset)
        out.append(child)
        offset = child.end
    return out


def _tlv_of(parent: Der, child: Der) -> bytes:
    return parent.value[child.start : child.end]


def _tbs_names(cert: x509.Certificate) -> tuple[bytes, bytes]:
    """The issuer and subject Name TLVs of the certificate."""
    top = parse_der(raw(cert))
    tbs = _children(top)[0]
    fields = _children(tbs)
    base = 1 if fields[0].tag == 0xA0 else 0
    return _tlv_of(tbs, fields[base + 2]), _tlv_of(tbs, fields[base + 4])


def _names_equal(left: bytes, right: bytes) -> bool:
    """OpenSSL `X509_NAME_cmp(left, right) == 0`."""
    try:
        left_canon = _canonical_name(left)
        right_canon = _canonical_name(right)
    except (VerificationError, IndexError, UnicodeError, ValueError):
        return False
    return left_canon == right_canon


_ASCII_SPACE = frozenset(b" \t\n\x0b\x0c\r")


def _canonical_name(name: bytes) -> list[list[bytes]]:
    """OpenSSL `x509_name_canon`: each RDN as its sorted, canonical entries."""
    out: list[list[bytes]] = []
    for rdn in _children(parse_der(name)):
        entries: list[bytes] = []
        for entry in _children(rdn):
            parts = _children(entry)
            oid = _tlv_of(entry, parts[0])
            value = parts[1]
            kind, content = _name_value(value)
            if kind in _CANONICAL_TYPES:
                body = encode_tlv(0x0C, _canonical_text(_to_utf8(kind, content)))
            elif kind == _SEQUENCE:
                body = _tlv_of(entry, value)
            else:
                body = encode_tlv(kind, content)
            entries.append(encode_tlv(0x30, oid + body))
        out.append(sorted(entries))
    return out


_CANONICAL_TYPES = frozenset((0x0C, 0x13, 0x14, 0x16, 0x1A, 0x1C, 0x1E))
_SEQUENCE = 0x10
# The universal tags of OpenSSL `ASN1_PRINTABLE`, the type of a name attribute value.
_NAME_VALUE_TAGS = frozenset((3, 7, 8, 9, 11, 12, 13, 14, 15, 16, 18, 19, 20, 22, 28, 29, 30))
_STRING_NEST_LIMIT = 5


def _name_value(value: Der) -> tuple[int, bytes]:
    """The type and content that OpenSSL decodes for a name attribute value.

    Raises `ValueError` where the OpenSSL decoder fails.
    """
    if value.tag & 0xC0:
        raise ValueError("a name value must have a universal tag")
    kind = value.tag & 0x1F
    if kind not in _NAME_VALUE_TAGS:
        raise ValueError("the name value type is not accepted")
    constructed = bool(value.tag & 0x20)
    if kind == _SEQUENCE:
        if not constructed:
            raise ValueError("a SEQUENCE must be constructed")
        return kind, value.value
    content = _collect(value.value, 0) if constructed else value.value
    if kind == 0x03:
        if not content or content[0] > 7:
            raise ValueError("bad BIT STRING")
        if len(content) > 1:
            content = content[:-1] + bytes([content[-1] & (0xFF << content[0]) & 0xFF])
    return kind, content


def _collect(data: bytes, depth: int) -> bytes:
    """OpenSSL `asn1_collect`: the content of a constructed string, in definite-length form."""
    out = bytearray()
    offset = 0
    while offset < len(data):
        child = parse_der(data, offset)
        if child.tag == 0 and child.end - child.start == 2:
            raise ValueError("unexpected end-of-contents")
        if child.tag & 0x20:
            if depth >= _STRING_NEST_LIMIT:
                raise ValueError("constructed string is nested too deep")
            out += _collect(child.value, depth + 1)
        else:
            out += child.value
        offset = child.end
    return bytes(out)


def _to_utf8(tag: int, data: bytes) -> bytes:
    """OpenSSL `ASN1_STRING_to_UTF8`."""
    if tag == 0x0C:
        data.decode("utf-8")
        return data
    if tag in (0x1E, 0x1C):
        size = 2 if tag == 0x1E else 4
        if len(data) % size:
            raise ValueError("bad BMPString or UniversalString length")
        codes = [int.from_bytes(data[i : i + size], "big") for i in range(0, len(data), size)]
        # OpenSSL reads a BMPString as UCS-2, so a surrogate unit is not valid.
        if any(code > 0x10FFFF or 0xD800 <= code <= 0xDFFF for code in codes):
            raise ValueError("BMPString or UniversalString value is not valid")
        return "".join(chr(code) for code in codes).encode("utf-8")
    return data.decode("latin-1").encode("utf-8")


def _canonical_text(data: bytes) -> bytes:
    """OpenSSL `asn1_string_canon`: trim and fold ASCII white space, lower-case ASCII letters."""
    start, end = 0, len(data)
    while start < end and data[start] in _ASCII_SPACE:
        start += 1
    while end > start and data[end - 1] in _ASCII_SPACE:
        end -= 1
    out = bytearray()
    index = start
    while index < end:
        byte = data[index]
        if byte & 0x80:
            out.append(byte)
            index += 1
        elif byte in _ASCII_SPACE:
            out.append(0x20)
            while index < end and data[index] in _ASCII_SPACE:
                index += 1
        else:
            out.append(byte + 0x20 if 0x41 <= byte <= 0x5A else byte)
            index += 1
    return bytes(out)


def encode_tlv(tag: int, content: bytes) -> bytes:
    """One DER TLV with a short-form tag."""
    size = len(content)
    if size < 0x80:
        return bytes([tag, size]) + content
    length = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + content

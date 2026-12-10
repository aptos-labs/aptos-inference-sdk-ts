"""Byte helpers: hashes, strict base64 and hex, and ECDSA signature encoding. Port of `bytes.ts`."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re

from ._error import fail

_BASE64 = re.compile(r"[A-Za-z0-9+/]*={0,2}")
_LOWER_HEX = re.compile(r"[0-9a-f]+")
_P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hex_of(data: bytes) -> str:
    return data.hex()


def equal_bytes(left: bytes, right: bytes) -> bool:
    if len(left) != len(right):
        return False
    return hmac.compare_digest(left, right)


def decode_canonical_base64(value: str, what: str) -> bytes:
    if len(value) % 4 != 0 or not _BASE64.fullmatch(value):
        fail("encoding", f"{what} is not canonical base64")
    try:
        decoded = base64.b64decode(value, validate=True)
    except binascii.Error:
        fail("encoding", f"{what} is not canonical base64")
    if base64.b64encode(decoded).decode("ascii") != value:
        fail("encoding", f"{what} is not canonical base64")
    return decoded


def decode_lower_hex(value: str, what: str, size: int) -> bytes:
    if len(value) != size * 2 or not _LOWER_HEX.fullmatch(value):
        fail("encoding", f"{what} is not {size} bytes of lowercase hex")
    return bytes.fromhex(value)


def utf8(data: bytes, what: str) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        fail("encoding", f"{what} is not valid UTF-8")


def rs_to_der(signature: bytes) -> bytes:
    """Encode a raw 64-byte P-256 signature (r then s) as DER."""
    if len(signature) != 64:
        fail("dcap", "ECDSA signature is not 64 bytes")

    def part(raw: bytes) -> bytes:
        start = 0
        while start < len(raw) - 1 and raw[start] == 0:
            start += 1
        body = raw[start:]
        if body[0] & 0x80:
            body = b"\x00" + body
        return bytes([0x02, len(body)]) + body

    body = part(signature[:32]) + part(signature[32:])
    if len(body) > 127:
        fail("dcap", "ECDSA signature DER is unexpectedly long")
    return bytes([0x30, len(body)]) + body


def p256_spki(xy: bytes) -> bytes:
    """The SubjectPublicKeyInfo DER of an uncompressed P-256 point given as x then y."""
    if len(xy) != 64:
        fail("dcap", "P-256 key is not 64 bytes")
    return _P256_SPKI_PREFIX + xy


def zero(data: bytes) -> bool:
    return all(byte == 0 for byte in data)

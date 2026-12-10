"""A small DER reader for the fields the verifier reads by hand. Port of `der.ts`."""

from __future__ import annotations

from dataclasses import dataclass

from ._error import fail
from ._js import lenient_utf8, to_int32


@dataclass(frozen=True)
class Der:
    """One TLV. `start` and `end` are offsets in the buffer that was parsed."""

    tag: int
    start: int
    header: int
    end: int
    value: bytes


def parse_der(data: bytes, at: int = 0) -> Der:
    if at >= len(data):
        fail("encoding", "truncated DER")
    tag = data[at]
    if tag & 0x1F == 0x1F:
        fail("encoding", "long-form DER tags are not accepted")
    if at + 1 >= len(data):
        fail("encoding", "truncated DER length")
    length = data[at + 1]
    header = 2
    if length == 0x80:
        fail("encoding", "indefinite DER lengths are not accepted")
    if length > 0x80:
        count = length & 0x7F
        if count == 0 or count > 3:
            fail("encoding", "non-minimal or oversized DER length")
        length = 0
        for index in range(count):
            position = at + 2 + index
            if position >= len(data):
                fail("encoding", "truncated DER length")
            length = to_int32(length << 8) | data[position]
        if length < 128:
            fail("encoding", "non-minimal DER length")
        header = 2 + count
    end = at + header + length
    if end > len(data):
        fail("encoding", "truncated DER value")
    return Der(tag=tag, start=at, header=header, end=end, value=data[at + header : end])


_UTF8_STRING = 0x0C
_PRINTABLE_STRING = 0x13
_IA5_STRING = 0x16


def decode_asn1_string(data: bytes) -> str:
    """Read a certificate extension value as text.

    Fulcio wraps newer identity fields in a DER string and leaves the older ones as raw bytes.
    """
    tag = data[0] if data else None
    if tag not in (_UTF8_STRING, _PRINTABLE_STRING, _IA5_STRING):
        return lenient_utf8(data)
    der = parse_der(data)
    if der.end != len(data):
        fail("encoding", "trailing bytes after a DER string")
    return lenient_utf8(der.value)


def sequence(der: Der) -> list[Der]:
    if der.tag != 0x30:
        fail("encoding", "expected a DER sequence")
    out: list[Der] = []
    offset = 0
    while offset < len(der.value):
        child = parse_der(der.value, offset)
        out.append(child)
        offset = child.end
    return out


def encode_oid(oid: str) -> bytes:
    parts = [int(part) for part in oid.split(".")]
    if len(parts) < 2:
        fail("encoding", "bad OID")
    out = [(parts[0] * 40 + parts[1]) & 0xFF]
    for part in parts[2:]:
        encoded = [part & 0x7F]
        rest = part >> 7
        while rest > 0:
            encoded.append((rest & 0x7F) | 0x80)
            rest >>= 7
        out.extend(reversed(encoded))
    return bytes(out)


def child_by_oid(items: list[Der], oid: str) -> Der | None:
    encoded = encode_oid(oid)
    for item in items:
        children = sequence(item)
        if len(children) >= 2 and children[0].tag == 0x06 and children[0].value == encoded:
            return children[1]
    return None


def unwrap_octet(der: Der) -> bytes:
    if der.tag != 0x04:
        fail("encoding", "expected a DER octet string")
    return der.value

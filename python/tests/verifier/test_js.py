"""The JavaScript and Node behavior in `_js.py`, against values recorded from Node 22.

The expected values come from `Date.parse`, `Buffer.from`, `Number`, `JSON.stringify`,
`Object.keys` and `Buffer.toString("utf8")` in Node 22.22.0.
"""

from __future__ import annotations

import json
import math

import pytest

from aptos_inference_hermes.verifier import _js

DATES = [
    ("2026-02-30T00:00:00Z", 1772409600000),
    ("2026-02-29T00:00:00Z", 1772323200000),
    ("2026-11-12T07:37:00Z", 1794469020000),
    ("2026-11-12T07:37:00.123456Z", 1794469020123),
    ("2026-11-12T07:37:00.1Z", 1794469020100),
    ("2026-11-12 07:37:00Z", 1794469020000),
    ("2026-11-12T24:00:00Z", 1794528000000),
    ("2026-11-12T24:00:01Z", "NaN"),
    ("2026-11-12T07:37Z", 1794469020000),
    ("2026-11-12", 1794441600000),
    ("2026-11", 1793491200000),
    ("2026", 1767225600000),
    ("+002026-11-12T00:00:00Z", 1794441600000),
    ("-000000-01-01T00:00:00Z", "NaN"),
    ("-000001-01-01T00:00:00Z", -62198755200000),
    ("2026-11-12T07:37:00+01:00", 1794465420000),
    ("2026-11-12T07:37:00+0100", 1794465420000),
    ("2026-11-12t07:37:00z", 1794469020000),
    ("2026-1-12T07:37:00Z", "NaN"),
    ("2026-11-12T07:37:60Z", "NaN"),
    ("2026-13-01T00:00:00Z", "NaN"),
    ("2026-11-31T00:00:00Z", 1796083200000),
    ("2026-11-12Z", 1794441600000),
    ("2026-11-12T07:37:00Z ", "NaN"),
    ("+275760-09-13T00:00:00Z", 8640000000000000),
    ("+275760-09-13T00:00:00.001Z", "NaN"),
    ("2026-11-12T07:37:00-23:59", 1794555360000),
    ("2026-11-12T07:37:00+24:00", "NaN"),
    ("2026-00-12T00:00:00Z", "NaN"),
    ("2026-11-00T00:00:00Z", "NaN"),
]

BASE64 = [
    ("AB=C", "00"),
    ("A", ""),
    ("AA=", "00"),
    ("AA", "00"),
    ("AAA", "0000"),
    ("QUJD", "414243"),
    ("QU JD", "414243"),
    ("QU-_", "414fbf"),
    ("QUJD!", "414243"),
    ("Q\u0141JD", "400243"),
    ("QUJD=QUJD", "414243"),
    ("QUJ\u013dD", "4142"),
    ("Q\u0141JD", "400243"),
    ("", ""),
]

HEX = [
    ("0a1B", "0a1b"),
    ("0a1", "0a"),
    ("zz00", ""),
    ("00zz", "00"),
    ("0a1g2b", "0a"),
    ("", ""),
    ("\u01410a", "a0"),
    ("0a\u01411", "0aa1"),
]

NUMBERS = [
    ("", 0),
    (" 12 ", 12),
    ("0x1A", 26),
    ("1e3", 1000),
    ("+5", 5),
    ("-0", "-0"),
    ("1_000", "NaN"),
    (".5", 0.5),
    ("5.", 5),
    ("0b11", 3),
    ("-0x1", "NaN"),
    ("Infinity", "Infinity"),
    ("infinity", "NaN"),
    ("-Infinity", "-Infinity"),
    ("\u200b1", "NaN"),
    ("\xa012\u3000", 12),
    ("0o17", 15),
    ("0O17", 15),
    ("0X1a", 26),
    ("1e", "NaN"),
    ("9007199254740993", 9007199254740992),
    ("12abc", "NaN"),
]

STRINGS = [
    ("a\x7f \ud800", '"a\x7f \\ud800"'),
    ('q"b\\s\n\t\x08\x0c\r\x01\x1f', '"q\\"b\\\\s\\n\\t\\b\\f\\r\\u0001\\u001f"'),
    ("\u2028\u2029", '"\u2028\u2029"'),
    ("plain/slash", '"plain/slash"'),
    ("\U0001f600", '"\U0001f600"'),
]

UTF8 = [
    ("c328", "\ufffd("),
    ("e282", "\ufffd"),
    ("eda080", "\ufffd\ufffd\ufffd"),
    ("f4908080", "\ufffd\ufffd\ufffd\ufffd"),
    ("c0af", "\ufffd\ufffd"),
    ("ff61", "\ufffda"),
]

OBJECT_TEXT = '{"b":1,"10":2,"a":3,"0":4,"01":5,"4294967295":6,"4294967294":7}'

OBJECT_KEYS = ["0", "10", "4294967294", "b", "a", "01", "4294967295"]


def node_number(value: float) -> object:
    """The form in which the recording script printed a number."""
    if math.isnan(value):
        return "NaN"
    if math.isinf(value):
        return "Infinity" if value > 0 else "-Infinity"
    if value == 0 and math.copysign(1, value) < 0:
        return "-0"
    return value


@pytest.mark.parametrize(("text", "expected"), DATES)
def test_date_parse_matches_node(text: str, expected: object) -> None:
    assert node_number(_js.date_parse(text)) == expected


@pytest.mark.parametrize(("text", "expected"), BASE64)
def test_node_base64_matches_node(text: str, expected: str) -> None:
    assert _js.node_base64(text).hex() == expected


@pytest.mark.parametrize(("text", "expected"), HEX)
def test_node_hex_matches_node(text: str, expected: str) -> None:
    assert _js.node_hex(text).hex() == expected


@pytest.mark.parametrize(("text", "expected"), NUMBERS)
def test_string_to_number_matches_node(text: str, expected: object) -> None:
    assert node_number(_js.string_to_number(text)) == expected


@pytest.mark.parametrize(("text", "expected"), STRINGS)
def test_json_string_matches_node(text: str, expected: str) -> None:
    assert _js.json_string(text) == expected


@pytest.mark.parametrize(("data", "expected"), UTF8)
def test_lenient_utf8_matches_node(data: str, expected: str) -> None:
    assert _js.lenient_utf8(bytes.fromhex(data)) == expected


def test_keys_match_object_keys_order() -> None:
    assert _js.keys(json.loads(OBJECT_TEXT)) == OBJECT_KEYS


def test_to_int32_wraps_like_javascript() -> None:
    assert _js.to_int32(2**31) == -(2**31)
    assert _js.to_int32(2**32 + 5) == 5
    assert _js.to_int32(-1) == -1


def test_strict_equal_matches_javascript() -> None:
    assert _js.strict_equal(1.0, 1)
    assert not _js.strict_equal(True, 1)
    assert _js.strict_equal(_js.MISSING, _js.MISSING)
    assert not _js.strict_equal(None, _js.MISSING)
    assert not _js.strict_equal({}, {})

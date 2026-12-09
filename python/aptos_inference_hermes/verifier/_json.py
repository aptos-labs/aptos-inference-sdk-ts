"""A strict JSON reader. Port of `json.ts`.

It rejects duplicate keys, exponents, non-canonical numbers and lone surrogates, and it can
return the exact text of one object member, so that a signature is checked over the bytes that
were signed. Numbers parse to floats, as JavaScript numbers do.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any

from ._error import VerificationCategory, fail

_WHITESPACE = " \n\r\t"
_HEX4 = re.compile(r"[0-9a-fA-F]{4}")
_PLAIN = re.compile(r'[^"\\\x00-\x1f]+')
_SIMPLE_ESCAPES = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}


class _Cursor:
    __slots__ = ("i", "text")

    def __init__(self, text: str) -> None:
        self.text = text
        self.i = 0

    def at(self, index: int) -> str:
        """The character at `index`, or "" past the end (JavaScript `undefined`)."""
        return self.text[index] if index < len(self.text) else ""


def _skip(cursor: _Cursor) -> None:
    while cursor.i < len(cursor.text) and cursor.text[cursor.i] in _WHITESPACE:
        cursor.i += 1


def _is_digit(ch: str) -> bool:
    return ch != "" and "0" <= ch <= "9"


def _parse_value(cursor: _Cursor, category: VerificationCategory) -> None:
    _skip(cursor)
    ch = cursor.at(cursor.i)
    if ch == "{":
        _parse_object(cursor, category)
    elif ch == "[":
        _parse_array(cursor, category)
    elif ch == '"':
        _parse_string(cursor, category)
    elif ch in ("t", "f", "n"):
        _parse_literal(cursor, category)
    elif ch == "-" or _is_digit(ch):
        _parse_number(cursor, category)
    else:
        fail(category, "malformed JSON")


def _parse_object(cursor: _Cursor, category: VerificationCategory) -> None:
    cursor.i += 1
    _skip(cursor)
    seen: set[str] = set()
    if cursor.at(cursor.i) == "}":
        cursor.i += 1
        return
    while True:
        if cursor.at(cursor.i) != '"':
            fail(category, "JSON object key is not a string")
        key = _parse_string(cursor, category)
        if key in seen:
            fail(category, f"JSON object has a duplicate key {key}")
        seen.add(key)
        _skip(cursor)
        if cursor.at(cursor.i) != ":":
            fail(category, "JSON object is missing a colon")
        cursor.i += 1
        _parse_value(cursor, category)
        _skip(cursor)
        following = cursor.at(cursor.i)
        if following == ",":
            cursor.i += 1
            _skip(cursor)
            continue
        if following == "}":
            cursor.i += 1
            return
        fail(category, "JSON object is not closed")


def _parse_array(cursor: _Cursor, category: VerificationCategory) -> None:
    cursor.i += 1
    _skip(cursor)
    if cursor.at(cursor.i) == "]":
        cursor.i += 1
        return
    while True:
        _parse_value(cursor, category)
        _skip(cursor)
        following = cursor.at(cursor.i)
        if following == ",":
            cursor.i += 1
            _skip(cursor)
            continue
        if following == "]":
            cursor.i += 1
            return
        fail(category, "JSON array is not closed")


def _parse_string(cursor: _Cursor, category: VerificationCategory) -> str:
    if cursor.at(cursor.i) != '"':
        fail(category, "expected a JSON string")
    cursor.i += 1
    out: list[str] = []
    text = cursor.text
    while cursor.i < len(text):
        plain = _PLAIN.match(text, cursor.i)
        if plain is not None:
            out.append(plain.group())
            cursor.i = plain.end()
            continue
        ch = text[cursor.i]
        if ch == '"':
            cursor.i += 1
            return "".join(out)
        if ch == "\\":
            escape = cursor.at(cursor.i + 1)
            if escape == "u":
                digits = text[cursor.i + 2 : cursor.i + 6]
                if not _HEX4.fullmatch(digits):
                    fail(category, "bad unicode escape")
                code = int(digits, 16)
                cursor.i += 6
                if 0xD800 <= code <= 0xDBFF:
                    if text[cursor.i : cursor.i + 2] != "\\u":
                        fail(category, "lone surrogate in JSON string")
                    low_digits = text[cursor.i + 2 : cursor.i + 6]
                    if not _HEX4.fullmatch(low_digits):
                        fail(category, "bad unicode escape")
                    low = int(low_digits, 16)
                    if low < 0xDC00 or low > 0xDFFF:
                        fail(category, "lone surrogate in JSON string")
                    cursor.i += 6
                    out.append(chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)))
                elif 0xDC00 <= code <= 0xDFFF:
                    fail(category, "lone surrogate in JSON string")
                else:
                    out.append(chr(code))
                continue
            if escape not in _SIMPLE_ESCAPES:
                fail(category, "bad JSON escape")
            out.append(_SIMPLE_ESCAPES[escape])
            cursor.i += 2
            continue
        if ch < " ":
            fail(category, "raw control character in JSON string")
        out.append(ch)
        cursor.i += 1
    fail(category, "unterminated JSON string")


def _parse_literal(cursor: _Cursor, category: VerificationCategory) -> None:
    for word in ("true", "false", "null"):
        if cursor.text.startswith(word, cursor.i):
            cursor.i += len(word)
            return
    fail(category, "bad JSON literal")


def _parse_number(cursor: _Cursor, category: VerificationCategory) -> None:
    start = cursor.i
    if cursor.at(cursor.i) == "-":
        cursor.i += 1
    first = cursor.at(cursor.i)
    if first == "0":
        cursor.i += 1
    elif first != "" and "1" <= first <= "9":
        while _is_digit(cursor.at(cursor.i)):
            cursor.i += 1
    else:
        fail(category, "bad JSON number")
    if cursor.at(cursor.i) == ".":
        cursor.i += 1
        # As in JavaScript, the end of the text does not fail here: the final parse rejects
        # a number that ends with ".".
        following = cursor.at(cursor.i)
        if following != "" and not _is_digit(following):
            fail(category, "bad JSON number")
        while _is_digit(cursor.at(cursor.i)):
            cursor.i += 1
    if cursor.at(cursor.i) in ("e", "E"):
        fail(category, "JSON numbers with exponents are not accepted")
    raw = cursor.text[start : cursor.i]
    if raw.startswith(("-0", "00")):
        fail(category, "non-canonical JSON number")
    if not math.isfinite(float(raw)):
        fail(category, "JSON number is not finite")


def parse(text: str) -> Any:
    """`JSON.parse(text)`: every number is a float, as in JavaScript."""
    return json.loads(text, parse_int=float)


def assert_json(text: str, category: VerificationCategory) -> Any:
    cursor = _Cursor(text)
    _parse_value(cursor, category)
    _skip(cursor)
    if cursor.i != len(text):
        fail(category, "trailing data after JSON")
    return parse(text)


def raw_object_member(text: str, key: str, category: VerificationCategory) -> str:
    """The exact text of the value of `key` in the JSON object `text`."""
    cursor = _Cursor(text)
    _skip(cursor)
    if cursor.at(cursor.i) != "{":
        fail(category, "expected a JSON object")
    cursor.i += 1
    _skip(cursor)
    found: str | None = None
    if cursor.at(cursor.i) == "}":
        fail(category, f"JSON object has no {key}")
    while True:
        name = _parse_string(cursor, category)
        _skip(cursor)
        if cursor.at(cursor.i) != ":":
            fail(category, "JSON object is missing a colon")
        cursor.i += 1
        _skip(cursor)
        start = cursor.i
        _parse_value(cursor, category)
        if name == key:
            if found is not None:
                fail(category, f"duplicate {key}")
            found = text[start : cursor.i]
        _skip(cursor)
        following = cursor.at(cursor.i)
        if following == ",":
            cursor.i += 1
            _skip(cursor)
            continue
        if following == "}":
            break
        fail(category, "JSON object is not closed")
    if found is None:
        fail(category, f"JSON object has no {key}")
    return found

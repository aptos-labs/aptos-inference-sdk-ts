"""JavaScript and Node.js behavior that the TypeScript verifier relies on.

The TypeScript verifier decides some cases through JavaScript semantics: `undefined` versus
`null`, `Number(string)`, `Date.parse`, the lenient decoders of `Buffer.from` and 32-bit integer
operators. The functions here reproduce that behavior, so the port accepts and rejects the same
documents.
"""

from __future__ import annotations

import math
import re
from datetime import datetime, timedelta
from typing import Any, Final


class _Missing:
    """JavaScript `undefined`: a key that is not present. JSON `null` is `None`."""

    _instance: _Missing | None = None

    def __new__(cls) -> _Missing:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self) -> str:
        return "undefined"

    def __bool__(self) -> bool:
        return False


MISSING: Final = _Missing()

# The characters of the ECMAScript WhiteSpace and LineTerminator productions: the set of `\s`,
# `String.prototype.trim` and `Number(string)`.
JS_WHITESPACE: Final = (
    "\t\n\x0b\x0c\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008"
    "\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
)
JS_WHITESPACE_CLASS: Final = "[" + re.escape(JS_WHITESPACE) + "]"

MAX_SAFE_INTEGER: Final = 2**53 - 1
_MAX_TIME_MS: Final = 8.64e15


def get(source: dict[str, Any], key: str) -> Any:
    """`source[key]` for a parsed JSON object, with `MISSING` for an absent key."""
    return source.get(key, MISSING)


def prop(value: Any, key: str) -> Any:
    """`value.key` for any parsed JSON value. Use it only for keys that are not built-in names."""
    if value is None or value is MISSING:
        kind = "null" if value is None else "undefined"
        raise TypeError(f"Cannot read properties of {kind} (reading '{key}')")
    if isinstance(value, dict):
        return value.get(key, MISSING)
    return MISSING


def first_item(value: Any) -> Any:
    """`value?.[0]` for any parsed JSON value."""
    if value is None or value is MISSING:
        return MISSING
    if isinstance(value, list):
        return value[0] if value else MISSING
    if isinstance(value, dict):
        return value.get("0", MISSING)
    if isinstance(value, str):
        return value[0] if value else MISSING
    return MISSING


def keys(source: dict[str, Any]) -> list[str]:
    """`Object.keys(source)`: array-index keys first in numeric order, then insertion order."""
    indexes = [key for key in source if _is_array_index(key)]
    indexes.sort(key=int)
    return indexes + [key for key in source if not _is_array_index(key)]


def _is_array_index(key: str) -> bool:
    if key == "0":
        return True
    return re.fullmatch(r"[1-9][0-9]*", key) is not None and int(key) < 2**32 - 1


def strict_equal(left: Any, right: Any) -> bool:
    """`left === right` for parsed JSON values."""
    if isinstance(left, (dict, list)) or isinstance(right, (dict, list)):
        return left is right
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    return type(left) is type(right) and left == right


def to_int32(value: int) -> int:
    """ECMAScript ToInt32 for an integer."""
    return ((value & 0xFFFFFFFF) ^ 0x80000000) - 0x80000000


def trim(text: str) -> str:
    return text.strip(JS_WHITESPACE)


def utf16_units(text: str) -> list[int]:
    data = text.encode("utf-16-le", errors="surrogatepass")
    return [int.from_bytes(data[i : i + 2], "little") for i in range(0, len(data), 2)]


def lenient_utf8(data: bytes) -> str:
    """`Buffer.toString("utf8")`: each ill-formed sequence becomes U+FFFD."""
    return data.decode("utf-8", errors="replace")


_BASE64_VALUES: Final = {
    **{
        ord(ch): index
        for index, ch in enumerate(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        )
    },
    ord("-"): 62,
    ord("_"): 63,
}


def node_base64(text: str) -> bytes:
    """`Buffer.from(text, "base64")`.

    Node skips characters outside both base64 alphabets, stops at the first `=` and reads each
    UTF-16 code unit by its low byte.
    """
    out = bytearray()
    group: list[int] = []
    for unit in utf16_units(text):
        byte = unit & 0xFF
        value = _BASE64_VALUES.get(byte)
        if value is None:
            if byte == ord("="):
                break
            continue
        group.append(value)
        if len(group) == 4:
            out += _base64_group(group)
            group = []
    if len(group) > 1:
        out += _base64_group(group)
    return bytes(out)


def _base64_group(values: list[int]) -> bytes:
    bits = 0
    for value in values:
        bits = (bits << 6) | value
    count = len(values) * 6 // 8
    bits >>= len(values) * 6 - count * 8
    return bits.to_bytes(count, "big")


def node_hex(text: str) -> bytes:
    """`Buffer.from(text, "hex")`: Node stops at the first pair that is not hex."""
    units = utf16_units(text)
    out = bytearray()
    for index in range(len(units) // 2):
        high = _hex_value(units[index * 2] & 0xFF)
        low = _hex_value(units[index * 2 + 1] & 0xFF)
        if high < 0 or low < 0:
            break
        out.append((high << 4) | low)
    return bytes(out)


def _hex_value(byte: int) -> int:
    if 0x30 <= byte <= 0x39:
        return byte - 0x30
    if 0x41 <= byte <= 0x46:
        return byte - 0x41 + 10
    if 0x61 <= byte <= 0x66:
        return byte - 0x61 + 10
    return -1


_DECIMAL: Final = re.compile(r"[+-]?(?:Infinity|(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)")


def string_to_number(text: str) -> float:
    """`Number(text)` for a string."""
    value = trim(text)
    if value == "":
        return 0.0
    for prefix, base, digits in (("0x", 16, "[0-9a-fA-F]"), ("0o", 8, "[0-7]"), ("0b", 2, "[01]")):
        if re.fullmatch(f"0[{prefix[1]}{prefix[1].upper()}]{digits}+", value):
            try:
                return float(int(value[2:], base))
            except OverflowError:
                return math.inf
    if not _DECIMAL.fullmatch(value):
        return math.nan
    if value.endswith("Infinity"):
        return -math.inf if value.startswith("-") else math.inf
    return float(value)


def is_safe_integer(value: object) -> bool:
    """`Number.isSafeInteger(value)` for a parsed JSON value."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    if isinstance(value, float) and not value.is_integer():
        return False
    return abs(value) <= MAX_SAFE_INTEGER


def integer_to_string(value: float) -> str:
    """`String(value)` for a safe integer."""
    return str(int(value))


_JSON_ESCAPES: Final = {"\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def json_string(value: str) -> str:
    """`JSON.stringify(value)` for a string."""
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch in _JSON_ESCAPES:
            out.append(_JSON_ESCAPES[ch])
        elif code < 0x20 or 0xD800 <= code <= 0xDFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


_ISO_DATE: Final = re.compile(
    r"(?P<year>[+-][0-9]{6}|[0-9]{4})"
    r"(?:-(?P<month>[0-9]{2})(?:-(?P<day>[0-9]{2}))?)?"
    r"(?:[Tt ](?P<hour>[0-9]{2}):(?P<minute>[0-9]{2})"
    r"(?::(?P<second>[0-9]{2})(?:\.(?P<fraction>[0-9]+))?)?)?"
    r"(?P<zone>[Zz]|[+-][0-9]{2}:?[0-9]{2})?"
)


def date_parse(text: str) -> float:
    """`Date.parse(text)` for the ECMAScript date-time string format. Returns milliseconds.

    V8 also accepts the forms of its legacy parser, such as `Nov 12 2026 07:37:00 GMT`. This
    function returns NaN for those.
    """
    match = _ISO_DATE.fullmatch(text)
    if match is None or match["year"] == "-000000":
        return math.nan
    year = int(match["year"])
    month = int(match["month"] or "1")
    day = int(match["day"] or "1")
    hour = int(match["hour"] or "0")
    minute = int(match["minute"] or "0")
    second = int(match["second"] or "0")
    millis = int((match["fraction"] or "0")[:3].ljust(3, "0"))
    if not (1 <= month <= 12 and 1 <= day <= 31 and minute <= 59 and second <= 59):
        return math.nan
    if hour > 24 or (hour == 24 and (minute or second or millis)):
        return math.nan
    zone = match["zone"]
    if zone is None and match["hour"] is not None:
        return _local_time(year, month, day, hour, minute, second, millis)
    offset = 0
    if zone is not None and zone not in ("Z", "z"):
        digits = zone[1:].replace(":", "")
        offset_hours, offset_minutes = int(digits[:2]), int(digits[2:])
        if offset_hours > 23 or offset_minutes > 59:
            return math.nan
        offset = (offset_hours * 60 + offset_minutes) * 60_000
        if zone[0] == "-":
            offset = -offset
    days = _days_from_civil(year, month, 1) + day - 1
    value = days * 86_400_000 + ((hour * 60 + minute) * 60 + second) * 1000 + millis - offset
    return float(value) if abs(value) <= _MAX_TIME_MS else math.nan


def _local_time(
    year: int, month: int, day: int, hour: int, minute: int, second: int, millis: int
) -> float:
    if not 1 <= year <= 9999:
        return math.nan
    try:
        moment = datetime(year, month, 1) + timedelta(
            days=day - 1, hours=hour, minutes=minute, seconds=second, milliseconds=millis
        )
        return moment.timestamp() * 1000
    except (OverflowError, ValueError, OSError):
        return math.nan


def _days_from_civil(year: int, month: int, day: int) -> int:
    year -= month <= 2
    era = year // 400
    year_of_era = year - era * 400
    day_of_year = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    day_of_era = year_of_era * 365 + year_of_era // 4 - year_of_era // 100 + day_of_year
    return era * 146097 + day_of_era - 719468

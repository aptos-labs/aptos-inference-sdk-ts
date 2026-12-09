"""Port of `packages/verifier/test/der.test.ts`: `decode_asn1_string`."""

from __future__ import annotations

import pytest

from aptos_inference_hermes.verifier import VerificationError
from aptos_inference_hermes.verifier._der import decode_asn1_string


def utf8_string(text: str) -> bytes:
    body = text.encode("utf-8")
    if len(body) < 0x80:
        length = bytes([len(body)])
    elif len(body) < 0x100:
        length = bytes([0x81, len(body)])
    else:
        length = bytes([0x82, len(body) >> 8, len(body) & 0xFF])
    return b"\x0c" + length + body


class TestDecodeAsn1String:
    def test_reads_a_short_form_length(self) -> None:
        assert decode_asn1_string(utf8_string("a" * 127)) == "a" * 127

    def test_reads_the_first_long_form_length(self) -> None:
        assert decode_asn1_string(utf8_string("a" * 128)) == "a" * 128

    def test_reads_a_two_byte_long_form_length(self) -> None:
        assert decode_asn1_string(utf8_string("b" * 300)) == "b" * 300

    def test_returns_an_unwrapped_extension_value_as_text(self) -> None:
        value = b"https://token.actions.githubusercontent.com"
        assert decode_asn1_string(value) == "https://token.actions.githubusercontent.com"

    def test_rejects_bytes_after_the_string(self) -> None:
        encoded = utf8_string("abc") + b"\x00"
        with pytest.raises(VerificationError):
            decode_asn1_string(encoded)

    def test_rejects_a_length_that_runs_past_the_value(self) -> None:
        with pytest.raises(VerificationError):
            decode_asn1_string(bytes([0x0C, 0x05, 0x61, 0x62]))

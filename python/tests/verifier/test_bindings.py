"""Python-only tests for the nonce, repository and code-measurement bindings.

The TypeScript tests check only the error category, so a later check can hide a broken one.
These tests check the message too. The TypeScript verifier gives the same error for each case.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from aptos_inference_hermes.verifier import VerificationError, verify_router_document
from aptos_inference_hermes.verifier._js import date_parse

CORPUS = Path(__file__).resolve().parents[3] / "packages" / "verifier" / "test" / "corpus"

DOCUMENT = (CORPUS / "router-v0.0.13.json").read_bytes()
NONCE = bytes([0x11]) * 32
REPO = "aptos-labs/confidential-inference-router"
NOW = date_parse("2026-11-07T00:54:16Z") / 1000

MODEL_ROUTER_DOCUMENT = (CORPUS / "router-v0.0.175-aptos.3.json").read_bytes()
MODEL_ROUTER_NONCE = bytes.fromhex(
    "245b9731c3434bc3a72d409002e3f33edd53725734c2f2d231986ddbbfecf53e"
)
MODEL_ROUTER_NOW = date_parse("2026-11-12T07:37:00Z") / 1000


def stringify(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def code_provenance(document: dict[str, Any]) -> dict[str, Any]:
    entry: dict[str, Any] = next(
        item for item in document["collateral"] if item["id"] == "code-provenance"
    )
    return entry


def expect_error(run: tuple[bytes, bytes, str, float], category: str, message: str) -> None:
    with pytest.raises(VerificationError) as caught:
        verify_router_document(*run)
    assert (caught.value.category, caught.value.message) == (category, message)


def test_names_a_nonce_mismatch() -> None:
    expect_error((DOCUMENT, bytes([0x22]) * 32, REPO, NOW), "envelope", "nonce mismatch")


def test_names_the_collateral_repository_when_it_is_not_the_trusted_one() -> None:
    expect_error(
        (DOCUMENT, NONCE, "aptos-labs/other", NOW),
        "provenance",
        f"collateral names {REPO}, not aptos-labs/other",
    )


def test_rejects_collateral_that_another_repository_signed() -> None:
    parsed = json.loads(DOCUMENT)
    code_provenance(parsed)["data"]["repo"] = "aptos-labs/other"
    expect_error(
        (stringify(parsed), NONCE, "aptos-labs/other", NOW),
        "provenance",
        "certificate repository does not match",
    )


def test_rejects_code_provenance_from_another_release() -> None:
    parsed = json.loads(MODEL_ROUTER_DOCUMENT)
    old = code_provenance(json.loads(DOCUMENT))
    parsed["collateral"] = [
        old if item["id"] == "code-provenance" else item for item in parsed["collateral"]
    ]
    expect_error(
        (stringify(parsed), MODEL_ROUTER_NONCE, REPO, MODEL_ROUTER_NOW),
        "provenance",
        "code measurements do not match the quote",
    )

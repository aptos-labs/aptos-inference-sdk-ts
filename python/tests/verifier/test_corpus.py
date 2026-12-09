"""Port of `packages/verifier/test/corpus.test.ts`: the captured router documents."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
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

MODEL_ROUTER_REPO = "aptos-labs/confidential-model-router"
MODEL_ROUTER_DOCUMENT = (CORPUS / "router-v0.0.175-aptos.3.json").read_bytes()
MODEL_ROUTER_NONCE = bytes.fromhex(
    "245b9731c3434bc3a72d409002e3f33edd53725734c2f2d231986ddbbfecf53e"
)
MODEL_ROUTER_NOW = date_parse("2026-11-12T07:37:00Z") / 1000


def expect_category(run: Callable[[], object], category: str) -> None:
    with pytest.raises(VerificationError) as caught:
        run()
    assert caught.value.category == category


def stringify(value: Any) -> bytes:
    """`Buffer.from(JSON.stringify(value))`."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class TestRouterCorpus:
    def test_accepts_the_captured_v0_0_13_document(self) -> None:
        evidence = verify_router_document(DOCUMENT, NONCE, REPO, NOW)
        assert evidence.tcb_status == "UpToDate"
        assert evidence.release_tag == "v0.0.13"
        assert (
            evidence.release_digest
            == "bed70f58ec1c97a0b829aae6832086bee624ee90b597b33f0c446e842ea38512"
        )
        assert (
            evidence.hardware
            == "small_0d_v011@d80f92482bfffc1033d2e4b88c0df6e1090e8825d91d43715beb06742ec6a96b"
        )
        assert (
            evidence.tls_public_key
            == "301bc674c8254dbaba3645a7dbcc50f74d777fd467750ecb09e45d6d821edf04"
        )
        assert (
            evidence.hpke_public_key
            == "9d40a6f1274a8626b293be002ab3310e0f625aa6da538ac243f94d7ad39beb34"
        )

    def test_rejects_a_different_nonce_before_trusting_the_quote(self) -> None:
        expect_category(
            lambda: verify_router_document(DOCUMENT, bytes([0x22]) * 32, REPO, NOW), "envelope"
        )

    def test_rejects_a_flipped_quote_byte_as_a_dcap_failure(self) -> None:
        parsed = json.loads(DOCUMENT)
        quote = bytearray(base64.b64decode(parsed["cpu_evidence"]["report_base64"]))
        quote[80] ^= 0x01
        parsed["cpu_evidence"]["report_base64"] = base64.b64encode(quote).decode("ascii")
        expect_category(lambda: verify_router_document(stringify(parsed), NONCE, REPO, NOW), "dcap")

    def test_rejects_another_repository(self) -> None:
        expect_category(
            lambda: verify_router_document(DOCUMENT, NONCE, "aptos-labs/other", NOW),
            "provenance",
        )

    def test_rejects_collateral_that_is_past_next_update(self) -> None:
        expect_category(
            lambda: verify_router_document(DOCUMENT, NONCE, REPO, NOW + 40 * 24 * 60 * 60), "dcap"
        )

    def test_rejects_a_re_serialized_tcb_info(self) -> None:
        parsed = json.loads(DOCUMENT)
        response = next(
            item for item in parsed["collateral"][0]["data"]["responses"] if "/tcb?" in item["url"]
        )
        text = base64.b64decode(response["body_base64"]).decode("utf-8")
        changed = text.replace('"tcbInfo":{', '"tcbInfo":{ ', 1)
        response["body_base64"] = base64.b64encode(changed.encode("utf-8")).decode("ascii")
        expect_category(lambda: verify_router_document(stringify(parsed), NONCE, REPO, NOW), "dcap")

    def test_rejects_an_owner_repo_at_tag_passed_to_the_verifier(self) -> None:
        expect_category(
            lambda: verify_router_document(DOCUMENT, NONCE, f"{REPO}@v0.0.13", NOW), "policy"
        )


class TestModelRouterCorpus:
    def test_accepts_the_captured_v0_0_175_aptos_3_document(self) -> None:
        evidence = verify_router_document(
            MODEL_ROUTER_DOCUMENT, MODEL_ROUTER_NONCE, MODEL_ROUTER_REPO, MODEL_ROUTER_NOW
        )
        assert evidence.tcb_status == "UpToDate"
        assert evidence.release_tag == "v0.0.175-aptos.3"
        assert (
            evidence.release_digest
            == "bc2d710fc43205a233c73be3576de72b7dcf1415ad2a3537e70c7797118a60d4"
        )
        assert evidence.rtmrs[1] == (
            "a787299fe2e84295a406dde367abac5b40128c1e13aa81dfde4a5c2e39682e45"
            "cde7bb84cefc7f33f25ac645fc265030"
        )
        assert evidence.rtmrs[2] == (
            "19a8930180050fdcf6e91967f16207866f83bc91961af7bb5adffaf74a103777"
            "663a7f3737a8958df96aef6b8bb33f02"
        )

    def test_rejects_the_previous_router_repository(self) -> None:
        expect_category(
            lambda: verify_router_document(
                MODEL_ROUTER_DOCUMENT, MODEL_ROUTER_NONCE, REPO, MODEL_ROUTER_NOW
            ),
            "provenance",
        )

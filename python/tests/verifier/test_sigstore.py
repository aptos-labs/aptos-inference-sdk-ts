"""Port of `packages/verifier/test/sigstore.test.ts`: strict JSON inside the provenance."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from pathlib import Path

import pytest

from aptos_inference_hermes.verifier import VerificationError, verify_router_document
from aptos_inference_hermes.verifier._js import date_parse
from aptos_inference_hermes.verifier._sigstore import verify_code

CORPUS = Path(__file__).resolve().parents[3] / "packages" / "verifier" / "test" / "corpus"


def expect_failure(run: Callable[[], object], message: str) -> None:
    with pytest.raises(VerificationError) as caught:
        run()
    assert message in caught.value.message


class TestProvenanceJson:
    def test_rejects_a_dsse_statement_with_a_duplicate_key_before_checking_its_signature(
        self,
    ) -> None:
        payload = base64.b64encode(b'{"subject":[],"subject":[]}').decode("ascii")
        bundle = {
            "dsseEnvelope": {
                "payloadType": "application/vnd.in-toto+json",
                "payload": payload,
                "signatures": [{"sig": base64.b64encode(bytes([1, 2, 3])).decode("ascii")}],
            },
        }
        expect_failure(
            lambda: verify_code(bundle, "aptos-labs/confidential-model-router", None, "ab" * 32),
            "JSON object has a duplicate key subject",
        )

    def test_rejects_a_rekor_entry_with_a_duplicate_key(self) -> None:
        document = json.loads((CORPUS / "router-v0.0.13.json").read_text("utf-8"))
        entry = document["collateral"][1]["data"]["sigstore_bundle"]["verificationMaterial"][
            "tlogEntries"
        ][0]
        body = base64.b64decode(entry["canonicalizedBody"]).decode("utf-8")
        changed = body.replace('{"apiVersion":', '{"apiVersion":"0.0.1","apiVersion":', 1)
        entry["canonicalizedBody"] = base64.b64encode(changed.encode("utf-8")).decode("ascii")
        serialized = json.dumps(document, separators=(",", ":"), ensure_ascii=False)
        expect_failure(
            lambda: verify_router_document(
                serialized.encode("utf-8"),
                bytes([0x11]) * 32,
                "aptos-labs/confidential-inference-router",
                date_parse("2026-11-07T00:54:16Z") / 1000,
            ),
            "JSON object has a duplicate key apiVersion",
        )

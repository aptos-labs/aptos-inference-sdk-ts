"""The Python port must keep the same trust data and policy values as the TypeScript code."""

from __future__ import annotations

import base64
import re
from pathlib import Path

from aptos_inference_hermes.verifier import _policy
from aptos_inference_hermes.verifier._intel_root import INTEL_SGX_ROOT_CA_DER

REPO = Path(__file__).resolve().parents[3]
TS_SOURCE = REPO / "packages" / "verifier" / "src"
PY_SOURCE = REPO / "python" / "aptos_inference_hermes" / "verifier"


def test_trusted_root_json_is_byte_identical() -> None:
    expected = (TS_SOURCE / "trusted_root.json").read_bytes()
    assert (PY_SOURCE / "trusted_root.json").read_bytes() == expected


def test_intel_root_matches_intel_root_ts() -> None:
    source = (TS_SOURCE / "intel-root.ts").read_text("utf-8")
    match = re.search(r"Buffer\.from\(\s*'([A-Za-z0-9+/=]+)'\s*,\s*\"base64\"", source)
    assert match is not None
    assert base64.b64decode(match.group(1), validate=True) == INTEL_SGX_ROOT_CA_DER


def _ts_constant(source: str, name: str) -> str:
    match = re.search(rf"const {name} = (.+?);\n", source, re.DOTALL)
    assert match is not None, name
    return match.group(1)


def _ts_hex(expression: str) -> bytes:
    match = re.fullmatch(r'Buffer\.from\("([0-9a-f]+)", "hex"\)', expression.strip())
    assert match is not None, expression
    return bytes.fromhex(match.group(1))


def test_policy_constants_match_policy_ts() -> None:
    source = (TS_SOURCE / "policy.ts").read_text("utf-8")
    assert int(_ts_constant(source, "MINIMUM_EVAL")) == _policy.MINIMUM_EVAL
    svn = _ts_constant(source, "MINIMUM_SVN")
    assert tuple(int(item) for item in re.findall(r"\d+", svn)) == _policy.MINIMUM_SVN
    assert _ts_hex(_ts_constant(source, "TD_ATTRIBUTES")) == _policy.TD_ATTRIBUTES
    assert _ts_hex(_ts_constant(source, "XFAM")) == _policy.XFAM
    mrseams = _ts_constant(source, "MRSEAMS")
    assert frozenset(re.findall(r'"([0-9a-f]{96})"', mrseams)) == _policy.MRSEAMS
    vendor = re.search(r'vendor\.equals\(Buffer\.from\("([0-9a-f]+)", "hex"\)\)', source)
    assert vendor is not None
    assert bytes.fromhex(vendor.group(1)) == _policy.QE_VENDOR_ID

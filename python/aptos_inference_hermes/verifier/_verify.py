"""Verification of a router attestation document. Port of `verify.ts`."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ._dcap import launch_inputs_are_zero, report_data_matches, verify_dcap
from ._document import (
    SIGSTORE_CODE_V1,
    SIGSTORE_HARDWARE_V1,
    TDX_QUOTE_V1,
    CollateralEntry,
    check_document,
    is_valid_repo,
)
from ._error import fail
from ._intel_root import INTEL_SGX_ROOT_CA_DER
from ._js import get
from ._policy import appraise_tdx
from ._sigstore import PREDICATE, CodeProof, SigstoreRoots, verify_code, verify_hardware

HARDWARE_REPO = "tinfoilsh/hardware-measurements"
PROFILES = ("small_0d_v011",)


@dataclass(frozen=True)
class CodeMeasurement:
    type: str
    registers: tuple[str, ...]


@dataclass(frozen=True)
class RouterEvidence:
    tls_public_key: str
    hpke_public_key: str
    mrtd: str
    rtmrs: tuple[str, str, str, str]
    hardware: str
    release_digest: str
    release_tag: str
    code_measurement: CodeMeasurement
    tcb_status: str
    collateral_expires_at: float


def verify_router_document(
    document: bytes,
    nonce: bytes,
    repo: str,
    now: float,
    *,
    root_der: bytes | None = None,
    sigstore: SigstoreRoots | None = None,
) -> RouterEvidence:
    if not is_valid_repo(repo):
        fail("policy", "trusted repository must be owner/name")
    checked = check_document(document, nonce)
    if checked.cpu_format != TDX_QUOTE_V1:
        fail("policy", "expected a TDX quote")
    if checked.device_count != 0:
        fail("policy", "the router carries no device evidence")
    dcap = verify_dcap(
        checked.quote,
        checked.collateral,
        now,
        INTEL_SGX_ROOT_CA_DER if root_der is None else root_der,
    )
    report_data_matches(dcap.quote, checked.report_data)
    launch_inputs_are_zero(dcap.quote.td)
    if dcap.tcb_status != "UpToDate":
        fail("tdx", f"TCB status {dcap.tcb_status} is not UpToDate")
    appraise_tdx(dcap.quote.td, dcap.quote.version, dcap.quote.qe_vendor_id, dcap.eval_data_number)
    code = _verify_code_bundle(checked.collateral, repo, sigstore)
    td = dcap.quote.td
    if code.rtmr1 != td.rtmrs[1].hex() or code.rtmr2 != td.rtmrs[2].hex():
        fail("provenance", "code measurements do not match the quote")
    hardware = _match_hardware(checked.collateral, td.mr_td.hex(), td.rtmrs[0].hex(), sigstore)
    return RouterEvidence(
        tls_public_key=checked.tls_public_key,
        hpke_public_key=checked.hpke_public_key,
        mrtd=td.mr_td.hex(),
        rtmrs=(td.rtmrs[0].hex(), td.rtmrs[1].hex(), td.rtmrs[2].hex(), td.rtmrs[3].hex()),
        hardware=hardware,
        release_digest=code.digest,
        release_tag=code.tag,
        code_measurement=CodeMeasurement(
            type=PREDICATE, registers=(code.snp, code.rtmr1, code.rtmr2)
        ),
        tcb_status=dcap.tcb_status,
        collateral_expires_at=dcap.collateral_expires_at,
    )


def _verify_code_bundle(
    collateral: list[CollateralEntry], repo: str, roots: SigstoreRoots | None
) -> CodeProof:
    entry = next(
        (
            item
            for item in collateral
            if item.role == "reference-values" and item.format == SIGSTORE_CODE_V1
        ),
        None,
    )
    if entry is None:
        fail("provenance", "missing code provenance")
    claimed = _string(get(entry.data, "repo"))
    if claimed != repo:
        fail("provenance", f"collateral names {claimed}, not {repo}")
    tag = _string(get(entry.data, "tag"))
    digest = _string(get(entry.data, "digest"))
    return verify_code(
        get(entry.data, "sigstore_bundle"), repo, None if len(tag) == 0 else tag, digest, roots
    )


def _match_hardware(
    collateral: list[CollateralEntry], mrtd: str, rtmr0: str, roots: SigstoreRoots | None
) -> str:
    entry = next(
        (
            item
            for item in collateral
            if item.role == "reference-values" and item.format == SIGSTORE_HARDWARE_V1
        ),
        None,
    )
    if entry is None:
        fail("provenance", "missing hardware measurements")
    if get(entry.data, "repo") != HARDWARE_REPO:
        fail("provenance", "unexpected hardware catalog publisher")
    digest = _string(get(entry.data, "digest"))
    measurements = verify_hardware(get(entry.data, "sigstore_bundle"), HARDWARE_REPO, digest, roots)
    match = next(
        (
            item
            for item in measurements
            if item.name.split("@")[0] in PROFILES and item.mrtd == mrtd and item.rtmr0 == rtmr0
        ),
        None,
    )
    if match is None:
        fail("policy", "firmware matches no accepted router profile")
    return match.name


def _string(value: Any) -> str:
    if not isinstance(value, str):
        fail("provenance", "collateral field is not a string")
    return value

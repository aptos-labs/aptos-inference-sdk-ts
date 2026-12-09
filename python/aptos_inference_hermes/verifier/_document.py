"""The attestation document envelope. Port of `document.ts`."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from ._bytes import decode_canonical_base64, decode_lower_hex, hex_of, sha256
from ._error import fail
from ._js import MISSING, get, keys, lenient_utf8
from ._json import assert_json

MAX_DOCUMENT_BYTES = 4 * 1024 * 1024
ATTESTATION_V3 = "https://tinfoil.sh/predicate/attestation/v3"
REPORT_DATA_V1 = "https://tinfoil.sh/report-data/v1"
CRYPTO_MATERIAL_V1 = "https://tinfoil.sh/crypto-material/v1"
DEVICE_EVIDENCE_V1 = "https://tinfoil.sh/device-evidence/v1"
TDX_QUOTE_V1 = "https://tinfoil.sh/format/tdx-quote/v1"
TLS_KEY_FORMAT = "https://tinfoil.sh/key/spki-fp-sha256/v1"
HPKE_KEY_FORMAT = "https://tinfoil.sh/key/x25519-hpke/v1"
INTEL_PCS_V1 = "https://tinfoil.sh/collateral/intel-pcs/v1"
SIGSTORE_CODE_V1 = "https://tinfoil.sh/collateral/sigstore-code/v1"
SIGSTORE_HARDWARE_V1 = (
    "https://inference.aptoslabs.com/collateral/sigstore-hardware-measurements/v1"
)

_REPO_PART = re.compile(r"[A-Za-z0-9._-]+")


@dataclass
class CollateralEntry:
    id: str
    role: str
    format: str
    subjects: list[str]
    data: dict[str, Any]


@dataclass
class CheckedDocument:
    cpu_format: str
    quote: bytes
    crypto_material: bytes
    device_evidence: bytes
    tls_public_key: str
    hpke_public_key: str
    device_count: int
    collateral: list[CollateralEntry]
    report_data: bytes


def _object(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        fail("envelope", f"{what} is not an object")
    return value


def _string_field(source: dict[str, Any], key: str, what: str) -> str:
    value = get(source, key)
    if not isinstance(value, str):
        fail("envelope", f"{what}.{key} is not a string")
    return value


def _only(source: dict[str, Any], allowed: list[str], what: str) -> None:
    for key in keys(source):
        if key not in allowed:
            fail("envelope", f"{what} has unknown field {key}")


def is_valid_repo(repo: str) -> bool:
    parts = repo.split("/")
    if len(parts) != 2:
        return False
    return all(len(part) > 0 and _REPO_PART.fullmatch(part) for part in parts)


def check_document(document: bytes, nonce: bytes) -> CheckedDocument:
    document = bytes(document)
    nonce = bytes(nonce)
    if len(document) > MAX_DOCUMENT_BYTES:
        fail("envelope", "document exceeds 4 MiB")
    if len(nonce) != 32:
        fail("envelope", "nonce must be 32 bytes")
    text = lenient_utf8(document)
    if text.encode("utf-8") != document:
        fail("encoding", "document is not valid UTF-8")
    raw = _object(assert_json(text, "encoding"), "document")
    _only(
        raw,
        [
            "format",
            "challenge",
            "cpu_evidence",
            "crypto_material",
            "device_evidence",
            "collateral",
        ],
        "document",
    )
    if get(raw, "format") != ATTESTATION_V3:
        fail("envelope", "unsupported attestation format")

    challenge = _object(get(raw, "challenge"), "challenge")
    _only(challenge, ["nonce", "report_data", "report_data_algorithm"], "challenge")
    if get(challenge, "report_data_algorithm") != REPORT_DATA_V1:
        fail("envelope", "unsupported report data algorithm")
    nonce_hex = _string_field(challenge, "nonce", "challenge")
    if nonce_hex != nonce.hex():
        fail("envelope", "nonce mismatch")
    decode_lower_hex(nonce_hex, "challenge.nonce", 32)
    claimed_report = decode_lower_hex(
        _string_field(challenge, "report_data", "challenge"),
        "challenge.report_data",
        64,
    )

    cpu = _object(get(raw, "cpu_evidence"), "cpu_evidence")
    _only(cpu, ["format", "report_base64", "endorsed"], "cpu_evidence")
    endorsed = _object(get(cpu, "endorsed"), "cpu_evidence.endorsed")
    _only(endorsed, ["crypto_material_hash", "device_evidence_hash"], "cpu_evidence.endorsed")
    crypto = decode_canonical_base64(
        _string_field(raw, "crypto_material", "document"), "crypto_material"
    )
    devices = decode_canonical_base64(
        _string_field(raw, "device_evidence", "document"), "device_evidence"
    )
    crypto_hash = sha256(crypto)
    device_hash = sha256(devices)
    if hex_of(crypto_hash) != _string_field(endorsed, "crypto_material_hash", "endorsed"):
        fail("envelope", "crypto_material hash mismatch")
    if hex_of(device_hash) != _string_field(endorsed, "device_evidence_hash", "endorsed"):
        fail("envelope", "device_evidence hash mismatch")
    report = _report_data(nonce, crypto_hash, device_hash)
    if report != claimed_report:
        fail("envelope", "report data mismatch")

    crypto_json = _object(assert_json(lenient_utf8(crypto), "encoding"), "crypto_material")
    _only(crypto_json, ["format", "items"], "crypto_material")
    if get(crypto_json, "format") != CRYPTO_MATERIAL_V1:
        fail("envelope", "unsupported crypto material format")
    items = get(crypto_json, "items")
    if not isinstance(items, list):
        fail("envelope", "crypto_material.items is not an array")
    material: dict[str, tuple[str, str]] = {}
    for item in items:
        record = _object(item, "crypto_material item")
        _only(record, ["id", "format", "data"], "crypto_material item")
        key_id = _string_field(record, "id", "crypto_material item")
        if key_id in material:
            fail("envelope", f"duplicate crypto_material id {key_id}")
        material[key_id] = (
            _string_field(record, "format", "crypto_material item"),
            _string_field(record, "data", "crypto_material item"),
        )
    tls = _required_key(material, "tls", TLS_KEY_FORMAT)
    hpke = _required_key(material, "hpke", HPKE_KEY_FORMAT)

    device_json = _object(assert_json(lenient_utf8(devices), "encoding"), "device_evidence")
    _only(device_json, ["format", "items"], "device_evidence")
    if get(device_json, "format") != DEVICE_EVIDENCE_V1:
        fail("envelope", "unsupported device evidence format")
    device_items = get(device_json, "items")
    if not isinstance(device_items, list):
        fail("envelope", "device_evidence.items is not an array")

    collateral = _parse_collateral(get(raw, "collateral"))
    cpu_format = _string_field(cpu, "format", "cpu_evidence")
    quote = decode_canonical_base64(_string_field(cpu, "report_base64", "cpu_evidence"), "quote")
    return CheckedDocument(
        cpu_format=cpu_format,
        quote=quote,
        crypto_material=crypto,
        device_evidence=devices,
        tls_public_key=tls,
        hpke_public_key=hpke,
        device_count=len(device_items),
        collateral=collateral,
        report_data=report,
    )


def _required_key(material: dict[str, tuple[str, str]], key_id: str, key_format: str) -> str:
    item = material.get(key_id)
    if item is None or item[0] != key_format:
        fail("policy", f"missing {key_id} key")
    return decode_lower_hex(item[1], key_id, 32).hex()


def _parse_collateral(value: Any) -> list[CollateralEntry]:
    if not isinstance(value, list):
        fail("envelope", "collateral is not an array")
    seen: set[str] = set()
    entries: list[CollateralEntry] = []
    for entry in value:
        record = _object(entry, "collateral")
        _only(record, ["id", "role", "format", "subjects", "data"], "collateral")
        entry_id = _string_field(record, "id", "collateral")
        if entry_id in seen:
            fail("envelope", f"duplicate collateral id {entry_id}")
        seen.add(entry_id)
        role = _string_field(record, "role", "collateral")
        if role not in ("endorsement", "reference-values"):
            fail("envelope", f"unknown collateral role {role}")
        subjects = get(record, "subjects")
        if subjects is None or subjects is MISSING:
            subjects = []
        if not isinstance(subjects, list) or any(not isinstance(s, str) for s in subjects):
            fail("envelope", "collateral subjects are not strings")
        entries.append(
            CollateralEntry(
                id=entry_id,
                role=role,
                format=_string_field(record, "format", "collateral"),
                subjects=subjects,
                data=_object(get(record, "data"), "collateral data"),
            )
        )
    return entries


def _report_data(nonce: bytes, crypto_hash: bytes, device_hash: bytes) -> bytes:
    digest = sha256(REPORT_DATA_V1.encode("utf-8") + nonce + crypto_hash + device_hash)
    return digest + bytes(32)

"""Sigstore bundle verification: DSSE, Fulcio and Rekor. Port of `sigstore.ts`."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography import x509

from ._bytes import decode_canonical_base64, sha256
from ._der import decode_asn1_string, parse_der, sequence
from ._error import fail
from ._js import (
    MISSING,
    date_parse,
    first_item,
    get,
    integer_to_string,
    is_safe_integer,
    json_string,
    keys,
    lenient_utf8,
    node_base64,
    prop,
    strict_equal,
    string_to_number,
    to_int32,
    trim,
)
from ._json import assert_json
from ._x509 import (
    PublicKey,
    cert_verify,
    check_issued,
    load_certificate,
    load_spki,
    not_after,
    not_before,
    public_key,
    raw,
    verify_sha256,
)

GITHUB_ISSUER = "https://token.actions.githubusercontent.com"
TAG_PREFIX = "refs/tags/"
PREDICATE = "https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1"
HARDWARE_PREDICATE = "https://tinfoil.sh/predicate/hardware-measurements/v1"
TRUSTED_ROOT: dict[str, Any] = json.loads(
    (Path(__file__).parent / "trusted_root.json").read_text(encoding="utf-8")
)

_CODE_SIGNING = bytes.fromhex("2b06010505070303")
_GITHUB_PREFIX = "https://github.com/"
_TAG_REF = re.compile(r"refs/tags/[^@]+")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_LOWER_HEX = re.compile(r"[0-9a-f]+")


@dataclass(frozen=True)
class CodeProof:
    tag: str
    digest: str
    snp: str
    rtmr1: str
    rtmr2: str


@dataclass(frozen=True)
class HardwareEntry:
    name: str
    mrtd: str
    rtmr0: str


@dataclass(frozen=True)
class SigstoreRoots:
    trusted_root: dict[str, Any] = field(default_factory=lambda: TRUSTED_ROOT)


@dataclass(frozen=True)
class _Statement:
    predicate_type: str
    predicate: Any
    tag: str


@dataclass(frozen=True)
class _Identity:
    issuer: str
    repository: str
    workflow: str
    runner: str
    ref: str
    commit: str
    not_before: float = 0.0
    not_after: float = 0.0


def verify_code(
    bundle: Any,
    repo: str,
    tag: str | None,
    digest: str,
    roots: SigstoreRoots | None = None,
) -> CodeProof:
    statement = _verify_bundle(bundle, repo, tag, digest, roots or SigstoreRoots())
    if statement.predicate_type != PREDICATE:
        fail("provenance", "unsupported code predicate")
    predicate = _object(statement.predicate)
    tdx = _object(get(predicate, "tdx_measurement"))
    return CodeProof(
        tag=statement.tag,
        digest=digest,
        snp=_register(get(predicate, "snp_measurement"), "SNP"),
        rtmr1=_register(get(tdx, "rtmr1"), "RTMR1"),
        rtmr2=_register(get(tdx, "rtmr2"), "RTMR2"),
    )


def verify_hardware(
    bundle: Any,
    repo: str,
    digest: str,
    roots: SigstoreRoots | None = None,
) -> list[HardwareEntry]:
    statement = _verify_bundle(bundle, repo, None, digest, roots or SigstoreRoots())
    if statement.predicate_type != HARDWARE_PREDICATE:
        fail("provenance", "unsupported hardware predicate")
    entries = _object(statement.predicate)
    measurements: list[HardwareEntry] = []
    for name in keys(entries):
        record = _object(entries[name])
        measurements.append(
            HardwareEntry(
                name=f"{name}@{digest}",
                mrtd=_register(get(record, "mrtd"), "MRTD"),
                rtmr0=_register(get(record, "rtmr0"), "RTMR0"),
            )
        )
    if not measurements:
        fail("provenance", "hardware catalog is empty")
    return measurements


def _verify_bundle(
    bundle: Any,
    repo: str,
    tag: str | None,
    digest: str,
    roots: SigstoreRoots,
) -> _Statement:
    record = _object(bundle)
    if get(record, "verificationMaterial") is not MISSING:
        material = _object(get(record, "verificationMaterial"))
        if "x509CertificateChain" in material:
            fail("provenance", "legacy bundle format")
    envelope = _object(get(record, "dsseEnvelope"))
    payload_type = _string(get(envelope, "payloadType"))
    if payload_type != "application/vnd.in-toto+json":
        fail("provenance", "unexpected DSSE payload type")
    payload = decode_canonical_base64(_string(get(envelope, "payload")), "DSSE payload")
    statement = _object(assert_json(lenient_utf8(payload), "provenance"))
    signatures = get(envelope, "signatures")
    if not isinstance(signatures, list) or len(signatures) != 1:
        fail("provenance", "expected one DSSE signature")
    signature = decode_canonical_base64(
        _string(get(_object(signatures[0]), "sig")), "DSSE signature"
    )
    certificate = _leaf_certificate(record)
    type_bytes = payload_type.encode("utf-8")
    pae = b"".join(
        (
            b"DSSEv1 ",
            str(len(type_bytes)).encode("ascii"),
            b" ",
            type_bytes,
            b" ",
            str(len(payload)).encode("ascii"),
            b" ",
            payload,
        )
    )
    if not verify_sha256(public_key(certificate), pae, signature):
        fail("provenance", "DSSE signature is invalid")
    identity = _verify_fulcio(certificate, roots.trusted_root)
    _check_identity(identity, repo, tag)
    integrated = _verify_rekor(
        record,
        raw(certificate),
        signature,
        payload,
        identity.not_before,
        identity.not_after,
        roots.trusted_root,
    )
    if integrated < identity.not_before or integrated > identity.not_after:
        fail("provenance", "Rekor time is outside the certificate validity")
    subjects = get(statement, "subject")
    if not isinstance(subjects, list) or len(subjects) == 0:
        fail("provenance", "statement has no subject")
    subject_digest = get(_object(get(_object(subjects[0]), "digest")), "sha256")
    if not isinstance(subject_digest, str) or subject_digest.lower() != digest:
        fail("provenance", "subject digest mismatch")
    return _Statement(
        predicate_type=_string(get(statement, "predicateType")),
        predicate=get(statement, "predicate"),
        tag=identity.ref[len(TAG_PREFIX) :],
    )


def _leaf_certificate(bundle: dict[str, Any]) -> x509.Certificate:
    material = _object(get(bundle, "verificationMaterial"))
    raw_bytes = get(_object(get(material, "certificate")), "rawBytes")
    return load_certificate(decode_canonical_base64(_string(raw_bytes), "signing certificate"))


def _valid_for(valid_for: Any) -> tuple[float | None, float | None]:
    start = prop(valid_for, "start")
    end = prop(valid_for, "end")
    return (
        None if start is MISSING else date_parse(start) / 1000,
        None if end is MISSING else date_parse(end) / 1000,
    )


def _items(value: Any) -> list[Any]:
    """A `for ... of` loop or `.map` over a trusted-root array."""
    if not isinstance(value, list):
        raise TypeError("value is not iterable")
    return value


def _verify_fulcio(leaf: x509.Certificate, root: dict[str, Any]) -> _Identity:
    if not _has_key_usage(raw(leaf), 0x80) or not _has_code_signing(raw(leaf)):
        fail("provenance", "certificate cannot sign code")
    start_time = not_before(leaf)
    end_time = not_after(leaf)
    matched = False
    for authority in _items(prop(root, "certificateAuthorities")):
        start, end = _valid_for(prop(authority, "validFor"))
        if (start is not None and start_time < start) or (end is not None and start_time > end):
            continue
        certificates = _items(prop(prop(authority, "certChain"), "certificates"))
        certs = [load_certificate(node_base64(prop(item, "rawBytes"))) for item in certificates]
        for issuer in certs:
            if cert_verify(leaf, public_key(issuer)) and check_issued(leaf, issuer):
                _verify_authority(certs, issuer)
                matched = True
    if not matched:
        fail("provenance", "certificate is not signed by a trusted Fulcio authority")
    identity = _read_identity(leaf)
    return _Identity(
        issuer=identity.issuer,
        repository=identity.repository,
        workflow=identity.workflow,
        runner=identity.runner,
        ref=identity.ref,
        commit=identity.commit,
        not_before=start_time,
        not_after=end_time,
    )


def _verify_authority(certs: list[x509.Certificate], issuer: x509.Certificate) -> None:
    start = next(index for index, cert in enumerate(certs) if cert is issuer)
    for index in range(start, len(certs) - 1):
        if not cert_verify(certs[index], public_key(certs[index + 1])):
            fail("provenance", "Fulcio chain is invalid")
    last = certs[-1]
    if not cert_verify(last, public_key(last)):
        fail("provenance", "Fulcio chain does not end at a root")


def _read_identity(cert: x509.Certificate) -> _Identity:
    values: dict[str, str] = {}
    # The values come from the DER, so they are the ones that Fulcio signed.
    for oid, value in _certificate_extensions(raw(cert)):
        values[oid] = value
    if "1.3.6.1.4.1.57264.1.8" in values:
        issuer = values["1.3.6.1.4.1.57264.1.8"]
    else:
        issuer = values.get("1.3.6.1.4.1.57264.1.1", "")
    repository = values.get("1.3.6.1.4.1.57264.1.5", "")
    if len(repository) == 0:
        repository = values.get("1.3.6.1.4.1.57264.1.12", "")
        if repository.startswith(_GITHUB_PREFIX):
            repository = repository[len(_GITHUB_PREFIX) :]
    workflow = values.get("1.3.6.1.4.1.57264.1.9", "")
    if len(issuer) == 0 or len(repository) == 0 or len(workflow) == 0:
        fail("provenance", "certificate is missing a Fulcio identity extension")
    return _Identity(
        issuer=issuer,
        repository=repository,
        workflow=workflow,
        runner=values.get("1.3.6.1.4.1.57264.1.11", ""),
        ref=values.get("1.3.6.1.4.1.57264.1.14", ""),
        commit=values.get("1.3.6.1.4.1.57264.1.13", ""),
    )


def _extension_value(der: bytes, oid: str) -> bytes | None:
    cert = sequence(parse_der(der))
    if not cert:
        return None
    extensions = next((item for item in sequence(cert[0]) if item.tag == 0xA3), None)
    if extensions is None:
        return None
    for extension in sequence(parse_der(extensions.value)):
        parts = sequence(extension)
        if parts and _decode_oid(parts[0].value) == oid:
            octet = next((part for part in parts if part.tag == 0x04), None)
            return None if octet is None else octet.value
    return None


def _has_key_usage(der: bytes, bit: int) -> bool:
    value = _extension_value(der, "2.5.29.15")
    if value is None or len(value) == 0 or value[0] != 0x03:
        return False
    unused = value[2] if len(value) > 2 else 8
    data = value[3] if len(value) > 3 else 0
    return unused < 8 and (data & bit) != 0


def _has_code_signing(der: bytes) -> bool:
    value = _extension_value(der, "2.5.29.37")
    return value is not None and _CODE_SIGNING in value


def _certificate_extensions(der: bytes) -> list[tuple[str, str]]:
    cert = sequence(parse_der(der))
    if not cert:
        return []
    extensions = next((item for item in sequence(cert[0]) if item.tag == 0xA3), None)
    if extensions is None:
        return []
    out: list[tuple[str, str]] = []
    for extension in sequence(parse_der(extensions.value)):
        parts = sequence(extension)
        value = next((part for part in parts if part.tag == 0x04), None)
        if not parts or value is None:
            continue
        out.append((_decode_oid(parts[0].value), decode_asn1_string(value.value)))
    return out


def _decode_oid(data: bytes) -> str:
    first = data[0] if data else 0
    parts = [first // 40, first % 40]
    value = 0
    for byte in data[1:]:
        value = to_int32(value << 7) | (byte & 0x7F)
        if byte & 0x80 == 0:
            parts.append(value)
            value = 0
    return ".".join(str(part) for part in parts)


def _check_identity(identity: _Identity, repo: str, tag: str | None) -> None:
    if identity.issuer != GITHUB_ISSUER:
        fail("provenance", "certificate is not from GitHub Actions")
    if identity.repository != repo:
        fail("provenance", "certificate repository does not match")
    workflow = re.compile(
        rf"https://github\.com/{re.escape(repo)}/\.github/workflows/[^/@]+@refs/tags/[^@]+"
    )
    if not workflow.fullmatch(identity.workflow):
        fail("provenance", "certificate workflow does not match")
    if identity.runner != "github-hosted":
        fail("provenance", "build did not run on a GitHub-hosted runner")
    if not _TAG_REF.fullmatch(identity.ref):
        fail("provenance", "build ref is not a tag")
    if tag is not None and identity.ref != f"{TAG_PREFIX}{tag}":
        fail("provenance", "build ref does not match the tag")
    if not _COMMIT.fullmatch(identity.commit):
        fail("provenance", "source digest is not a commit SHA")


def _verify_rekor(
    bundle: dict[str, Any],
    certificate: bytes,
    signature: bytes,
    payload: bytes,
    start_time: float,
    end_time: float,
    root: dict[str, Any],
) -> int:
    entries = get(_object(get(bundle, "verificationMaterial")), "tlogEntries")
    if not isinstance(entries, list) or len(entries) != 1:
        fail("provenance", "expected one Rekor entry")
    entry = _object(entries[0])
    integrated = _integer(get(entry, "integratedTime"))
    if integrated < start_time or integrated > end_time:
        fail("provenance", "integrated time is outside the certificate")
    body = decode_canonical_base64(_string(get(entry, "canonicalizedBody")), "Rekor body")
    parsed = _object(assert_json(lenient_utf8(body), "provenance"))
    kind = _object(get(entry, "kindVersion"))
    if not strict_equal(get(parsed, "kind"), get(kind, "kind")) or not strict_equal(
        get(parsed, "apiVersion"), get(kind, "version")
    ):
        fail("provenance", "Rekor kind does not match")
    spec = _object(get(parsed, "spec"))
    logged = _object(first_item(get(spec, "signatures")))
    verifier = decode_canonical_base64(_string(get(logged, "verifier")), "verifier")
    logged_cert = load_certificate(lenient_utf8(verifier).encode("utf-8"))
    if raw(logged_cert) != certificate:
        fail("provenance", "Rekor certificate does not match the bundle")
    logged_sig = decode_canonical_base64(_string(get(logged, "signature")), "Rekor signature")
    if logged_sig != signature:
        fail("provenance", "Rekor signature does not match the bundle")
    payload_hash = _object(get(spec, "payloadHash"))
    if get(payload_hash, "algorithm") != "sha256" or get(payload_hash, "value") != (
        sha256(payload).hex()
    ):
        fail("provenance", "Rekor payload hash does not match")
    log_id = _string(get(_object(get(entry, "logId")), "keyId"))
    key = _rekor_key(root, log_id, integrated)
    set_payload = (
        '{"body":'
        + json_string(_string(get(entry, "canonicalizedBody")))
        + ',"integratedTime":'
        + integer_to_string(integrated)
        + ',"logID":"'
        + node_base64(log_id).hex()
        + '","logIndex":'
        + integer_to_string(_integer(get(entry, "logIndex")))
        + "}"
    )
    entry_timestamp = decode_canonical_base64(
        _string(get(_object(get(entry, "inclusionPromise")), "signedEntryTimestamp")), "SET"
    )
    if not verify_sha256(key, set_payload.encode("utf-8"), entry_timestamp):
        fail("provenance", "signed entry timestamp is invalid")
    proof = _object(_object(get(entry, "inclusionProof")))
    checkpoint = _verify_checkpoint(
        _string(get(_object(get(proof, "checkpoint")), "envelope")), key
    )
    root_hash = decode_canonical_base64(_string(get(proof, "rootHash")), "root hash")
    if root_hash != checkpoint:
        fail("provenance", "inclusion root does not match the checkpoint")
    index = _integer(get(proof, "logIndex"))
    size = _integer(get(proof, "treeSize"))
    hashes = get(proof, "hashes")
    if not isinstance(hashes, list):
        raise TypeError("proof.hashes.map is not a function")
    siblings = [decode_canonical_base64(_string(item), "proof hash") for item in hashes]
    leaf = sha256(b"\x00" + body)
    if _inclusion_root(index, leaf, size, siblings) != root_hash:
        fail("provenance", "inclusion proof is invalid")
    return integrated


def _rekor_key(root: dict[str, Any], log_id: str, at: int) -> PublicKey:
    for log in _items(prop(root, "tlogs")):
        if not strict_equal(prop(prop(log, "logId"), "keyId"), log_id):
            continue
        key = prop(log, "publicKey")
        start, end = _valid_for(prop(key, "validFor"))
        if (start is not None and at < start) or (end is not None and at > end):
            continue
        return load_spki(node_base64(prop(key, "rawBytes")))
    fail("provenance", "no Rekor key for this log")


def _verify_checkpoint(envelope: str, key: PublicKey) -> bytes:
    note, separator, signatures = trim(envelope).partition("\n\n")
    if not separator:
        fail("provenance", "checkpoint has no signature")
    lines = note.split("\n")
    if len(lines) < 3:
        fail("provenance", "bad checkpoint")
    origin, size, root_hash = lines[0], lines[1], lines[2]
    other = "".join(f"{line}\n" for line in lines[3:])
    message = f"{origin}\n{size}\n{root_hash}\n{other}".encode()
    for line in signatures.split("\n"):
        if len(trim(line)) == 0:
            continue
        if not line.startswith("—"):
            fail("provenance", "bad checkpoint signature")
        parts = line.split(" ")
        signed = node_base64(parts[2] if len(parts) > 2 else "")
        if len(signed) <= 4:
            continue
        if verify_sha256(key, message, signed[4:]):
            return node_base64(root_hash)
    fail("provenance", "checkpoint signature is invalid")


def _inclusion_root(index: int, leaf: bytes, size: int, proof: list[bytes]) -> bytes:
    if index < 0 or index >= size:
        fail("provenance", "inclusion index is outside the tree")
    inner = _bit_length(to_int32(index) ^ to_int32(size - 1))
    border = _bit_count(index >> inner)
    if len(proof) != inner + border:
        fail("provenance", "inclusion proof has the wrong size")
    current = leaf
    for level in range(inner):
        sibling = proof[level]
        if (to_int32(index) >> level) & 1 == 0:
            current = _node(current, sibling)
        else:
            current = _node(sibling, current)
    for sibling in proof[inner:]:
        current = _node(sibling, current)
    return current


def _node(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right)


def _bit_length(value: int) -> int:
    return value.bit_length() if value > 0 else 0


def _bit_count(value: int) -> int:
    """The loop in TS counts bits with `>>>=`, which keeps only the low 32 bits."""
    return bin(value & 0xFFFFFFFF).count("1") if value > 0 else 0


def _integer(value: Any) -> int:
    if isinstance(value, bool):
        parsed: Any = float("nan")
    elif isinstance(value, (int, float)):
        parsed = value
    elif isinstance(value, str):
        parsed = string_to_number(value)
    else:
        parsed = float("nan")
    if not is_safe_integer(parsed) or parsed < 0:
        fail("provenance", "expected an unsigned integer")
    return int(parsed)


def _register(value: Any, name: str) -> str:
    if not isinstance(value, str) or len(value) != 96 or not _LOWER_HEX.fullmatch(value):
        fail("provenance", f"{name} is malformed")
    return value


def _object(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        fail("provenance", "expected an object")
    return value


def _string(value: Any) -> str:
    if not isinstance(value, str):
        fail("provenance", "expected a string")
    return value

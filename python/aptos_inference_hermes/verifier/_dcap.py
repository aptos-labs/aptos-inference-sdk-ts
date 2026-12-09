"""Intel DCAP quote verification against the Intel PCS collateral. Port of `dcap.ts`."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from functools import cmp_to_key
from typing import Any

from cryptography import x509

from ._bytes import decode_canonical_base64, equal_bytes, p256_spki, rs_to_der, sha256, zero
from ._der import Der, child_by_oid, encode_oid, parse_der, sequence, unwrap_octet
from ._document import INTEL_PCS_V1, CollateralEntry
from ._error import VerificationError, fail
from ._intel_root import INTEL_SGX_ROOT_CA_DER
from ._js import (
    JS_WHITESPACE,
    MISSING,
    date_parse,
    get,
    is_safe_integer,
    keys,
    lenient_utf8,
    node_hex,
    prop,
    utf16_units,
)
from ._json import assert_json, parse, raw_object_member
from ._quote import ParsedQuote, QeReport, TdReport, parse_quote
from ._x509 import (
    PublicKey,
    cert_verify,
    check_issued,
    encode_tlv,
    keys_equal,
    load_certificate,
    load_spki,
    name_key,
    not_after,
    not_before,
    public_key,
    raw,
    serial,
    unsigned_serial,
    verify_sha256,
)

INTEL_VENDOR = bytes.fromhex("939a7233f79c4ca9940a0db3957f0607")
_SGX_EXTENSION_OID = encode_oid("1.2.840.113741.1.13.1")
_PEM_BLOCK = re.compile(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----")
_PEM_FILLER = re.compile("[" + re.escape(JS_WHITESPACE) + "\x00]")
_ANY_HEX = re.compile(r"[0-9a-fA-F]+")
_HEX_DIGITS = frozenset(b"0123456789abcdefABCDEF")


@dataclass
class TcbLevel:
    sgx: list[int]
    tdx: list[int]
    pce: int
    status: str
    date: str
    advisories: list[str]


@dataclass
class ModuleLevel:
    isvsvn: int
    status: str
    date: str
    advisories: list[str]


@dataclass
class ModuleIdentity:
    id: str
    mrsigner: bytes
    attributes: bytes
    attributes_mask: bytes
    levels: list[ModuleLevel]


@dataclass
class TcbModule:
    mrsigner: bytes
    attributes: bytes
    attributes_mask: bytes


@dataclass
class TcbInfo:
    id: str
    version: int
    issue: float
    next: float
    fmspc: bytes
    eval: int
    module: TcbModule
    identities: list[ModuleIdentity]
    levels: list[TcbLevel]


@dataclass
class QeIdentity:
    id: str
    version: int
    issue: float
    next: float
    miscselect: int
    miscselect_mask: int
    attributes: bytes
    attributes_mask: bytes
    mrsigner: bytes
    isv_prod_id: int
    levels: list[ModuleLevel]


@dataclass
class DcapResult:
    quote: ParsedQuote
    tcb_status: str
    advisory_ids: list[str]
    eval_data_number: int
    collateral_expires_at: float


@dataclass
class Crl:
    issuer: x509.Certificate
    serials: list[int]


@dataclass
class _Pcs:
    tcb_body: str
    tcb_chain: str
    qe_body: str
    qe_chain: str
    pck_crl: bytes
    root_crl: bytes


def verify_dcap(
    quote_bytes: bytes,
    collateral: list[CollateralEntry],
    now: float,
    root_der: bytes = INTEL_SGX_ROOT_CA_DER,
) -> DcapResult:
    quote = parse_quote(quote_bytes)
    if quote.qe_vendor_id != INTEL_VENDOR:
        fail("dcap", "unexpected QE vendor")
    root = load_certificate(root_der)
    pcs = _load_pcs(collateral)
    root_crl = read_crl(pcs.root_crl, public_key(root), root, now)
    pck_certs = _pem_certs(quote.pck_chain_pem)
    if len(pck_certs) < 2:
        fail("dcap", "PCK chain is too short")
    pck_issuer = pck_certs[1]
    pck_crl = read_crl(pcs.pck_crl, public_key(pck_issuer), pck_issuer, now)
    check_chain(pck_certs, root, now, [root_crl, pck_crl])
    tcb_certs = _pem_certs(pcs.tcb_chain.encode("utf-8"))
    check_chain(tcb_certs, root, now, [root_crl, pck_crl])
    tcb_raw = pcs.tcb_body
    tcb_signed = raw_object_member(tcb_raw, "tcbInfo", "dcap").encode("utf-8")
    tcb_signature = _decode_hex_signature(parse(raw_object_member(tcb_raw, "signature", "dcap")))
    _verify_signed(tcb_certs[0], tcb_signed, tcb_signature)
    tcb = _parse_tcb(parse(lenient_utf8(tcb_signed)))
    if now < tcb.issue:
        fail("dcap", "TCB info is not yet valid")
    if now > tcb.next:
        fail("dcap", "TCB info has expired")

    qe_certs = _pem_certs(pcs.qe_chain.encode("utf-8"))
    if not _certs_equal(qe_certs, tcb_certs):
        check_chain(qe_certs, root, now, [root_crl, pck_crl])
    qe_raw = pcs.qe_body
    qe_signed = raw_object_member(qe_raw, "enclaveIdentity", "dcap").encode("utf-8")
    qe_signature = _decode_hex_signature(parse(raw_object_member(qe_raw, "signature", "dcap")))
    _verify_signed(qe_certs[0], qe_signed, qe_signature)
    qe = _parse_qe_identity(parse(lenient_utf8(qe_signed)))
    if now < qe.issue:
        fail("dcap", "QE identity is not yet valid")
    if now > qe.next:
        fail("dcap", "QE identity has expired")
    if qe.id != "TD_QE" or qe.version not in (2, 3):
        fail("dcap", "QE identity is not TD_QE")

    pck = pck_certs[0]
    fmspc, cpu_svn, pce_svn = _read_pck(raw(pck))
    if fmspc != tcb.fmspc:
        fail("dcap", "FMSPC mismatch")
    _verify_raw(public_key(pck), quote.qe_report.raw, quote.qe_signature)
    bound = sha256(quote.attestation_key + quote.qe_auth_data)
    if quote.qe_report.report_data[:32] != bound:
        fail("dcap", "QE report data mismatch")
    qe_level = match_qe(quote.qe_report, qe)
    _verify_raw(load_spki(p256_spki(quote.attestation_key)), quote.signed, quote.signature)

    if tcb.version < 3 or tcb.id != "TDX":
        fail("dcap", "TCB info is not TDX")
    platform_levels = evaluate_tdx(tcb, cpu_svn, pce_svn, quote.td.tee_tcb_svn)
    _verify_module(tcb, quote.td)
    advisories = [
        advisory for level in [*platform_levels, qe_level] for advisory in level.advisories
    ]
    return DcapResult(
        quote=quote,
        tcb_status="UpToDate",
        advisory_ids=list(dict.fromkeys(advisories)),
        eval_data_number=tcb.eval,
        collateral_expires_at=min(tcb.next, qe.next),
    )


def _load_pcs(entries: list[CollateralEntry]) -> _Pcs:
    entry = next(
        (
            item
            for item in entries
            if item.role == "endorsement" and item.format == INTEL_PCS_V1 and "cpu" in item.subjects
        ),
        None,
    )
    if entry is None:
        fail("dcap", "missing Intel PCS collateral")
    responses = get(entry.data, "responses")
    if not isinstance(responses, list):
        fail("dcap", "Intel collateral has no responses")
    tcb_body: str | None = None
    tcb_chain: str | None = None
    qe_body: str | None = None
    qe_chain: str | None = None
    pck_crl: bytes | None = None
    root_crl: bytes | None = None
    for response in responses:
        if not isinstance(response, dict):
            fail("dcap", "bad PCS response")
        url = get(response, "url")
        body = get(response, "body_base64")
        if not isinstance(url, str) or not isinstance(body, str):
            fail("dcap", "bad PCS response")
        data = decode_canonical_base64(body, url)
        kind = _classify(url)
        if kind == "pckcrl":
            pck_crl = data
            _header(get(response, "headers"), ["SGX-PCK-CRL-Issuer-Chain"])
            continue
        if kind == "tcb":
            tcb_body = lenient_utf8(data)
            tcb_chain = _header(
                get(response, "headers"), ["SGX-TCB-Info-Issuer-Chain", "TCB-Info-Issuer-Chain"]
            )
        elif kind == "qe":
            qe_body = lenient_utf8(data)
            qe_chain = _header(get(response, "headers"), ["SGX-Enclave-Identity-Issuer-Chain"])
        elif kind == "rootcrl":
            root_crl = data
        else:
            fail("dcap", f"unrecognized PCS response {url}")
    for response in responses:
        if _classify(get(response, "url")) == "pckcrl":
            _header(get(response, "headers"), ["SGX-PCK-CRL-Issuer-Chain"])
    if (
        tcb_body is None
        or tcb_chain is None
        or qe_body is None
        or qe_chain is None
        or pck_crl is None
        or root_crl is None
    ):
        fail("dcap", "Intel collateral is incomplete")
    assert_json(tcb_body, "dcap")
    assert_json(qe_body, "dcap")
    return _Pcs(tcb_body, tcb_chain, qe_body, qe_chain, pck_crl, root_crl)


def _classify(url: str) -> str:
    parts = url.split("://")
    if len(parts) < 2:
        return "other"
    rest = re.split(r"[?#]", parts[1])[0].rstrip("/")
    path = rest[rest.find("/") + 1 :]
    if path.endswith("/pckcrl"):
        return "pckcrl"
    if path.endswith("/tcb"):
        return "tcb"
    if path.endswith("/qe/identity"):
        return "qe"
    if path.endswith((".der", "/rootcacrl")):
        return "rootcrl"
    return "other"


def _header(headers: Any, names: list[str]) -> str:
    if not isinstance(headers, (dict, list)):
        fail("dcap", "PCS response has no headers")
    if isinstance(headers, dict):
        wanted = [name.lower() for name in names]
        for key in keys(headers):
            if key.lower() not in wanted:
                continue
            value = headers[key]
            first = (value[0] if value else MISSING) if isinstance(value, list) else value
            if not isinstance(first, str) or len(first) == 0:
                fail("dcap", f"empty {names[0]} header")
            return _percent_decode(first)
    fail("dcap", f"missing {names[0]} header")


def _percent_decode(value: str) -> str:
    units = utf16_units(value)
    out = bytearray()
    index = 0
    while index < len(units):
        unit = units[index]
        if unit == 0x25:
            pair = units[index + 1 : index + 3]
            if len(pair) != 2 or any(item not in _HEX_DIGITS for item in pair):
                fail("dcap", "bad percent-encoding")
            out.append(int(bytes(pair).decode("ascii"), 16))
            index += 3
        else:
            out.append(unit & 0xFF)
            index += 1
    return lenient_utf8(bytes(out))


def read_crl(data: bytes, key: PublicKey, issuer: x509.Certificate, now: float) -> Crl:
    top = parse_der(data)
    if top.end != len(data):
        fail("dcap", "trailing bytes after the CRL")
    outer = sequence(top)
    if len(outer) != 3 or outer[2].tag != 0x03:
        fail("dcap", "malformed CRL")
    tbs, signature = outer[0], outer[2]
    if len(signature.value) == 0 or signature.value[0] != 0:
        fail("dcap", "CRL signature has unused bits")
    signed = data[top.header + tbs.start : top.header + tbs.end]
    if not verify_sha256(key, signed, signature.value[1:]):
        fail("dcap", "CRL signature is invalid")
    try:
        crl = x509.load_der_x509_crl(_with_signed_algorithm(top, outer) or data)
    except ValueError:
        fail("dcap", "malformed CRL")
    if name_key(crl.issuer) != name_key(issuer.subject):
        fail("dcap", "CRL issuer does not match the signer")
    if crl.last_update_utc.timestamp() > now:
        fail("dcap", "CRL is not yet valid")
    next_update = crl.next_update_utc
    if next_update is None:
        fail("dcap", "CRL has no nextUpdate")
    if now > next_update.timestamp():
        fail("dcap", "CRL has expired")
    return Crl(issuer=issuer, serials=[unsigned_serial(entry.serial_number) for entry in crl])


def _with_signed_algorithm(top: Der, outer: list[Der]) -> bytes | None:
    """The CRL with its outer signature algorithm replaced by the one in the signed part.

    `cryptography` refuses a CRL whose two algorithm fields differ. `@peculiar/x509` does not
    compare them. Only an outer OID alone or with NULL parameters is replaced. Other outer forms
    that `@peculiar/x509` reads still fail here.
    """
    tbs, algorithm, signature = outer
    try:
        fields = sequence(tbs)
        signed = fields[1] if fields[0].tag == 0x02 else fields[0]
        parts = sequence(algorithm)
    except (VerificationError, IndexError):
        return None
    oid = parts[0] if parts else None
    if oid is None or oid.tag != 0x06 or (oid.value and oid.value[-1] & 0x80):
        return None
    if len(parts) > 2 or (len(parts) == 2 and (parts[1].tag, parts[1].value) != (0x05, b"")):
        return None
    content = top.value
    return encode_tlv(
        0x30,
        content[tbs.start : tbs.end]
        + tbs.value[signed.start : signed.end]
        + content[signature.start : signature.end],
    )


def _pem_certs(pem: bytes) -> list[x509.Certificate]:
    text = lenient_utf8(pem)
    blocks = _PEM_BLOCK.findall(text)
    if not blocks:
        fail("dcap", "certificate chain is not PEM")
    if _PEM_FILLER.sub("", _PEM_BLOCK.sub("", text)):
        fail("dcap", "PEM chain has extra content")
    return [load_certificate(block.encode("utf-8")) for block in blocks]


def check_chain(
    certs: list[x509.Certificate], root: x509.Certificate, now: float, crls: list[Crl]
) -> None:
    root_key = public_key(root)
    chain = certs[:-1] if certs and keys_equal(public_key(certs[-1]), root_key) else certs
    anchors = [*chain, root]
    for index, cert in enumerate(chain):
        issuer = anchors[index + 1]
        if not cert_verify(cert, public_key(issuer)) or not check_issued(cert, issuer):
            fail("dcap", "certificate chain is invalid")
        start = not_before(cert)
        end = not_after(cert)
        if now < start or now >= end:
            fail("dcap", "certificate is outside its validity")
        crl = next(
            (
                item
                for item in crls
                if raw(item.issuer) == raw(issuer)
                or keys_equal(public_key(item.issuer), public_key(issuer))
            ),
            None,
        )
        if crl is None:
            fail("dcap", "no CRL covers a certificate issuer")
        if serial(cert) in crl.serials:
            fail("dcap", "certificate is revoked")


def _certs_equal(left: list[x509.Certificate], right: list[x509.Certificate]) -> bool:
    return len(left) == len(right) and all(
        raw(cert) == raw(other) for cert, other in zip(left, right, strict=True)
    )


def _verify_signed(cert: x509.Certificate, payload: bytes, signature: bytes) -> None:
    if not verify_sha256(public_key(cert), payload, rs_to_der(signature)):
        fail("dcap", "Intel signature is invalid")


def _verify_raw(key: PublicKey, payload: bytes, signature: bytes) -> None:
    if not verify_sha256(key, payload, rs_to_der(signature)):
        fail("dcap", "quote signature is invalid")


def _decode_hex_signature(value: Any) -> bytes:
    if not isinstance(value, str) or not _ANY_HEX.fullmatch(value) or len(value) != 128:
        fail("dcap", "Intel signature is not 64 bytes of hex")
    return bytes.fromhex(value)


def _parse_tcb(info: Any) -> TcbInfo:
    raw_levels = prop(info, "tcbLevels")
    levels = [_parse_level(item) for item in raw_levels] if isinstance(raw_levels, list) else []
    levels.sort(key=cmp_to_key(_compare_levels))
    module = _object(prop(info, "tdxModule"))
    raw_identities = prop(info, "tdxModuleIdentities")
    identities = (
        [_parse_identity(item) for item in raw_identities]
        if isinstance(raw_identities, list)
        else []
    )
    return TcbInfo(
        id=_string(prop(info, "id")),
        version=_number(prop(info, "version")),
        issue=_time(_string(prop(info, "issueDate"))),
        next=_time(_string(prop(info, "nextUpdate"))),
        fmspc=node_hex(_string(prop(info, "fmspc"))),
        eval=_number(prop(info, "tcbEvaluationDataNumber")),
        module=TcbModule(
            mrsigner=_hex_buf(_string(get(module, "mrsigner")), 48),
            attributes=_hex_buf(_string(get(module, "attributes")), 8),
            attributes_mask=_hex_buf(_string(get(module, "attributesMask")), 8),
        ),
        identities=identities,
        levels=levels,
    )


def _parse_module_level(level: Any) -> ModuleLevel:
    item = _object(level)
    tcb = _object(get(item, "tcb"))
    return ModuleLevel(
        isvsvn=_number(get(tcb, "isvsvn")),
        status=_string(get(item, "tcbStatus")),
        date=_string(get(item, "tcbDate")),
        advisories=_advisories(get(item, "advisoryIDs")),
    )


def _parse_identity(value: Any) -> ModuleIdentity:
    record = _object(value)
    raw_levels = get(record, "tcbLevels")
    levels = (
        [_parse_module_level(level) for level in raw_levels] if isinstance(raw_levels, list) else []
    )
    return ModuleIdentity(
        id=_string(get(record, "id")),
        mrsigner=_hex_buf(_string(get(record, "mrsigner")), 48),
        attributes=_hex_buf(_string(get(record, "attributes")), 8),
        attributes_mask=_hex_buf(_string(get(record, "attributesMask")), 8),
        levels=levels,
    )


def _parse_level(value: Any) -> TcbLevel:
    record = _object(value)
    tcb = _object(get(record, "tcb"))
    return TcbLevel(
        sgx=_components(get(tcb, "sgxtcbcomponents")),
        tdx=_components(get(tcb, "tdxtcbcomponents")),
        pce=_number(get(tcb, "pcesvn")),
        status=_string(get(record, "tcbStatus")),
        date=_string(get(record, "tcbDate")),
        advisories=_advisories(get(record, "advisoryIDs")),
    )


def _parse_qe_identity(info: Any) -> QeIdentity:
    raw_levels = prop(info, "tcbLevels")
    levels = (
        [_parse_module_level(level) for level in raw_levels] if isinstance(raw_levels, list) else []
    )
    return QeIdentity(
        id=_string(prop(info, "id")),
        version=_number(prop(info, "version")),
        issue=_time(_string(prop(info, "issueDate"))),
        next=_time(_string(prop(info, "nextUpdate"))),
        miscselect=int.from_bytes(_hex_buf(_string(prop(info, "miscselect")), 4), "little"),
        miscselect_mask=int.from_bytes(
            _hex_buf(_string(prop(info, "miscselectMask")), 4), "little"
        ),
        attributes=_hex_buf(_string(prop(info, "attributes")), 16),
        attributes_mask=_hex_buf(_string(prop(info, "attributesMask")), 16),
        mrsigner=_hex_buf(_string(prop(info, "mrsigner")), 32),
        isv_prod_id=_number(prop(info, "isvprodid")),
        levels=levels,
    )


def _components(value: Any) -> list[int]:
    if not isinstance(value, list):
        return []
    return [_number(get(_object(item), "svn")) for item in value]


def _advisories(value: Any) -> list[str]:
    if value is MISSING:
        return []
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        fail("dcap", "bad advisory IDs")
    return value


def _compare_levels(a: TcbLevel, b: TcbLevel) -> int:
    return _compare_bytes(b.sgx, a.sgx) or (b.pce - a.pce) or _compare_bytes(b.tdx, a.tdx)


def _compare_bytes(left: list[int], right: list[int]) -> int:
    for index in range(min(len(left), len(right))):
        if left[index] != right[index]:
            return left[index] - right[index]
    return len(left) - len(right)


def evaluate_tdx(tcb: TcbInfo, cpu: bytes, pce: int, tee: bytes) -> list[TcbLevel | ModuleLevel]:
    """The platform level and the TDX module level must each be UpToDate on their own, as in
    go-tdx-guest. The statuses are not converged."""
    level = next((item for item in tcb.levels if _meets(item, cpu, pce, tee)), None)
    if level is None:
        fail("dcap", "no matching TCB level")
    _require_up_to_date("TCB", level.status)
    module = _match_module(tcb, tee)
    if module is None:
        return [level]
    _require_up_to_date("TDX module TCB", module.status)
    return [level, module]


def _require_up_to_date(component: str, status: str) -> None:
    if status != "UpToDate":
        fail("tdx", f"{component} status is not UpToDate, found {status}")


def _meets(level: TcbLevel, cpu: bytes, pce: int, tee: bytes) -> bool:
    if pce < level.pce or len(level.sgx) != len(cpu):
        return False
    if any(byte < level.sgx[index] for index, byte in enumerate(cpu)):
        return False
    if len(level.tdx) != len(tee):
        return False
    skip = 2 if tee[1] > 0 else 0
    return not any(index >= skip and byte < level.tdx[index] for index, byte in enumerate(tee))


def _highest_svn(levels: list[ModuleLevel], svn: int) -> ModuleLevel | None:
    """The level with the highest threshold that `svn` still meets. Intel publishes levels in
    descending order, but a signed document does not have to."""
    match: ModuleLevel | None = None
    for level in levels:
        if svn < level.isvsvn:
            continue
        if match is None or level.isvsvn > match.isvsvn:
            match = level
    return match


def _module_id(version: int) -> str:
    return f"TDX_{version:02x}".upper()


def _match_module(tcb: TcbInfo, tee: bytes) -> ModuleLevel | None:
    if tee[1] == 0:
        return None
    wanted = _module_id(tee[1])
    identity = next((item for item in tcb.identities if item.id.upper() == wanted), None)
    if identity is None:
        fail("dcap", f"missing TDX module identity {wanted}")
    level = _highest_svn(identity.levels, tee[0])
    if level is None:
        fail("dcap", "TDX module SVN is below the published minimum")
    return level


def _verify_module(tcb: TcbInfo, td: TdReport) -> None:
    expected: TcbModule | ModuleIdentity = tcb.module
    version = td.tee_tcb_svn[1] if len(td.tee_tcb_svn) > 1 else 0
    if version > 0:
        wanted = _module_id(version)
        identity = next((item for item in tcb.identities if item.id.upper() == wanted), None)
        if identity is None:
            fail("dcap", "missing TDX module identity")
        expected = identity
    if td.mr_signer_seam != expected.mrsigner:
        fail("dcap", "TDX module signer mismatch")
    for index in range(8):
        mask = expected.attributes_mask[index]
        if (td.seam_attributes[index] & mask) != (expected.attributes[index] & mask):
            fail("dcap", "TDX module attributes mismatch")
        if td.seam_attributes[index] & ~mask & 0xFF:
            fail("dcap", "TDX module attributes outside the mask")


def match_qe(report: QeReport, identity: QeIdentity) -> ModuleLevel:
    if report.mr_signer != identity.mrsigner:
        fail("dcap", "QE signer mismatch")
    if report.attributes[0] & 0x02:
        fail("dcap", "QE debug mode is enabled")
    if report.isv_prod_id != identity.isv_prod_id:
        fail("dcap", "QE product id mismatch")
    mask = identity.miscselect_mask
    if (report.misc_select & mask) != (identity.miscselect & mask):
        fail("dcap", "QE miscselect mismatch")
    for index in range(16):
        attribute_mask = identity.attributes_mask[index]
        if (report.attributes[index] & attribute_mask) != (
            identity.attributes[index] & attribute_mask
        ):
            fail("dcap", "QE attributes mismatch")
    level = _highest_svn(identity.levels, report.isv_svn)
    if level is None:
        fail("dcap", "QE SVN is below the published minimum")
    _require_up_to_date("QE identity TCB", level.status)
    return level


def _read_pck(der: bytes) -> tuple[bytes, bytes, int]:
    cert = sequence(parse_der(der))
    if not cert:
        fail("dcap", "bad PCK certificate")
    fields = sequence(cert[0])
    extensions = next((field for field in fields if field.tag == 0xA3), None)
    if extensions is None:
        fail("dcap", "PCK certificate has no SGX extension")
    extension_list = sequence(parse_der(extensions.value))
    sgx = None
    for item in extension_list:
        children = sequence(item)
        if children and children[0].tag == 0x06 and children[0].value == _SGX_EXTENSION_OID:
            sgx = item
            break
    if sgx is None:
        fail("dcap", "PCK certificate has no SGX extension")
    octet = next((part for part in sequence(sgx) if part.tag == 0x04), None)
    if octet is None:
        fail("dcap", "SGX extension is empty")
    entries = sequence(parse_der(unwrap_octet(octet)))
    fmspc = child_by_oid(entries, "1.2.840.113741.1.13.1.4")
    tcb = child_by_oid(entries, "1.2.840.113741.1.13.1.2")
    if fmspc is None or tcb is None:
        fail("dcap", "PCK certificate is missing FMSPC")
    tcb_entries = sequence(parse_der(unwrap_octet(tcb)) if tcb.tag == 0x04 else tcb)
    cpu = child_by_oid(tcb_entries, "1.2.840.113741.1.13.1.2.18")
    pce = child_by_oid(tcb_entries, "1.2.840.113741.1.13.1.2.17")
    if cpu is None or pce is None or len(fmspc.value) != 6 or len(cpu.value) != 16:
        fail("dcap", "PCK TCB extension is malformed")
    if len(pce.value) not in (1, 2):
        fail("dcap", "PCE SVN is malformed")
    return fmspc.value, cpu.value, int.from_bytes(pce.value, "big")


def _object(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        fail("dcap", "expected an object")
    return value


def _string(value: Any) -> str:
    if not isinstance(value, str):
        fail("dcap", "expected a string")
    return value


def _number(value: Any) -> int:
    if not is_safe_integer(value):
        fail("dcap", "expected an integer")
    return int(value)


def _hex_buf(value: str, length: int) -> bytes:
    if not _ANY_HEX.fullmatch(value) or len(value) != length * 2:
        fail("dcap", "bad hex field")
    return bytes.fromhex(value)


def _time(value: str) -> float:
    parsed = date_parse(value)
    if not math.isfinite(parsed):
        fail("dcap", "bad timestamp")
    return parsed / 1000


def report_data_matches(quote: ParsedQuote, expected: bytes) -> None:
    if not equal_bytes(quote.td.report_data, expected):
        fail("dcap", "quote report data mismatch")


def launch_inputs_are_zero(td: TdReport) -> None:
    for name, value in (
        ("MR_CONFIG_ID", td.mr_config_id),
        ("MR_OWNER", td.mr_owner),
        ("MR_OWNER_CONFIG", td.mr_owner_config),
    ):
        if not zero(value):
            fail("tdx", f"{name} must be zero")

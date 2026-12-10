"""The TDX quote v4 layout. Port of `quote.ts`."""

from __future__ import annotations

from dataclasses import dataclass

from ._error import fail

TD_REPORT_LEN = 584
QE_REPORT_LEN = 384


@dataclass
class TdReport:
    tee_tcb_svn: bytes
    mr_seam: bytes
    mr_signer_seam: bytes
    seam_attributes: bytes
    td_attributes: bytes
    xfam: bytes
    mr_td: bytes
    mr_config_id: bytes
    mr_owner: bytes
    mr_owner_config: bytes
    rtmrs: tuple[bytes, bytes, bytes, bytes]
    report_data: bytes


@dataclass
class QeReport:
    misc_select: int
    attributes: bytes
    mr_signer: bytes
    isv_prod_id: int
    isv_svn: int
    report_data: bytes
    raw: bytes


@dataclass
class ParsedQuote:
    version: int
    attestation_key_type: int
    tee_type: int
    qe_vendor_id: bytes
    signed: bytes
    td: TdReport
    signature: bytes
    attestation_key: bytes
    qe_report: QeReport
    qe_signature: bytes
    qe_auth_data: bytes
    pck_chain_pem: bytes


def _take(buffer: bytes, offset: int, length: int) -> bytes:
    end = offset + length
    if end > len(buffer):
        fail("dcap", "truncated quote")
    return buffer[offset:end]


def _u16(buffer: bytes, offset: int) -> int:
    if offset + 2 > len(buffer):
        fail("dcap", "truncated quote")
    return int.from_bytes(buffer[offset : offset + 2], "little")


def _u32(buffer: bytes, offset: int) -> int:
    if offset + 4 > len(buffer):
        fail("dcap", "truncated quote")
    return int.from_bytes(buffer[offset : offset + 4], "little")


def parse_quote(quote: bytes) -> ParsedQuote:
    if len(quote) < 48 + TD_REPORT_LEN + 4:
        fail("dcap", "quote is too small")
    version = _u16(quote, 0)
    attestation_key_type = _u16(quote, 2)
    tee_type = _u32(quote, 4)
    qe_vendor_id = _take(quote, 12, 16)
    if version != 4:
        fail("tdx", f"unsupported quote version {version}")
    if tee_type != 0x81:
        fail("tdx", "quote is not a TDX quote")
    if attestation_key_type != 2:
        fail("dcap", "unsupported attestation key type")
    signed_length = 48 + TD_REPORT_LEN
    auth_length = _u32(quote, signed_length)
    auth_start = signed_length + 4
    if auth_length > 1_048_576 or auth_start + auth_length > len(quote):
        fail("dcap", "quote auth data length is wrong")
    auth = quote[auth_start : auth_start + auth_length]
    offset = 0
    signature = _take(auth, offset, 64)
    offset += 64
    attestation_key = _take(auth, offset, 64)
    offset += 64
    outer_type = _u16(auth, offset)
    offset += 2
    outer_size = _u32(auth, offset)
    offset += 4
    if outer_type != 6:
        fail("dcap", f"unexpected certification type {outer_type}")
    if offset + outer_size != len(auth):
        fail("dcap", "certification data length is wrong")
    body = auth[offset : offset + outer_size]
    qe_raw = _take(body, 0, QE_REPORT_LEN)
    qe_signature = _take(body, QE_REPORT_LEN, 64)
    inner = QE_REPORT_LEN + 64
    auth_data_len = _u16(body, inner)
    inner += 2
    if auth_data_len != 32:
        fail("dcap", "QE auth data must be 32 bytes")
    qe_auth_data = _take(body, inner, auth_data_len)
    inner += auth_data_len
    cert_type = _u16(body, inner)
    inner += 2
    cert_size = _u32(body, inner)
    inner += 4
    if cert_type != 5:
        fail("dcap", f"PCK chain type {cert_type} is not supported")
    if inner + cert_size != len(body):
        fail("dcap", "PCK chain length is wrong")
    return ParsedQuote(
        version=version,
        attestation_key_type=attestation_key_type,
        tee_type=tee_type,
        qe_vendor_id=qe_vendor_id,
        signed=quote[:signed_length],
        td=_parse_td(quote[48:signed_length]),
        signature=signature,
        attestation_key=attestation_key,
        qe_report=_parse_qe(qe_raw),
        qe_signature=qe_signature,
        qe_auth_data=qe_auth_data,
        pck_chain_pem=body[inner:],
    )


def _parse_td(body: bytes) -> TdReport:
    offset = 0

    def take(length: int) -> bytes:
        nonlocal offset
        value = body[offset : offset + length]
        offset += length
        return value

    tee_tcb_svn = take(16)
    mr_seam = take(48)
    mr_signer_seam = take(48)
    seam_attributes = take(8)
    td_attributes = take(8)
    xfam = take(8)
    mr_td = take(48)
    mr_config_id = take(48)
    mr_owner = take(48)
    mr_owner_config = take(48)
    rtmrs = (take(48), take(48), take(48), take(48))
    report_data = take(64)
    if offset != len(body):
        fail("dcap", "TD report length is wrong")
    return TdReport(
        tee_tcb_svn=tee_tcb_svn,
        mr_seam=mr_seam,
        mr_signer_seam=mr_signer_seam,
        seam_attributes=seam_attributes,
        td_attributes=td_attributes,
        xfam=xfam,
        mr_td=mr_td,
        mr_config_id=mr_config_id,
        mr_owner=mr_owner,
        mr_owner_config=mr_owner_config,
        rtmrs=rtmrs,
        report_data=report_data,
    )


def _parse_qe(raw: bytes) -> QeReport:
    return QeReport(
        raw=raw,
        misc_select=int.from_bytes(raw[16:20], "little"),
        attributes=raw[48:64],
        mr_signer=raw[128:160],
        isv_prod_id=int.from_bytes(raw[256:258], "little"),
        isv_svn=int.from_bytes(raw[258:260], "little"),
        report_data=raw[320:384],
    )

"""Port of `packages/verifier/test/dcap.test.ts`: Intel CRLs, revocation and TCB status."""

from __future__ import annotations

import base64
import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from aptos_inference_hermes.verifier import VerificationError
from aptos_inference_hermes.verifier._dcap import (
    ModuleIdentity,
    ModuleLevel,
    QeIdentity,
    TcbInfo,
    TcbLevel,
    TcbModule,
    check_chain,
    evaluate_tdx,
    match_qe,
    read_crl,
)
from aptos_inference_hermes.verifier._js import date_parse
from aptos_inference_hermes.verifier._quote import QeReport
from aptos_inference_hermes.verifier._x509 import public_key

CORPUS = Path(__file__).resolve().parents[3] / "packages" / "verifier" / "test" / "corpus"
_DOCUMENT = json.loads((CORPUS / "router-v0.0.175-aptos.3.json").read_text("utf-8"))
RESPONSES: list[dict[str, Any]] = next(
    entry for entry in _DOCUMENT["collateral"] if "intel-pcs" in entry["format"]
)["data"]["responses"]
CORPUS_NOW = date_parse("2026-11-12T07:37:00Z") / 1000
PEM_BLOCK = re.compile(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----")


def response(match: Callable[[str], bool]) -> dict[str, Any]:
    return next(item for item in RESPONSES if match(item["url"]))


def issuer_chain(item: dict[str, Any], name: str) -> list[x509.Certificate]:
    value = next(v for k, v in item["headers"].items() if k.lower() == name.lower())
    pem = unquote(value[0] if isinstance(value, list) else value, errors="strict")
    return [x509.load_pem_x509_certificate(block.encode()) for block in PEM_BLOCK.findall(pem)]


def expect_failure(run: Callable[[], object], message: str) -> None:
    with pytest.raises(VerificationError) as caught:
        run()
    assert message in caught.value.message


class TestIntelCrls:
    def test_reads_every_revoked_serial_from_the_v2_pck_crl(self) -> None:
        pck = response(lambda url: "/pckcrl" in url)
        issuer = issuer_chain(pck, "SGX-PCK-CRL-Issuer-Chain")[0]
        crl = read_crl(base64.b64decode(pck["body_base64"]), public_key(issuer), issuer, CORPUS_NOW)
        assert len(crl.serials) == 57
        assert 0x6FC34E5023E728923435D61AA4B83C618166AD35 in crl.serials

    def test_reads_the_empty_root_ca_crl(self) -> None:
        root = response(lambda url: url.endswith("IntelSGXRootCA.der"))
        root_ca = issuer_chain(response(lambda url: "/pckcrl" in url), "SGX-PCK-CRL-Issuer-Chain")[
            -1
        ]
        crl = read_crl(
            base64.b64decode(root["body_base64"]), public_key(root_ca), root_ca, CORPUS_NOW
        )
        assert crl.serials == []


NOW = int(time.time())
DAY = timedelta(days=1)


def at(seconds: float) -> datetime:
    return datetime.fromtimestamp(seconds, UTC)


@dataclass
class Fixture:
    ca_key: ec.EllipticCurvePrivateKey
    ca: x509.Certificate
    ca_name: x509.Name
    leaf: x509.Certificate


def name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def fixture() -> Fixture:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = name("Test PCK Platform CA")
    ca = (
        x509.CertificateBuilder()
        .serial_number(0x01)
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .not_valid_before(at(NOW) - DAY)
        .not_valid_after(at(NOW) + DAY)
        .public_key(ca_key.public_key())
        .sign(ca_key, hashes.SHA256())
    )
    leaf = (
        x509.CertificateBuilder()
        .serial_number(0x1A2B3C4D)
        .subject_name(name("Test PCK Certificate"))
        .issuer_name(ca.subject)
        .not_valid_before(at(NOW) - DAY)
        .not_valid_after(at(NOW) + DAY)
        .public_key(leaf_key.public_key())
        .sign(ca_key, hashes.SHA256())
    )
    return Fixture(ca_key=ca_key, ca=ca, ca_name=ca.subject, leaf=leaf)


def crl_der(
    issuer: x509.Name,
    signing_key: ec.EllipticCurvePrivateKey,
    serials: list[int],
    next_update: datetime | None = None,
) -> bytes:
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer)
        .last_update(at(NOW) - DAY)
        .next_update(at(NOW) + DAY if next_update is None else next_update)
        .add_extension(x509.CRLNumber(1), critical=False)
    )
    for serial in serials:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(at(NOW) - DAY)
            .build()
        )
    crl = builder.sign(signing_key, hashes.SHA256())
    return crl.public_bytes(serialization.Encoding.DER)


class TestCrlRevocation:
    def test_rejects_a_certificate_listed_in_a_v2_crl_with_extensions(self) -> None:
        f = fixture()
        der = crl_der(f.ca_name, f.ca_key, [0x0F, 0x1A2B3C4D])
        crl = read_crl(der, public_key(f.ca), f.ca, NOW)
        assert crl.serials == [0x0F, 0x1A2B3C4D]
        expect_failure(lambda: check_chain([f.leaf], f.ca, NOW, [crl]), "certificate is revoked")

    def test_accepts_a_certificate_the_crl_does_not_list(self) -> None:
        f = fixture()
        der = crl_der(f.ca_name, f.ca_key, [0x0F])
        check_chain([f.leaf], f.ca, NOW, [read_crl(der, public_key(f.ca), f.ca, NOW)])

    def test_accepts_a_crl_with_extensions_and_no_entries(self) -> None:
        f = fixture()
        crl = read_crl(crl_der(f.ca_name, f.ca_key, []), public_key(f.ca), f.ca, NOW)
        assert crl.serials == []
        check_chain([f.leaf], f.ca, NOW, [crl])

    def test_rejects_bytes_after_the_crl(self) -> None:
        f = fixture()
        der = crl_der(f.ca_name, f.ca_key, []) + b"\x00"
        expect_failure(
            lambda: read_crl(der, public_key(f.ca), f.ca, NOW), "trailing bytes after the CRL"
        )

    def test_rejects_an_expired_crl(self) -> None:
        f = fixture()
        der = crl_der(f.ca_name, f.ca_key, [], at(NOW - 1))
        expect_failure(lambda: read_crl(der, public_key(f.ca), f.ca, NOW), "CRL has expired")

    def test_rejects_a_crl_signed_by_another_key(self) -> None:
        f = fixture()
        other = ec.generate_private_key(ec.SECP256R1())
        der = crl_der(f.ca_name, other, [])
        expect_failure(
            lambda: read_crl(der, public_key(f.ca), f.ca, NOW), "CRL signature is invalid"
        )

    def test_rejects_a_crl_naming_another_issuer(self) -> None:
        f = fixture()
        der = crl_der(name("Another CA"), f.ca_key, [])
        expect_failure(
            lambda: read_crl(der, public_key(f.ca), f.ca, NOW),
            "CRL issuer does not match the signer",
        )


def tcb_info(platform_status: str, module_status: str = "UpToDate") -> TcbInfo:
    return TcbInfo(
        id="TDX",
        version=3,
        issue=0,
        next=0,
        fmspc=bytes(6),
        eval=0,
        module=TcbModule(mrsigner=bytes(48), attributes=bytes(8), attributes_mask=bytes(8)),
        identities=[
            ModuleIdentity(
                id="TDX_03",
                mrsigner=bytes(48),
                attributes=bytes(8),
                attributes_mask=bytes(8),
                levels=[
                    ModuleLevel(
                        isvsvn=0,
                        status=module_status,
                        date="2026-01-01T00:00:00Z",
                        advisories=["INTEL-SA-2"],
                    )
                ],
            )
        ],
        levels=[
            TcbLevel(
                sgx=[0] * 16,
                tdx=[0] * 16,
                pce=0,
                status=platform_status,
                date="2026-01-01T00:00:00Z",
                advisories=["INTEL-SA-1"],
            )
        ],
    )


CPU_SVN = bytes(16)
LEGACY_TEE = bytes(16)
MODULE_TEE = bytes([0x00, 0x03, *([0] * 14)])


def qe(status: str) -> tuple[QeIdentity, QeReport]:
    mrsigner = bytes([0x01]) * 32
    identity = QeIdentity(
        id="TD_QE",
        version=2,
        issue=0,
        next=0,
        miscselect=0,
        miscselect_mask=0,
        attributes=bytes(16),
        attributes_mask=bytes(16),
        mrsigner=mrsigner,
        isv_prod_id=2,
        levels=[ModuleLevel(isvsvn=4, status=status, date="2026-01-01T00:00:00Z", advisories=[])],
    )
    report = QeReport(
        misc_select=0,
        attributes=bytes(16),
        mr_signer=mrsigner,
        isv_prod_id=2,
        isv_svn=4,
        report_data=bytes(64),
        raw=bytes(384),
    )
    return identity, report


class TestTcbStatus:
    def test_accepts_up_to_date_platform_and_module_levels(self) -> None:
        levels = evaluate_tdx(tcb_info("UpToDate"), CPU_SVN, 0, MODULE_TEE)
        assert [item for level in levels for item in level.advisories] == [
            "INTEL-SA-1",
            "INTEL-SA-2",
        ]

    @pytest.mark.parametrize(
        "status", ["SWHardeningNeeded", "ConfigurationNeeded", "OutOfDate", "Revoked"]
    )
    def test_rejects_a_status_platform_level(self, status: str) -> None:
        expect_failure(
            lambda: evaluate_tdx(tcb_info(status), CPU_SVN, 0, LEGACY_TEE),
            f"TCB status is not UpToDate, found {status}",
        )

    def test_rejects_an_out_of_date_tdx_module_level(self) -> None:
        expect_failure(
            lambda: evaluate_tdx(tcb_info("UpToDate", "OutOfDate"), CPU_SVN, 0, MODULE_TEE),
            "TDX module TCB status is not UpToDate, found OutOfDate",
        )

    def test_uses_the_highest_tdx_module_level_the_report_meets_whatever_the_order(
        self,
    ) -> None:
        info = tcb_info("UpToDate")
        info.identities[0].levels = [
            ModuleLevel(isvsvn=1, status="UpToDate", date="2026-01-01T00:00:00Z", advisories=[]),
            ModuleLevel(isvsvn=4, status="OutOfDate", date="2026-01-01T00:00:00Z", advisories=[]),
        ]
        tee = bytes([0x05, 0x03, *([0] * 14)])
        expect_failure(
            lambda: evaluate_tdx(info, CPU_SVN, 0, tee),
            "TDX module TCB status is not UpToDate, found OutOfDate",
        )

    def test_accepts_an_up_to_date_quoting_enclave(self) -> None:
        identity, report = qe("UpToDate")
        assert match_qe(report, identity).status == "UpToDate"

    def test_uses_the_highest_quoting_enclave_level_the_report_meets_whatever_the_order(
        self,
    ) -> None:
        identity, report = qe("UpToDate")
        identity.levels = [
            ModuleLevel(isvsvn=1, status="UpToDate", date="2026-01-01T00:00:00Z", advisories=[]),
            ModuleLevel(isvsvn=8, status="OutOfDate", date="2026-01-01T00:00:00Z", advisories=[]),
        ]
        report.isv_svn = 10
        expect_failure(
            lambda: match_qe(report, identity),
            "QE identity TCB status is not UpToDate, found OutOfDate",
        )

    @pytest.mark.parametrize(
        "status", ["ConfigurationNeeded", "OutOfDateConfigurationNeeded", "OutOfDate", "Revoked"]
    )
    def test_rejects_a_status_quoting_enclave(self, status: str) -> None:
        identity, report = qe(status)
        expect_failure(
            lambda: match_qe(report, identity),
            f"QE identity TCB status is not UpToDate, found {status}",
        )

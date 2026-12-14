import { concat, decodeCanonicalBase64, equalBytes, fromHex, hex, readU16BE, readU32LE, sha256, utf8, utf8Encode, zero } from "./bytes.js";
import { childByOid, encodeOid, parseDer, sequence, unwrapOctet } from "./der.js";
import type { CollateralEntry } from "./document.js";
import { INTEL_PCS_V1 } from "./document.js";
import { fail } from "./error.js";
import { INTEL_SGX_ROOT_CA_DER } from "./intel-root.js";
import { assertJson, rawObjectMember } from "./json.js";
import { parseQuote, type ParsedQuote, type QeReport, type TdReport } from "./quote.js";
import {
  issuedBy,
  parseCertificate,
  parseCrl,
  pemCertificates,
  sameKey,
  signedBy,
  verifyEcdsa,
  verifySigned,
  type Certificate,
} from "./x509.js";

/** The quote, signed by an unrevoked PCK certificate that chains to the Intel root. */
export interface SignedQuote {
  quote: ParsedQuote;
  pck: Certificate;
  root: Certificate;
  crls: Crl[];
  pcs: Pcs;
}

export interface DcapResult {
  tcbStatus: "UpToDate";
  advisoryIds: string[];
  fmspc: string;
  editions: { tcbInfo: number; qeIdentity: number };
  collateralExpiresAt: number;
}

interface TcbLevel {
  sgx: number[];
  tdx: number[];
  pce: number;
  status: string;
  date: string;
  advisories: string[];
}
interface ModuleLevel {
  isvsvn: number;
  status: string;
  date: string;
  advisories: string[];
}
interface ModuleIdentity {
  id: string;
  mrsigner: Uint8Array;
  attributes: Uint8Array;
  attributesMask: Uint8Array;
  levels: ModuleLevel[];
}
interface TcbInfo {
  id: string;
  version: number;
  issue: number;
  next: number;
  fmspc: Uint8Array;
  eval: number;
  module: { mrsigner: Uint8Array; attributes: Uint8Array; attributesMask: Uint8Array };
  identities: ModuleIdentity[];
  levels: TcbLevel[];
}
interface QeIdentity {
  id: string;
  version: number;
  issue: number;
  next: number;
  eval: number;
  miscselect: number;
  miscselectMask: number;
  attributes: Uint8Array;
  attributesMask: Uint8Array;
  mrsigner: Uint8Array;
  isvProdId: number;
  levels: ModuleLevel[];
}
interface Pcs {
  tcbBody: string;
  tcbChain: string;
  qeBody: string;
  qeChain: string;
  pckCrl: Uint8Array;
  rootCrl: Uint8Array;
}

const INTEL_VENDOR = fromHex("939a7233f79c4ca9940a0db3957f0607");
const SGX_EXTENSION = encodeOid("1.2.840.113741.1.13.1");

export function verifySignatures(
  quoteBytes: Uint8Array,
  collateral: CollateralEntry[],
  now: number,
  rootDer: Uint8Array = INTEL_SGX_ROOT_CA_DER,
): SignedQuote {
  const quote = parseQuote(quoteBytes);
  if (!equalBytes(quote.qeVendorId, INTEL_VENDOR)) fail("dcap", "unexpected QE vendor");
  const root = parseCertificate(rootDer, "dcap");
  const pcs = loadPcs(collateral);
  const rootCrl = readCrl(pcs.rootCrl, root, now);
  const pckCerts = pemCertificates(utf8(quote.pckChainPem, "PCK chain"), "dcap");
  if (pckCerts.length < 2) fail("dcap", "PCK chain is too short");
  const pckCrl = readCrl(pcs.pckCrl, pckCerts[1]!, now);
  const crls = [rootCrl, pckCrl];
  checkChain(pckCerts, root, now, crls);
  const pck = pckCerts[0]!;
  if (!verifyEcdsa(pck.publicKey, sha256(quote.qeReport.raw), quote.qeSignature, "compact")) {
    fail("dcap", "quote signature is invalid");
  }
  const bound = sha256(concat([quote.attestationKey, quote.qeAuthData]));
  if (!equalBytes(quote.qeReport.reportData.subarray(0, 32), bound)) fail("dcap", "QE report data mismatch");
  const attestationKey = { curve: "p256" as const, point: concat([Uint8Array.of(0x04), quote.attestationKey]) };
  if (!verifyEcdsa(attestationKey, sha256(quote.signed), quote.signature, "compact")) {
    fail("dcap", "quote signature is invalid");
  }
  return { quote, pck, root, crls, pcs };
}

export function verifyCollateral(signed: SignedQuote, now: number): DcapResult {
  const { quote, pck, root, crls, pcs } = signed;
  const tcbCerts = pemCertificates(pcs.tcbChain, "dcap");
  checkChain(tcbCerts, root, now, crls);
  const tcbSigned = rawObjectMember(pcs.tcbBody, "tcbInfo", "dcap");
  verifyIntelSignature(tcbCerts[0]!, tcbSigned, JSON.parse(rawObjectMember(pcs.tcbBody, "signature", "dcap")));
  const tcb = parseTcb(JSON.parse(tcbSigned) as Record<string, unknown>);
  if (now < tcb.issue) fail("dcap", "TCB info is not yet valid");
  if (now > tcb.next) fail("dcap", "TCB info has expired");

  const qeCerts = pemCertificates(pcs.qeChain, "dcap");
  const sameChain = qeCerts.length === tcbCerts.length && qeCerts.every((cert, index) => equalBytes(cert.raw, tcbCerts[index]!.raw));
  if (!sameChain) checkChain(qeCerts, root, now, crls);
  const qeSigned = rawObjectMember(pcs.qeBody, "enclaveIdentity", "dcap");
  verifyIntelSignature(qeCerts[0]!, qeSigned, JSON.parse(rawObjectMember(pcs.qeBody, "signature", "dcap")));
  const qe = parseQeIdentity(JSON.parse(qeSigned) as Record<string, unknown>);
  if (now < qe.issue) fail("dcap", "QE identity is not yet valid");
  if (now > qe.next) fail("dcap", "QE identity has expired");
  if (qe.id !== "TD_QE" || (qe.version !== 2 && qe.version !== 3)) {
    fail("dcap", "QE identity is not TD_QE");
  }

  const platform = readPck(pck.raw);
  if (!equalBytes(platform.fmspc, tcb.fmspc)) fail("dcap", "FMSPC mismatch");
  const qeLevel = matchQe(quote.qeReport, qe);

  if (tcb.version < 3 || tcb.id !== "TDX") fail("dcap", "TCB info is not TDX");
  const platformLevels = evaluateTdx(tcb, platform.cpuSvn, platform.pceSvn, quote.td.teeTcbSvn);
  verifyModule(tcb, quote.td);
  const advisories = [...new Set([...platformLevels, qeLevel].flatMap((level) => level.advisories))];
  return {
    tcbStatus: "UpToDate",
    advisoryIds: advisories,
    fmspc: hex(tcb.fmspc),
    editions: { tcbInfo: tcb.eval, qeIdentity: qe.eval },
    collateralExpiresAt: Math.min(tcb.next, qe.next),
  };
}

function loadPcs(entries: CollateralEntry[]): Pcs {
  const entry = entries.find((item) => item.role === "endorsement" && item.format === INTEL_PCS_V1 && item.subjects.includes("cpu"));
  if (entry === undefined) fail("dcap", "missing Intel PCS collateral");
  const responses = entry.data.responses;
  if (!Array.isArray(responses)) fail("dcap", "Intel collateral has no responses");
  let tcbBody: string | undefined;
  let tcbChain: string | undefined;
  let qeBody: string | undefined;
  let qeChain: string | undefined;
  let pckCrl: Uint8Array | undefined;
  let rootCrl: Uint8Array | undefined;
  for (const response of responses) {
    if (response === null || typeof response !== "object") fail("dcap", "bad PCS response");
    const record = response as Record<string, unknown>;
    const url = record.url;
    const body = record.body_base64;
    if (typeof url !== "string" || typeof body !== "string") fail("dcap", "bad PCS response");
    const bytes = decodeCanonicalBase64(body, url);
    const kind = classify(url);
    if (kind === "pckcrl") {
      // The issuer chain is not used: the PCK chain in the quote names the CRL signer. The header is still required.
      header(record.headers, ["SGX-PCK-CRL-Issuer-Chain"]);
      pckCrl = bytes;
    } else if (kind === "tcb") {
      tcbBody = utf8(bytes, "TCB info");
      tcbChain = header(record.headers, ["SGX-TCB-Info-Issuer-Chain", "TCB-Info-Issuer-Chain"]);
    } else if (kind === "qe") {
      qeBody = utf8(bytes, "QE identity");
      qeChain = header(record.headers, ["SGX-Enclave-Identity-Issuer-Chain"]);
    } else if (kind === "rootcrl") {
      rootCrl = bytes;
    } else {
      fail("dcap", `unrecognized PCS response ${url}`);
    }
  }
  if (tcbBody === undefined || tcbChain === undefined || qeBody === undefined || qeChain === undefined || pckCrl === undefined || rootCrl === undefined) {
    fail("dcap", "Intel collateral is incomplete");
  }
  assertJson(tcbBody, "dcap");
  assertJson(qeBody, "dcap");
  return { tcbBody, tcbChain, qeBody, qeChain, pckCrl, rootCrl };
}

function classify(url: string): "pckcrl" | "tcb" | "qe" | "rootcrl" | "other" {
  const rest = url.split("://")[1]?.split(/[?#]/)[0]?.replace(/\/+$/, "");
  const path = rest?.slice(rest.indexOf("/") + 1);
  if (path === undefined) return "other";
  if (path.endsWith("/pckcrl")) return "pckcrl";
  if (path.endsWith("/tcb")) return "tcb";
  if (path.endsWith("/qe/identity")) return "qe";
  if (path.endsWith(".der") || path.endsWith("/rootcacrl")) return "rootcrl";
  return "other";
}

function header(headers: unknown, names: string[]): string {
  if (headers === null || typeof headers !== "object") fail("dcap", "PCS response has no headers");
  for (const [key, value] of Object.entries(headers)) {
    if (!names.some((name) => name.toLowerCase() === key.toLowerCase())) continue;
    const first = Array.isArray(value) ? value[0] : value;
    if (typeof first !== "string" || first.length === 0) fail("dcap", `empty ${names[0]} header`);
    return percentDecode(first);
  }
  fail("dcap", `missing ${names[0]} header`);
}

function percentDecode(value: string): string {
  const bytes: number[] = [];
  for (let i = 0; i < value.length; i += 1) {
    if (value[i] === "%") {
      const pair = value.slice(i + 1, i + 3);
      if (!/^[0-9a-fA-F]{2}$/.test(pair)) fail("dcap", "bad percent-encoding");
      bytes.push(Number.parseInt(pair, 16));
      i += 2;
    } else {
      bytes.push(value.charCodeAt(i));
    }
  }
  return utf8(Uint8Array.from(bytes), "issuer chain header");
}

export interface Crl {
  issuer: Certificate;
  serials: bigint[];
}

export function readCrl(bytes: Uint8Array, issuer: Certificate, now: number): Crl {
  const crl = parseCrl(bytes, "dcap");
  if (!verifySigned(issuer.publicKey, crl.signatureAlgorithm, crl.tbs, crl.signature)) fail("dcap", "CRL signature is invalid");
  if (!equalBytes(crl.issuer, issuer.subject)) fail("dcap", "CRL issuer does not match the signer");
  if (crl.thisUpdate > now) fail("dcap", "CRL is not yet valid");
  if (crl.nextUpdate === undefined) fail("dcap", "CRL has no nextUpdate");
  if (now > crl.nextUpdate) fail("dcap", "CRL has expired");
  return { issuer, serials: crl.serials.map((serial) => BigInt(`0x${serial}`)) };
}

export function checkChain(certs: Certificate[], root: Certificate, now: number, crls: Crl[]): void {
  const last = certs[certs.length - 1];
  const chain = last !== undefined && sameKey(last.publicKey, root.publicKey) ? certs.slice(0, -1) : certs;
  const anchors = [...chain, root];
  for (let i = 0; i < chain.length; i += 1) {
    const cert = chain[i]!;
    const issuer = anchors[i + 1]!;
    if (!signedBy(cert, issuer) || !issuedBy(cert, issuer)) fail("dcap", "certificate chain is invalid");
    if (now < cert.notBefore || now >= cert.notAfter) fail("dcap", "certificate is outside its validity");
    const crl = crls.find((item) => equalBytes(item.issuer.raw, issuer.raw) || sameKey(item.issuer.publicKey, issuer.publicKey));
    if (crl === undefined) fail("dcap", "no CRL covers a certificate issuer");
    if (crl.serials.includes(BigInt(`0x${cert.serial}`))) fail("dcap", "certificate is revoked");
  }
}

function verifyIntelSignature(cert: Certificate, payload: string, signature: unknown): void {
  if (typeof signature !== "string" || !/^[0-9a-fA-F]{128}$/.test(signature)) fail("dcap", "Intel signature is not 64 bytes of hex");
  if (!verifyEcdsa(cert.publicKey, sha256(utf8Encode(payload)), fromHex(signature), "compact")) {
    fail("dcap", "Intel signature is invalid");
  }
}

function parseTcb(info: Record<string, unknown>): TcbInfo {
  const levels = Array.isArray(info.tcbLevels) ? info.tcbLevels.map(parseLevel) : [];
  levels.sort((a, b) => compareLevels(a, b));
  const module = object(info.tdxModule);
  const identities = Array.isArray(info.tdxModuleIdentities) ? info.tdxModuleIdentities.map(parseIdentity) : [];
  return {
    id: string(info.id),
    version: number(info.version),
    issue: time(string(info.issueDate)),
    next: time(string(info.nextUpdate)),
    fmspc: hexBytes(string(info.fmspc), 6),
    eval: number(info.tcbEvaluationDataNumber),
    module: {
      mrsigner: hexBytes(string(module.mrsigner), 48),
      attributes: hexBytes(string(module.attributes), 8),
      attributesMask: hexBytes(string(module.attributesMask), 8),
    },
    identities,
    levels,
  };
}

function parseIdentity(value: unknown): ModuleIdentity {
  const record = object(value);
  const levels = Array.isArray(record.tcbLevels) ? record.tcbLevels.map((level) => {
    const item = object(level);
    const tcb = object(item.tcb);
    return {
      isvsvn: number(tcb.isvsvn),
      status: string(item.tcbStatus),
      date: string(item.tcbDate),
      advisories: advisories(item.advisoryIDs),
    };
  }) : [];
  return {
    id: string(record.id),
    mrsigner: hexBytes(string(record.mrsigner), 48),
    attributes: hexBytes(string(record.attributes), 8),
    attributesMask: hexBytes(string(record.attributesMask), 8),
    levels,
  };
}

function parseLevel(value: unknown): TcbLevel {
  const record = object(value);
  const tcb = object(record.tcb);
  return {
    sgx: components(tcb.sgxtcbcomponents),
    tdx: components(tcb.tdxtcbcomponents),
    pce: number(tcb.pcesvn),
    status: string(record.tcbStatus),
    date: string(record.tcbDate),
    advisories: advisories(record.advisoryIDs),
  };
}

function parseQeIdentity(info: Record<string, unknown>): QeIdentity {
  const levels = Array.isArray(info.tcbLevels) ? info.tcbLevels.map((level) => {
    const item = object(level);
    return {
      isvsvn: number(object(item.tcb).isvsvn),
      status: string(item.tcbStatus),
      date: string(item.tcbDate),
      advisories: advisories(item.advisoryIDs),
    };
  }) : [];
  return {
    id: string(info.id),
    version: number(info.version),
    issue: time(string(info.issueDate)),
    next: time(string(info.nextUpdate)),
    eval: number(info.tcbEvaluationDataNumber),
    miscselect: readU32LE(hexBytes(string(info.miscselect), 4), 0),
    miscselectMask: readU32LE(hexBytes(string(info.miscselectMask), 4), 0),
    attributes: hexBytes(string(info.attributes), 16),
    attributesMask: hexBytes(string(info.attributesMask), 16),
    mrsigner: hexBytes(string(info.mrsigner), 32),
    isvProdId: number(info.isvprodid),
    levels,
  };
}

function components(value: unknown): number[] {
  if (!Array.isArray(value)) return [];
  return value.map((item) => number(object(item).svn));
}

function advisories(value: unknown): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string")) fail("dcap", "bad advisory IDs");
  return value as string[];
}

function compareLevels(a: TcbLevel, b: TcbLevel): number {
  return compareNumbers(b.sgx, a.sgx) || b.pce - a.pce || compareNumbers(b.tdx, a.tdx);
}

function compareNumbers(left: number[], right: number[]): number {
  const count = Math.min(left.length, right.length);
  for (let i = 0; i < count; i += 1) {
    if (left[i] !== right[i]) return left[i]! - right[i]!;
  }
  return left.length - right.length;
}

// Matches go-tdx-guest: the platform level and the TDX module level must each
// be UpToDate on their own; statuses are not converged.
export function evaluateTdx(tcb: TcbInfo, cpu: Uint8Array, pce: number, tee: Uint8Array): Array<TcbLevel | ModuleLevel> {
  const level = tcb.levels.find((candidate) => meets(candidate, cpu, pce, tee));
  if (level === undefined) fail("dcap", "no matching TCB level");
  requireUpToDate("TCB", level.status);
  const module = matchModule(tcb, tee);
  if (module === undefined) return [level];
  requireUpToDate("TDX module TCB", module.status);
  return [level, module];
}

function requireUpToDate(component: string, status: string): void {
  if (status !== "UpToDate") fail("tdx", `${component} status is not UpToDate, found ${status}`);
}

function meets(level: TcbLevel, cpu: Uint8Array, pce: number, tee: Uint8Array): boolean {
  if (pce < level.pce || level.sgx.length !== cpu.length) return false;
  if (cpu.some((byte, index) => byte < level.sgx[index]!)) return false;
  if (level.tdx.length !== tee.length) return false;
  const skip = tee[1]! > 0 ? 2 : 0;
  return !tee.some((byte, index) => index >= skip && byte < level.tdx[index]!);
}

// Intel publishes levels in descending isvsvn order, but a signed document is not
// required to. The level that applies is the highest threshold the report still meets.
function highestSvn(levels: readonly ModuleLevel[], svn: number): ModuleLevel | undefined {
  let match: ModuleLevel | undefined;
  for (const level of levels) {
    if (svn < level.isvsvn) continue;
    if (match === undefined || level.isvsvn > match.isvsvn) match = level;
  }
  return match;
}

function moduleIdentity(tcb: TcbInfo, version: number): ModuleIdentity {
  const wanted = `TDX_${version.toString(16).padStart(2, "0")}`.toUpperCase();
  const identity = tcb.identities.find((item) => item.id.toUpperCase() === wanted);
  if (identity === undefined) fail("dcap", `missing TDX module identity ${wanted}`);
  return identity;
}

function matchModule(tcb: TcbInfo, tee: Uint8Array): ModuleLevel | undefined {
  if (tee[1] === 0) return undefined;
  const level = highestSvn(moduleIdentity(tcb, tee[1]!).levels, tee[0]!);
  if (level === undefined) fail("dcap", "TDX module SVN is below the published minimum");
  return level;
}

function verifyModule(tcb: TcbInfo, td: TdReport): void {
  const version = td.teeTcbSvn[1] ?? 0;
  const expected = version > 0 ? moduleIdentity(tcb, version) : tcb.module;
  if (!equalBytes(td.mrSignerSeam, expected.mrsigner)) fail("dcap", "TDX module signer mismatch");
  for (let i = 0; i < 8; i += 1) {
    const mask = expected.attributesMask[i]!;
    if ((td.seamAttributes[i]! & mask) !== (expected.attributes[i]! & mask)) {
      fail("dcap", "TDX module attributes mismatch");
    }
    if ((td.seamAttributes[i]! & ~mask & 0xff) !== 0) fail("dcap", "TDX module attributes outside the mask");
  }
}

export function matchQe(report: QeReport, identity: QeIdentity): ModuleLevel {
  if (!equalBytes(report.mrSigner, identity.mrsigner)) fail("dcap", "QE signer mismatch");
  if ((report.attributes[0]! & 0x02) !== 0) fail("dcap", "QE debug mode is enabled");
  if (report.isvProdId !== identity.isvProdId) fail("dcap", "QE product id mismatch");
  if ((report.miscSelect & identity.miscselectMask) !== (identity.miscselect & identity.miscselectMask)) {
    fail("dcap", "QE miscselect mismatch");
  }
  for (let i = 0; i < 16; i += 1) {
    const mask = identity.attributesMask[i]!;
    if ((report.attributes[i]! & mask) !== (identity.attributes[i]! & mask)) fail("dcap", "QE attributes mismatch");
  }
  const level = highestSvn(identity.levels, report.isvSvn);
  if (level === undefined) fail("dcap", "QE SVN is below the published minimum");
  requireUpToDate("QE identity TCB", level.status);
  return level;
}

function readPck(der: Uint8Array): { fmspc: Uint8Array; cpuSvn: Uint8Array; pceSvn: number } {
  const cert = sequence(parseDer(der));
  const tbs = cert[0];
  if (tbs === undefined) fail("dcap", "bad PCK certificate");
  const fields = sequence(tbs);
  const extensions = fields.find((field) => field.tag === 0xa3);
  if (extensions === undefined) fail("dcap", "PCK certificate has no SGX extension");
  const extensionList = sequence(parseDer(extensions.value));
  const sgx = extensionList.find((item) => {
    const [oid] = sequence(item);
    return oid?.tag === 0x06 && equalBytes(oid.value, SGX_EXTENSION);
  });
  if (sgx === undefined) fail("dcap", "PCK certificate has no SGX extension");
  const octet = sequence(sgx).find((part) => part.tag === 0x04);
  if (octet === undefined) fail("dcap", "SGX extension is empty");
  const entries = sequence(parseDer(unwrapOctet(octet)));
  const fmspc = childByOid(entries, "1.2.840.113741.1.13.1.4");
  const tcb = childByOid(entries, "1.2.840.113741.1.13.1.2");
  if (fmspc === undefined || tcb === undefined) fail("dcap", "PCK certificate is missing FMSPC");
  const tcbEntries = sequence(tcb.tag === 0x04 ? parseDer(unwrapOctet(tcb)) : tcb);
  const cpu = childByOid(tcbEntries, "1.2.840.113741.1.13.1.2.18");
  const pce = childByOid(tcbEntries, "1.2.840.113741.1.13.1.2.17");
  if (cpu === undefined || pce === undefined || fmspc.value.length !== 6 || cpu.value.length !== 16) {
    fail("dcap", "PCK TCB extension is malformed");
  }
  const pceBytes = pce.value;
  const pceSvn = pceBytes.length === 1 ? pceBytes[0]! : pceBytes.length === 2 ? readU16BE(pceBytes, 0) : NaN;
  if (!Number.isInteger(pceSvn)) fail("dcap", "PCE SVN is malformed");
  return { fmspc: fmspc.value, cpuSvn: cpu.value, pceSvn };
}

function object(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) fail("dcap", "expected an object");
  return value as Record<string, unknown>;
}

function string(value: unknown): string {
  if (typeof value !== "string") fail("dcap", "expected a string");
  return value;
}

function number(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) fail("dcap", "expected an integer");
  return value;
}

function hexBytes(value: string, length: number): Uint8Array {
  if (!/^[0-9a-fA-F]+$/.test(value) || value.length !== length * 2) fail("dcap", "bad hex field");
  return fromHex(value);
}

function time(value: string): number {
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) fail("dcap", "bad timestamp");
  return parsed / 1000;
}

export function reportDataMatches(quote: ParsedQuote, expected: Uint8Array): void {
  if (!equalBytes(quote.td.reportData, expected)) fail("dcap", "quote report data mismatch");
}

export function launchInputsAreZero(td: TdReport): void {
  for (const [name, value] of [
    ["MR_CONFIG_ID", td.mrConfigId],
    ["MR_OWNER", td.mrOwner],
    ["MR_OWNER_CONFIG", td.mrOwnerConfig],
  ] as const) {
    if (!zero(value)) fail("tdx", `${name} must be zero`);
  }
}

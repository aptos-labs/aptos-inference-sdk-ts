import { concat, decodeCanonicalBase64, equalBytes, hex, sha256, utf8, utf8Encode } from "./bytes.js";
import { decodeAsn1String, decodeOid, parseDer, sequence } from "./der.js";
import { fail } from "./error.js";
import { assertJson } from "./json.js";
import { TRUSTED_ROOT } from "./trusted-root.js";
import {
  meetsIssuerConstraints,
  keyUsageBits,
  parseCertificate,
  parsePublicKey,
  pemCertificates,
  signedBy,
  verifyEcdsa,
  type Certificate,
  type EcPublicKey,
} from "./x509.js";

const GITHUB_ISSUER = "https://token.actions.githubusercontent.com";
const TAG_PREFIX = "refs/tags/";
const PREDICATE = "https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1";
const HARDWARE_PREDICATE = "https://tinfoil.sh/predicate/hardware-measurements/v1";
const DIGITAL_SIGNATURE = 0x80;
const CODE_SIGNING = "1.3.6.1.5.5.7.3.3";

interface TrustRoot {
  tlogs: ReadonlyArray<{
    publicKey: { rawBytes: string; keyDetails: string; validFor: { start?: string; end?: string } };
    logId: { keyId: string };
  }>;
  certificateAuthorities: ReadonlyArray<{
    certChain: { certificates: ReadonlyArray<{ rawBytes: string }> };
    validFor: { start?: string; end?: string };
  }>;
}

export interface CodeProof {
  tag: string;
  digest: string;
  snp: string;
  rtmr1: string;
  rtmr2: string;
}

export interface HardwareEntry {
  name: string;
  mrtd: string;
  rtmr0: string;
}

export interface SigstoreRoots {
  trustedRoot: TrustRoot;
}

const DEFAULT_ROOTS: SigstoreRoots = { trustedRoot: TRUSTED_ROOT };

export function verifyCode(
  bundle: unknown,
  repo: string,
  tag: string | undefined,
  digest: string,
  roots: SigstoreRoots = DEFAULT_ROOTS,
): CodeProof {
  const statement = verifyBundle(bundle, repo, tag, digest, roots);
  if (statement.predicateType !== PREDICATE) fail("provenance", "unsupported code predicate");
  const predicate = object(statement.predicate);
  const tdx = object(predicate.tdx_measurement);
  return {
    tag: statement.tag,
    digest,
    snp: register(predicate.snp_measurement, "SNP"),
    rtmr1: register(tdx.rtmr1, "RTMR1"),
    rtmr2: register(tdx.rtmr2, "RTMR2"),
  };
}

export function verifyHardware(
  bundle: unknown,
  repo: string,
  digest: string,
  roots: SigstoreRoots = DEFAULT_ROOTS,
): HardwareEntry[] {
  const statement = verifyBundle(bundle, repo, undefined, digest, roots);
  if (statement.predicateType !== HARDWARE_PREDICATE) fail("provenance", "unsupported hardware predicate");
  const entries = object(statement.predicate);
  const measurements = Object.entries(entries).map(([name, value]) => {
    const record = object(value);
    return {
      name: `${name}@${digest}`,
      mrtd: register(record.mrtd, "MRTD"),
      rtmr0: register(record.rtmr0, "RTMR0"),
    };
  });
  if (measurements.length === 0) fail("provenance", "hardware catalog is empty");
  return measurements;
}

interface Statement {
  predicateType: string;
  predicate: unknown;
  tag: string;
}

function verifyBundle(
  bundle: unknown,
  repo: string,
  tag: string | undefined,
  digest: string,
  roots: SigstoreRoots,
): Statement {
  const record = object(bundle);
  if (record.verificationMaterial !== undefined) {
    const material = object(record.verificationMaterial);
    if ("x509CertificateChain" in material) fail("provenance", "legacy bundle format");
  }
  const envelope = object(record.dsseEnvelope);
  const payloadType = string(envelope.payloadType);
  if (payloadType !== "application/vnd.in-toto+json") fail("provenance", "unexpected DSSE payload type");
  const payload = decodeCanonicalBase64(string(envelope.payload), "DSSE payload");
  const statement = object(assertJson(utf8(payload, "DSSE payload"), "provenance"));
  const signatures = envelope.signatures;
  if (!Array.isArray(signatures) || signatures.length !== 1) fail("provenance", "expected one DSSE signature");
  const signature = decodeCanonicalBase64(string(object(signatures[0]).sig), "DSSE signature");
  const certificate = leafCertificate(record);
  const type = utf8Encode(payloadType);
  const pae = concat([utf8Encode(`DSSEv1 ${type.length} `), type, utf8Encode(` ${payload.length} `), payload]);
  if (!verifyEcdsa(certificate.publicKey, sha256(pae), signature, "der")) fail("provenance", "DSSE signature is invalid");
  const identity = verifyFulcio(certificate, roots.trustedRoot);
  checkIdentity(identity, repo, tag);
  const integrated = verifyRekor(record, certificate.raw, signature, payload, identity.notBefore, identity.notAfter, roots.trustedRoot);
  if (integrated < identity.notBefore || integrated > identity.notAfter) {
    fail("provenance", "Rekor time is outside the certificate validity");
  }
  const subjects = statement.subject;
  if (!Array.isArray(subjects) || subjects.length === 0) fail("provenance", "statement has no subject");
  const subjectDigest = object(object(subjects[0]).digest).sha256;
  if (typeof subjectDigest !== "string" || subjectDigest.toLowerCase() !== digest) {
    fail("provenance", "subject digest mismatch");
  }
  return {
    predicateType: string(statement.predicateType),
    predicate: statement.predicate,
    tag: identity.ref.slice(TAG_PREFIX.length),
  };
}

interface Identity {
  issuer: string;
  repository: string;
  workflow: string;
  runner: string;
  ref: string;
  commit: string;
  notBefore: number;
  notAfter: number;
}

function leafCertificate(bundle: Record<string, unknown>): Certificate {
  const raw = object(object(bundle.verificationMaterial).certificate).rawBytes;
  return parseCertificate(decodeCanonicalBase64(string(raw), "signing certificate"), "provenance");
}

const authorityCache = new WeakMap<TrustRoot["certificateAuthorities"][number], Certificate[]>();

function authorityCertificates(authority: TrustRoot["certificateAuthorities"][number]): Certificate[] {
  let certs = authorityCache.get(authority);
  if (certs === undefined) {
    certs = authority.certChain.certificates.map((item) => parseCertificate(decodeCanonicalBase64(item.rawBytes, "Fulcio certificate"), "provenance"));
    authorityCache.set(authority, certs);
  }
  return certs;
}

function verifyFulcio(leaf: Certificate, root: TrustRoot): Identity {
  const usage = leaf.extensions.get("2.5.29.15");
  if (usage === undefined || (keyUsageBits(usage) & DIGITAL_SIGNATURE) === 0 || !hasCodeSigning(leaf)) {
    fail("provenance", "certificate cannot sign code");
  }
  let matched = false;
  for (const authority of root.certificateAuthorities) {
    const start = optionalTime(authority.validFor.start);
    const end = optionalTime(authority.validFor.end);
    if ((start !== undefined && leaf.notBefore < start) || (end !== undefined && leaf.notBefore > end)) continue;
    const certs = authorityCertificates(authority);
    for (const issuer of certs) {
      if (signedBy(leaf, issuer) && meetsIssuerConstraints(leaf, issuer)) {
        verifyAuthority(certs, issuer);
        matched = true;
      }
    }
  }
  if (!matched) fail("provenance", "certificate is not signed by a trusted Fulcio authority");
  return { ...readIdentity(leaf), notBefore: leaf.notBefore, notAfter: leaf.notAfter };
}

function verifyAuthority(certs: Certificate[], issuer: Certificate): void {
  const start = certs.indexOf(issuer);
  for (let i = start; i < certs.length - 1; i += 1) {
    if (!signedBy(certs[i]!, certs[i + 1]!)) fail("provenance", "Fulcio chain is invalid");
  }
  const last = certs[certs.length - 1]!;
  if (!signedBy(last, last)) fail("provenance", "Fulcio chain does not end at a root");
}

function readIdentity(cert: Certificate): Omit<Identity, "notBefore" | "notAfter"> {
  // Extensions are read from the DER so the values are the ones Fulcio signed.
  const value = (oid: string): string | undefined => {
    const raw = cert.extensions.get(`1.3.6.1.4.1.57264.1.${oid}`);
    return raw === undefined ? undefined : decodeAsn1String(raw);
  };
  const issuer = value("8") ?? value("1") ?? "";
  let repository = value("5") ?? "";
  if (repository.length === 0) repository = (value("12") ?? "").replace(/^https:\/\/github\.com\//, "");
  const workflow = value("9") ?? "";
  if (issuer.length === 0 || repository.length === 0 || workflow.length === 0) {
    fail("provenance", "certificate is missing a Fulcio identity extension");
  }
  return { issuer, repository, workflow, runner: value("11") ?? "", ref: value("14") ?? "", commit: value("13") ?? "" };
}

function hasCodeSigning(cert: Certificate): boolean {
  const value = cert.extensions.get("2.5.29.37");
  if (value === undefined) return false;
  return sequence(parseDer(value)).some((purpose) => purpose.tag === 0x06 && decodeOid(purpose.value) === CODE_SIGNING);
}

function checkIdentity(identity: Omit<Identity, "notBefore" | "notAfter">, repo: string, tag: string | undefined): void {
  if (identity.issuer !== GITHUB_ISSUER) fail("provenance", "certificate is not from GitHub Actions");
  if (identity.repository !== repo) fail("provenance", "certificate repository does not match");
  const workflow = new RegExp(
    `^https://github\\.com/${escapeRegex(repo)}/\\.github/workflows/[^/@]+@refs/tags/[^@]+$`,
  );
  if (!workflow.test(identity.workflow)) fail("provenance", "certificate workflow does not match");
  if (identity.runner !== "github-hosted") fail("provenance", "build did not run on a GitHub-hosted runner");
  if (!/^refs\/tags\/[^@]+$/.test(identity.ref)) fail("provenance", "build ref is not a tag");
  if (tag !== undefined && identity.ref !== `${TAG_PREFIX}${tag}`) fail("provenance", "build ref does not match the tag");
  if (!/^[0-9a-f]{40}$/.test(identity.commit)) fail("provenance", "source digest is not a commit SHA");
}

function verifyRekor(
  bundle: Record<string, unknown>,
  certificate: Uint8Array,
  signature: Uint8Array,
  payload: Uint8Array,
  notBefore: number,
  notAfter: number,
  root: TrustRoot,
): number {
  const entries = object(bundle.verificationMaterial).tlogEntries;
  if (!Array.isArray(entries) || entries.length !== 1) fail("provenance", "expected one Rekor entry");
  const entry = object(entries[0]);
  const integrated = integer(entry.integratedTime);
  if (integrated < notBefore || integrated > notAfter) fail("provenance", "integrated time is outside the certificate");
  const body = decodeCanonicalBase64(string(entry.canonicalizedBody), "Rekor body");
  const parsed = object(assertJson(utf8(body, "Rekor body"), "provenance"));
  const kind = object(entry.kindVersion);
  if (parsed.kind !== kind.kind || parsed.apiVersion !== kind.version) fail("provenance", "Rekor kind does not match");
  const spec = object(parsed.spec);
  const logged = object((spec.signatures as unknown[])?.[0]);
  const loggedCerts = pemCertificates(utf8(decodeCanonicalBase64(string(logged.verifier), "verifier"), "verifier"), "provenance");
  if (loggedCerts.length !== 1 || !equalBytes(loggedCerts[0]!.raw, certificate)) fail("provenance", "Rekor certificate does not match the bundle");
  const loggedSig = decodeCanonicalBase64(string(logged.signature), "Rekor signature");
  if (!equalBytes(loggedSig, signature)) fail("provenance", "Rekor signature does not match the bundle");
  const hash = object(spec.payloadHash);
  if (hash.algorithm !== "sha256" || hash.value !== hex(sha256(payload))) {
    fail("provenance", "Rekor payload hash does not match");
  }
  const logId = string(object(entry.logId).keyId);
  const key = rekorKey(root, logId, integrated);
  const setPayload = `{"body":${JSON.stringify(string(entry.canonicalizedBody))},"integratedTime":${integrated},"logID":"${hex(decodeCanonicalBase64(logId, "log ID"))}","logIndex":${integer(entry.logIndex)}}`;
  const set = decodeCanonicalBase64(string(object(entry.inclusionPromise).signedEntryTimestamp), "SET");
  if (!verifyEcdsa(key, sha256(utf8Encode(setPayload)), set, "der")) fail("provenance", "signed entry timestamp is invalid");
  const proof = object(entry.inclusionProof);
  const checkpoint = verifyCheckpoint(string(object(proof.checkpoint).envelope), key);
  const rootHash = decodeCanonicalBase64(string(proof.rootHash), "root hash");
  if (!equalBytes(rootHash, checkpoint)) fail("provenance", "inclusion root does not match the checkpoint");
  const index = integer(proof.logIndex);
  const size = integer(proof.treeSize);
  if (!Array.isArray(proof.hashes)) fail("provenance", "inclusion proof has no hashes");
  const hashes = proof.hashes.map((item) => decodeCanonicalBase64(string(item), "proof hash"));
  const leaf = sha256(concat([Uint8Array.of(0), body]));
  if (!equalBytes(inclusionRoot(index, leaf, size, hashes), rootHash)) fail("provenance", "inclusion proof is invalid");
  return integrated;
}

function rekorKey(root: TrustRoot, logId: string, at: number): EcPublicKey {
  for (const log of root.tlogs) {
    if (log.logId.keyId !== logId) continue;
    const start = optionalTime(log.publicKey.validFor.start);
    const end = optionalTime(log.publicKey.validFor.end);
    if ((start !== undefined && at < start) || (end !== undefined && at > end)) continue;
    return parsePublicKey(decodeCanonicalBase64(log.publicKey.rawBytes, "Rekor key"), "provenance");
  }
  fail("provenance", "no Rekor key for this log");
}

function verifyCheckpoint(envelope: string, key: EcPublicKey): Uint8Array {
  const [note, signatures] = splitOnce(envelope.trim(), "\n\n");
  if (signatures === undefined) fail("provenance", "checkpoint has no signature");
  const lines = note.split("\n");
  const origin = lines[0];
  const size = lines[1];
  const rootHash = lines[2];
  if (origin === undefined || size === undefined || rootHash === undefined) fail("provenance", "bad checkpoint");
  const other = lines.slice(3).map((line) => `${line}\n`).join("");
  const digest = sha256(utf8Encode(`${origin}\n${size}\n${rootHash}\n${other}`));
  for (const line of signatures.split("\n")) {
    if (line.trim().length === 0) continue;
    if (!line.startsWith("—")) fail("provenance", "bad checkpoint signature");
    const encodedSignature = line.split(" ")[2] ?? "";
    if (encodedSignature.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(encodedSignature)) continue;
    const raw = decodeCanonicalBase64(encodedSignature, "checkpoint signature");
    if (raw.length <= 4) continue;
    if (verifyEcdsa(key, digest, raw.subarray(4), "der")) return decodeCanonicalBase64(rootHash, "checkpoint root hash");
  }
  fail("provenance", "checkpoint signature is invalid");
}

function inclusionRoot(index: number, leaf: Uint8Array, size: number, proof: Uint8Array[]): Uint8Array {
  if (index < 0 || index >= size) fail("provenance", "inclusion index is outside the tree");
  const inner = bitLength(index ^ (size - 1));
  const border = bitCount(Math.floor(index / 2 ** inner));
  if (proof.length !== inner + border) fail("provenance", "inclusion proof has the wrong size");
  let hash = leaf;
  for (let i = 0; i < inner; i += 1) {
    const sibling = proof[i]!;
    hash = Math.floor(index / 2 ** i) % 2 === 0 ? node(hash, sibling) : node(sibling, hash);
  }
  for (const sibling of proof.slice(inner)) hash = node(sibling, hash);
  return hash;
}

function node(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256(concat([Uint8Array.of(1), left, right]));
}

function bitLength(value: number): number {
  if (value <= 0) return 0;
  return Math.floor(Math.log2(value)) + 1;
}

function bitCount(value: number): number {
  let count = 0;
  let rest = value;
  while (rest > 0) {
    count += rest % 2;
    rest = Math.floor(rest / 2);
  }
  return count;
}

function optionalTime(value: string | undefined): number | undefined {
  return value === undefined ? undefined : Date.parse(value) / 1000;
}

function integer(value: unknown): number {
  const parsed = typeof value === "number" ? value : typeof value === "string" ? Number(value) : NaN;
  if (!Number.isSafeInteger(parsed) || parsed < 0) fail("provenance", "expected an unsigned integer");
  return parsed;
}

function splitOnce(value: string, separator: string): [string, string | undefined] {
  const index = value.indexOf(separator);
  if (index < 0) return [value, undefined];
  return [value.slice(0, index), value.slice(index + separator.length)];
}

function register(value: unknown, name: string): string {
  if (typeof value !== "string" || value.length !== 96 || !/^[0-9a-f]+$/.test(value)) {
    fail("provenance", `${name} is malformed`);
  }
  return value;
}

function object(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) fail("provenance", "expected an object");
  return value as Record<string, unknown>;
}

function string(value: unknown): string {
  if (typeof value !== "string") fail("provenance", "expected a string");
  return value;
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

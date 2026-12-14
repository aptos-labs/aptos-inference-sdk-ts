import { p256, p384 } from "@noble/curves/nist.js";

import { decodeCanonicalBase64, equalBytes, hex, sha256, sha384, utf8 } from "./bytes.js";
import { children, decodeOid, encoded, parseDer, sequence, type Der } from "./der.js";
import { fail, type VerificationCategory } from "./error.js";

export interface EcPublicKey {
  curve: "p256" | "p384";
  /** SEC1 point. */
  point: Uint8Array;
}

export interface Certificate {
  raw: Uint8Array;
  tbs: Uint8Array;
  signatureAlgorithm: string;
  signature: Uint8Array;
  /** Lowercase hex without leading zeros. */
  serial: string;
  issuer: Uint8Array;
  subject: Uint8Array;
  notBefore: number;
  notAfter: number;
  publicKey: EcPublicKey;
  extensions: ReadonlyMap<string, Uint8Array>;
}

export interface RevocationList {
  issuer: Uint8Array;
  thisUpdate: number;
  nextUpdate: number | undefined;
  serials: string[];
  tbs: Uint8Array;
  signatureAlgorithm: string;
  signature: Uint8Array;
}

const EC_PUBLIC_KEY = "1.2.840.10045.2.1";
const CURVES: Record<string, EcPublicKey["curve"]> = {
  "1.2.840.10045.3.1.7": "p256",
  "1.3.132.0.34": "p384",
};
const DIGESTS: Record<string, (data: Uint8Array) => Uint8Array> = {
  "1.2.840.10045.4.3.2": sha256,
  "1.2.840.10045.4.3.3": sha384,
};
const KEY_USAGE = "2.5.29.15";
const SUBJECT_KEY_ID = "2.5.29.14";
const AUTHORITY_KEY_ID = "2.5.29.35";
const KEY_CERT_SIGN = 0x04;

export function verifyEcdsa(key: EcPublicKey, digest: Uint8Array, signature: Uint8Array, format: "der" | "compact"): boolean {
  const curve = key.curve === "p256" ? p256 : p384;
  try {
    return curve.verify(signature, digest, key.point, { prehash: false, lowS: false, format });
  } catch {
    return false;
  }
}

/** Verifies an X.509 signature (certificate or CRL) made with `algorithm` over `signed`. */
export function verifySigned(key: EcPublicKey, algorithm: string, signed: Uint8Array, signature: Uint8Array): boolean {
  const digest = DIGESTS[algorithm];
  return digest !== undefined && verifyEcdsa(key, digest(signed), signature, "der");
}

export function parsePublicKey(spki: Uint8Array, category: VerificationCategory): EcPublicKey {
  const top = parseDer(spki);
  if (top.end !== spki.length) fail(category, "trailing bytes after a public key");
  return publicKeyFrom(top, category);
}

function publicKeyFrom(der: Der, category: VerificationCategory): EcPublicKey {
  const [algorithm, key] = sequence(der);
  if (algorithm === undefined || key === undefined || key.tag !== 0x03) fail(category, "malformed public key");
  const [kind, parameters] = sequence(algorithm);
  if (kind?.tag !== 0x06 || decodeOid(kind.value) !== EC_PUBLIC_KEY || parameters?.tag !== 0x06) {
    fail(category, "public key is not an elliptic-curve key");
  }
  const curve = CURVES[decodeOid(parameters.value)];
  if (curve === undefined) fail(category, "public key curve is not P-256 or P-384");
  if (key.value[0] !== 0) fail(category, "public key has unused bits");
  return { curve, point: key.value.subarray(1) };
}

export function parseCertificate(raw: Uint8Array, category: VerificationCategory): Certificate {
  const top = parseDer(raw);
  if (top.end !== raw.length) fail(category, "trailing bytes after a certificate");
  const [tbs, outerAlgorithm, signature] = sequence(top);
  if (tbs === undefined || outerAlgorithm === undefined || signature?.tag !== 0x03) fail(category, "malformed certificate");
  const fields = sequence(tbs);
  let index = fields[0]?.tag === 0xa0 ? 1 : 0;
  const serial = fields[index++];
  const innerAlgorithm = fields[index++];
  const issuer = fields[index++];
  const validity = fields[index++];
  const subject = fields[index++];
  const spki = fields[index++];
  if (serial?.tag !== 0x02 || innerAlgorithm === undefined || issuer?.tag !== 0x30 || validity === undefined || subject?.tag !== 0x30 || spki === undefined) {
    fail(category, "malformed certificate");
  }
  if (!equalBytes(encoded(top.value, outerAlgorithm), encoded(tbs.value, innerAlgorithm))) {
    fail(category, "certificate signature algorithms disagree");
  }
  const [notBefore, notAfter] = sequence(validity);
  if (notBefore === undefined || notAfter === undefined) fail(category, "malformed certificate validity");
  const extensionsField = fields.slice(index).find((field) => field.tag === 0xa3);
  return {
    raw,
    tbs: encoded(top.value, tbs),
    signatureAlgorithm: algorithmOid(outerAlgorithm, category),
    signature: bitString(signature, category),
    serial: serialHex(serial.value),
    issuer: encoded(tbs.value, issuer),
    subject: encoded(tbs.value, subject),
    notBefore: time(notBefore, category),
    notAfter: time(notAfter, category),
    publicKey: publicKeyFrom(spki, category),
    extensions: extensionsField === undefined ? new Map() : readExtensions(extensionsField, category),
  };
}

/** PEM blocks of `CERTIFICATE` type, decoded. Text outside the blocks is limited to whitespace and NUL. */
export function pemCertificates(text: string, category: VerificationCategory): Certificate[] {
  const pattern = /-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/g;
  const blocks = [...text.matchAll(pattern)];
  if (blocks.length === 0) fail(category, "certificate chain is not PEM");
  if (text.replace(pattern, "").replace(/[\s\0]/g, "").length > 0) fail(category, "PEM chain has extra content");
  return blocks.map((block) => parseCertificate(decodeCanonicalBase64(block[1]!.replace(/\s/g, ""), "PEM certificate"), category));
}

/** The certificate's signature verifies under the issuer's key. */
export function signedBy(cert: Certificate, issuer: Certificate): boolean {
  return verifySigned(issuer.publicKey, cert.signatureAlgorithm, cert.tbs, cert.signature);
}

/** OpenSSL's X509_check_issued: names chain, key identifiers agree, and the issuer may sign certificates. */
export function issuedBy(cert: Certificate, issuer: Certificate): boolean {
  if (!equalBytes(cert.issuer, issuer.subject)) return false;
  const authority = cert.extensions.get(AUTHORITY_KEY_ID);
  const subjectKey = issuer.extensions.get(SUBJECT_KEY_ID);
  if (authority !== undefined && subjectKey !== undefined) {
    const keyId = sequence(parseDer(authority)).find((part) => part.tag === 0x80);
    const issuerKeyId = parseDer(subjectKey);
    if (keyId !== undefined && (issuerKeyId.tag !== 0x04 || !equalBytes(keyId.value, issuerKeyId.value))) return false;
  }
  const usage = issuer.extensions.get(KEY_USAGE);
  return usage === undefined || ((keyUsageBits(usage) & KEY_CERT_SIGN) !== 0);
}

/** The first byte of a KeyUsage bit string: bit 0x80 is digitalSignature, 0x04 is keyCertSign. */
export function keyUsageBits(value: Uint8Array): number {
  const der = parseDer(value);
  if (der.tag !== 0x03 || der.value.length < 2 || der.value[0]! > 7) return 0;
  return der.value[1]!;
}

export function sameKey(left: EcPublicKey, right: EcPublicKey): boolean {
  return left.curve === right.curve && equalBytes(left.point, right.point);
}

export function parseCrl(bytes: Uint8Array, category: VerificationCategory): RevocationList {
  const top = parseDer(bytes);
  if (top.end !== bytes.length) fail(category, "trailing bytes after the CRL");
  const outer = sequence(top);
  const [tbs, algorithm, signature] = outer;
  if (outer.length !== 3 || tbs === undefined || algorithm === undefined || signature === undefined || signature.tag !== 0x03) {
    fail(category, "malformed CRL");
  }
  const fields = sequence(tbs);
  let index = fields[0]?.tag === 0x02 ? 1 : 0;
  index += 1;
  const issuer = fields[index++];
  const thisUpdate = fields[index++];
  if (issuer?.tag !== 0x30 || thisUpdate === undefined) fail(category, "malformed CRL");
  let nextUpdate: number | undefined;
  const maybeNext = fields[index];
  if (maybeNext !== undefined && (maybeNext.tag === 0x17 || maybeNext.tag === 0x18)) {
    nextUpdate = time(maybeNext, category);
    index += 1;
  }
  const serials: string[] = [];
  const revoked = fields[index];
  if (revoked?.tag === 0x30) {
    for (const entry of sequence(revoked)) {
      const [serial] = sequence(entry);
      if (serial?.tag !== 0x02) fail(category, "malformed CRL entry");
      serials.push(serialHex(serial.value));
    }
    index += 1;
  }
  if (fields.slice(index).some((field) => field.tag !== 0xa0)) fail(category, "malformed CRL");
  return {
    issuer: encoded(tbs.value, issuer),
    thisUpdate: time(thisUpdate, category),
    nextUpdate,
    serials,
    tbs: encoded(top.value, tbs),
    signatureAlgorithm: algorithmOid(algorithm, category),
    signature: bitString(signature, category),
  };
}

function readExtensions(field: Der, category: VerificationCategory): Map<string, Uint8Array> {
  const [list] = children(field);
  if (list === undefined) fail(category, "malformed certificate extensions");
  const out = new Map<string, Uint8Array>();
  for (const extension of sequence(list)) {
    const parts = sequence(extension);
    const oid = parts[0];
    const value = parts[parts.length - 1];
    if (oid?.tag !== 0x06 || value?.tag !== 0x04 || parts.length > 3) fail(category, "malformed certificate extension");
    const name = decodeOid(oid.value);
    if (out.has(name)) fail(category, `duplicate certificate extension ${name}`);
    out.set(name, value.value);
  }
  return out;
}

function algorithmOid(der: Der, category: VerificationCategory): string {
  const [oid] = sequence(der);
  if (oid?.tag !== 0x06) fail(category, "malformed signature algorithm");
  return decodeOid(oid.value);
}

function bitString(der: Der, category: VerificationCategory): Uint8Array {
  if (der.value[0] !== 0) fail(category, "signature has unused bits");
  return der.value.subarray(1);
}

function serialHex(value: Uint8Array): string {
  return hex(value).replace(/^0+(?=.)/, "");
}

function time(der: Der, category: VerificationCategory): number {
  const text = utf8(der.value, "certificate time");
  const match =
    der.tag === 0x17
      ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text)
      : der.tag === 0x18
        ? /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text)
        : null;
  if (match === null) fail(category, "malformed certificate time");
  const [year, month, day, hour, minute, second] = match.slice(1).map(Number) as [number, number, number, number, number, number];
  const fullYear = der.tag === 0x17 ? (year >= 50 ? 1900 + year : 2000 + year) : year;
  return Date.UTC(fullYear, month - 1, day, hour, minute, second) / 1000;
}

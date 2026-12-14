import { gcm } from "@noble/ciphers/aes.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

import { ChannelError, KeyConfigError } from "./errors.js";

export const ENCAPSULATED_KEY = "ehbp-encapsulated-key";
export const RESPONSE_NONCE = "ehbp-response-nonce";
export const USAGE_REQUEST = "x-tinfoil-request-usage-metrics";
export const USAGE_RESPONSE = "x-tinfoil-usage-metrics";
export const KEYS_PATH = "/.well-known/hpke-keys";
/** RFC 9457 problem type of the plaintext 422 a server sends when it cannot open a request. */
export const KEY_CONFIG_PROBLEM = "urn:ietf:params:ehbp:error:key-config";

const MAX_FRAME = 64 << 20;
const KEM_SUITE = Uint8Array.of(0x4b, 0x45, 0x4d, 0x00, 0x20);
const HPKE_SUITE = Uint8Array.of(0x48, 0x50, 0x4b, 0x45, 0x00, 0x20, 0x00, 0x01, 0x00, 0x02);
const EMPTY = new Uint8Array(0);

export interface SealedRequest {
  encapsulatedKey: Uint8Array;
  responseSecret: Uint8Array;
  body: Uint8Array;
}

export interface AcceptedRequest {
  plaintext: Uint8Array;
  responseSecret: Uint8Array;
}

interface Schedule {
  key: Uint8Array;
  nonce: Uint8Array;
  responseSecret: Uint8Array;
}

/** Reads the single X25519 public key from an `application/ohttp-keys` document. */
export function parseKeyConfig(bytes: Uint8Array): Uint8Array {
  if (bytes.length < 1 + 2 + 32 + 2) throw new KeyConfigError("HPKE key configuration is truncated");
  if (uint16(bytes, 1) !== 0x0020) throw new KeyConfigError("HPKE key configuration is not X25519");
  const suitesLength = uint16(bytes, 35);
  if (bytes.length !== 37 + suitesLength) throw new KeyConfigError("HPKE key configuration has trailing data");
  if (suitesLength !== 4) throw new KeyConfigError("HPKE key configuration does not advertise one cipher suite");
  if (uint16(bytes, 37) !== 0x0001 || uint16(bytes, 39) !== 0x0002) {
    throw new KeyConfigError("HPKE key configuration is not HKDF-SHA256 and AES-256-GCM");
  }
  return bytes.slice(3, 35);
}

/** Seals `plaintext` as one frame. `ephemeralSecret` is 32 fresh random bytes. */
export function sealRequest(publicKey: Uint8Array, plaintext: Uint8Array, ephemeralSecret: Uint8Array): SealedRequest {
  return sealChunks(publicKey, [plaintext], ephemeralSecret);
}

export function sealChunks(publicKey: Uint8Array, chunks: readonly Uint8Array[], ephemeralSecret: Uint8Array): SealedRequest {
  if (publicKey.length !== 32) throw new KeyConfigError("HPKE public key must be 32 bytes");
  if (ephemeralSecret.length !== 32) throw new KeyConfigError("HPKE ephemeral secret must be 32 bytes");
  const encapsulatedKey = x25519.getPublicKey(ephemeralSecret);
  const schedule = keySchedule(kemShared(x25519.getSharedSecret(ephemeralSecret, publicKey), concat([encapsulatedKey, publicKey])));
  return {
    encapsulatedKey,
    responseSecret: schedule.responseSecret,
    body: sealFrames(schedule.key, schedule.nonce, chunks),
  };
}

export function acceptRequest(secretKey: Uint8Array, encapsulatedKey: Uint8Array, body: Uint8Array): AcceptedRequest {
  if (secretKey.length !== 32 || encapsulatedKey.length !== 32) throw new KeyConfigError("HPKE keys must be 32 bytes");
  const kemContext = concat([encapsulatedKey, x25519.getPublicKey(secretKey)]);
  const schedule = keySchedule(kemShared(x25519.getSharedSecret(secretKey, encapsulatedKey), kemContext));
  const opener = new FrameOpener(schedule.key, schedule.nonce);
  const plaintext = concat(opener.push(body));
  opener.end();
  return { plaintext, responseSecret: schedule.responseSecret };
}

export function sealResponse(responseSecret: Uint8Array, encapsulatedKey: Uint8Array, responseNonce: Uint8Array, chunks: readonly Uint8Array[]): Uint8Array {
  const { key, nonce } = responseSchedule(responseSecret, encapsulatedKey, responseNonce);
  return sealFrames(key, nonce, chunks);
}

export function openResponse(responseSecret: Uint8Array, encapsulatedKey: Uint8Array, responseNonce: Uint8Array, body: Uint8Array): Uint8Array {
  const opener = responseOpener(responseSecret, encapsulatedKey, responseNonce);
  const plaintext = concat(opener.push(body));
  opener.end();
  return plaintext;
}

export function responseOpener(responseSecret: Uint8Array, encapsulatedKey: Uint8Array, responseNonce: Uint8Array): FrameOpener {
  const { key, nonce } = responseSchedule(responseSecret, encapsulatedKey, responseNonce);
  return new FrameOpener(key, nonce);
}

/**
 * Opens length-prefixed AES-256-GCM frames as bytes arrive, in any split. After a failure it releases
 * nothing more: every later call throws the same error.
 */
export class FrameOpener {
  private pending: Uint8Array = EMPTY;
  private sequence = 0;
  private failure: ChannelError | undefined;

  constructor(
    private readonly key: Uint8Array,
    private readonly baseNonce: Uint8Array,
  ) {}

  /** Frames authenticated so far. */
  get opened(): number {
    return this.sequence;
  }

  push(chunk: Uint8Array): Uint8Array[] {
    if (this.failure !== undefined) throw this.failure;
    this.pending = this.pending.length === 0 ? chunk : concat([this.pending, chunk]);
    const out: Uint8Array[] = [];
    let offset = 0;
    while (this.pending.length - offset >= 4) {
      const length = uint32(this.pending, offset);
      if (length === 0) {
        offset += 4;
        continue;
      }
      if (length > MAX_FRAME) this.fail("malformed", "encrypted frame exceeds 64 MiB");
      if (this.pending.length - offset - 4 < length) break;
      const ciphertext = this.pending.subarray(offset + 4, offset + 4 + length);
      let plaintext: Uint8Array;
      try {
        plaintext = gcm(this.key, nonceFor(this.baseNonce, this.sequence)).decrypt(ciphertext);
      } catch {
        this.fail("authentication", "encrypted frame failed authentication");
      }
      out.push(plaintext);
      this.sequence += 1;
      offset += 4 + length;
    }
    this.pending = this.pending.slice(offset);
    return out;
  }

  /** The body ended. Throws if it ended inside a frame. */
  end(): void {
    if (this.failure !== undefined) throw this.failure;
    if (this.pending.length !== 0) this.fail("truncated", "encrypted body ended inside a frame");
  }

  private fail(code: "malformed" | "authentication" | "truncated", detail: string): never {
    this.pending = EMPTY;
    this.failure = new ChannelError(code, detail, null);
    throw this.failure;
  }
}

function sealFrames(key: Uint8Array, baseNonce: Uint8Array, chunks: readonly Uint8Array[]): Uint8Array {
  const frames: Uint8Array[] = [];
  for (const chunk of chunks) {
    if (chunk.length === 0) continue;
    const ciphertext = gcm(key, nonceFor(baseNonce, frames.length)).encrypt(chunk);
    const frame = new Uint8Array(4 + ciphertext.length);
    new DataView(frame.buffer).setUint32(0, ciphertext.length);
    frame.set(ciphertext, 4);
    frames.push(frame);
  }
  return concat(frames);
}

function kemShared(dh: Uint8Array, kemContext: Uint8Array): Uint8Array {
  const prk = labeledExtract(KEM_SUITE, EMPTY, "eae_prk", dh);
  return labeledExpand(KEM_SUITE, prk, "shared_secret", kemContext, 32);
}

function keySchedule(shared: Uint8Array): Schedule {
  const pskIdHash = labeledExtract(HPKE_SUITE, EMPTY, "psk_id_hash", EMPTY);
  const infoHash = labeledExtract(HPKE_SUITE, EMPTY, "info_hash", ascii("ehbp request"));
  const context = concat([Uint8Array.of(0), pskIdHash, infoHash]);
  const secret = labeledExtract(HPKE_SUITE, shared, "secret", EMPTY);
  const exporterSecret = labeledExpand(HPKE_SUITE, secret, "exp", context, 32);
  return {
    key: labeledExpand(HPKE_SUITE, secret, "key", context, 32),
    nonce: labeledExpand(HPKE_SUITE, secret, "base_nonce", context, 12),
    responseSecret: labeledExpand(HPKE_SUITE, exporterSecret, "sec", ascii("ehbp response"), 32),
  };
}

function responseSchedule(responseSecret: Uint8Array, encapsulatedKey: Uint8Array, responseNonce: Uint8Array): { key: Uint8Array; nonce: Uint8Array } {
  if (responseSecret.length !== 32 || encapsulatedKey.length !== 32 || responseNonce.length !== 32) {
    throw new KeyConfigError("EHBP response key material has the wrong length");
  }
  const prk = extract(sha256, responseSecret, concat([encapsulatedKey, responseNonce]));
  return { key: expand(sha256, prk, ascii("key"), 32), nonce: expand(sha256, prk, ascii("nonce"), 12) };
}

function labeledExtract(suite: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array): Uint8Array {
  return extract(sha256, concat([ascii("HPKE-v1"), suite, ascii(label), ikm]), salt);
}

function labeledExpand(suite: Uint8Array, prk: Uint8Array, label: string, info: Uint8Array, length: number): Uint8Array {
  return expand(sha256, prk, concat([Uint8Array.of(length >> 8, length & 0xff), ascii("HPKE-v1"), suite, ascii(label), info]), length);
}

function nonceFor(base: Uint8Array, sequence: number): Uint8Array {
  const nonce = base.slice();
  let value = sequence;
  for (let i = nonce.length - 1; value > 0; i -= 1) {
    nonce[i] = nonce[i]! ^ (value % 256);
    value = Math.floor(value / 256);
  }
  return nonce;
}

function ascii(text: string): Uint8Array {
  return Uint8Array.from(text, (char) => char.charCodeAt(0));
}

function uint16(bytes: Uint8Array, offset: number): number {
  return (bytes[offset]! << 8) | bytes[offset + 1]!;
}

function uint32(bytes: Uint8Array, offset: number): number {
  return ((bytes[offset]! << 24) | (bytes[offset + 1]! << 16) | (bytes[offset + 2]! << 8) | bytes[offset + 3]!) >>> 0;
}

export function concat(parts: readonly Uint8Array[]): Uint8Array {
  if (parts.length === 1) return parts[0]!;
  let length = 0;
  for (const part of parts) length += part.length;
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

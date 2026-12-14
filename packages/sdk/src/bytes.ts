const HEX = Array.from({ length: 256 }, (_, byte) => byte.toString(16).padStart(2, "0"));
const BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_INDEX = new Int8Array(128).fill(-1);
for (let i = 0; i < BASE64.length; i += 1) BASE64_INDEX[BASE64.charCodeAt(i)] = i;

export function hex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += HEX[byte];
  return out;
}

/** Decodes hex the caller has already checked: even length, [0-9a-fA-F]. */
export function fromHex(value: string): Uint8Array {
  const out = new Uint8Array(value.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function encodeBase64(bytes: Uint8Array): string {
  const parts: string[] = [];
  const codes: number[] = [];
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i]!;
    const b = bytes[i + 1];
    const c = bytes[i + 2];
    codes.push(
      BASE64.charCodeAt(a >> 2),
      BASE64.charCodeAt(((a & 0x03) << 4) | ((b ?? 0) >> 4)),
      b === undefined ? 61 : BASE64.charCodeAt(((b & 0x0f) << 2) | ((c ?? 0) >> 6)),
      c === undefined ? 61 : BASE64.charCodeAt(c & 0x3f),
    );
    if (codes.length >= 8192) {
      parts.push(String.fromCharCode(...codes));
      codes.length = 0;
    }
  }
  parts.push(String.fromCharCode(...codes));
  return parts.join("");
}

/** Canonical padded base64, or undefined. */
export function decodeBase64(value: string): Uint8Array | undefined {
  if (value.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) return undefined;
  const padding = value.endsWith("==") ? 2 : value.endsWith("=") ? 1 : 0;
  const out = new Uint8Array((value.length / 4) * 3 - padding);
  let offset = 0;
  for (let i = 0; i < value.length; i += 4) {
    let bits = 0;
    for (let k = 0; k < 4; k += 1) bits = (bits << 6) | Math.max(0, BASE64_INDEX[value.charCodeAt(i + k)]!);
    for (const shift of [16, 8, 0]) {
      if (offset < out.length) out[offset++] = (bits >> shift) & 0xff;
    }
  }
  return encodeBase64(out) === value ? out : undefined;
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

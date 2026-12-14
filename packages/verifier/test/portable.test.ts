import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";

import { describe, expect, it } from "vitest";

import { decodeCanonicalBase64, encodeBase64, utf8, utf8Encode } from "../src/bytes.js";
import { VerificationError } from "../src/error.js";
import { parsePublicKey, verifyEcdsa } from "../src/x509.js";

describe("ECDSA against OpenSSL", () => {
  for (const [curve, hash] of [["prime256v1", "sha256"], ["secp384r1", "sha384"]] as const) {
    it(`accepts every ${curve} signature OpenSSL makes, high S included`, () => {
      const pair = generateKeyPairSync("ec", { namedCurve: curve });
      const key = parsePublicKey(pair.publicKey.export({ type: "spki", format: "der" }), "dcap");
      for (let i = 0; i < 32; i += 1) {
        const message = randomBytes(64);
        const signature = sign(hash, message, pair.privateKey);
        const digest = createHash(hash).update(message).digest();
        expect(verifyEcdsa(key, digest, signature, "der")).toBe(true);
        digest[0]! ^= 1;
        expect(verifyEcdsa(key, digest, signature, "der")).toBe(false);
      }
    });
  }
});

describe("UTF-8", () => {
  const fatal = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

  it("decodes like a fatal TextDecoder", () => {
    const samples = [
      [0x61, 0xc3, 0xa9, 0xe2, 0x82, 0xac, 0xf0, 0x9f, 0x98, 0x80],
      [0xef, 0xbb, 0xbf, 0x61],
      [0xc0, 0xaf],
      [0xe0, 0x80, 0xaf],
      [0xed, 0xa0, 0x80],
      [0xf4, 0x90, 0x80, 0x80],
      [0xe2, 0x82],
      [0x80],
      [0xff],
    ];
    for (let i = 0; i < 500; i += 1) samples.push([...randomBytes(1 + (i % 7))]);
    for (const sample of samples) {
      const bytes = Uint8Array.from(sample);
      let expected: string | undefined;
      try {
        expected = fatal.decode(bytes);
      } catch {
        expected = undefined;
      }
      if (expected === undefined) expect(() => utf8(bytes, "sample")).toThrow(VerificationError);
      else expect(utf8(bytes, "sample")).toBe(expected);
    }
  });

  it("encodes like TextEncoder", () => {
    const text = "a\u00e9\u20ac\u{1f600}\ud800z";
    expect(utf8Encode(text)).toEqual(new TextEncoder().encode(text));
  });
});

describe("base64", () => {
  it("round-trips like Buffer", () => {
    for (let length = 0; length < 70; length += 1) {
      const bytes = randomBytes(length);
      const encoded = bytes.toString("base64");
      expect(encodeBase64(bytes)).toBe(encoded);
      expect(decodeCanonicalBase64(encoded, "sample")).toEqual(new Uint8Array(bytes));
    }
  });

  it("rejects non-canonical padding bits and missing padding", () => {
    for (const value of ["AB==", "AAB=", "QQ", "QQ=", "Q===", "QU JD"]) {
      expect(() => decodeCanonicalBase64(value, "sample")).toThrow(VerificationError);
    }
  });
});

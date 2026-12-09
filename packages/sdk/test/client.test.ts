import { createHash, generateKeyPairSync } from "node:crypto";
import { createServer, type Server } from "node:https";

import type { RouterEvidence } from "@aptos-labs/inference-verifier";
import { fetch as undiciFetch, type Dispatcher } from "undici";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import { OriginError, RedirectRefusedError, ReleaseNotPinnedError, SessionClosedError } from "../src/errors.js";
import { parseEnclave, sameOrigin } from "../src/origin.js";
import { createTestClient, SecureClient } from "../src/secure-client.js";
import { selfSigned } from "./certificate.js";

const keys = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const keyPem = keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const certPem = selfSigned(keyPem);
const fingerprint = createHash("sha256")
  .update(keys.publicKey.export({ type: "spki", format: "der" }))
  .digest("hex");

let server: Server;
let origin = "";
const seen: string[] = [];
const left: string[] = [];
const seenHeaders: { path: string; authorization: string | undefined }[] = [];

function evidence(tag = "v0.0.13"): RouterEvidence {
  return {
    tlsPublicKey: fingerprint,
    hpkePublicKey: "ab".repeat(32),
    mrtd: "cd".repeat(48),
    rtmrs: ["11".repeat(48), "22".repeat(48), "33".repeat(48), "00".repeat(48)],
    hardware: "small_0d_v011@example",
    releaseDigest: "ee".repeat(32),
    releaseTag: tag,
    codeMeasurement: { type: "code", registers: ["aa"] },
    tcbStatus: "UpToDate",
    collateralExpiresAt: Math.floor(Date.now() / 1000) + 3600,
  };
}

async function fetchThrough(url: URL, agent: Dispatcher): Promise<Uint8Array> {
  const response = await undiciFetch(url, { dispatcher: agent });
  return new Uint8Array(await response.arrayBuffer());
}

beforeAll(async () => {
  server = createServer({ key: keyPem, cert: certPem }, (request, response) => {
    seen.push(request.url ?? "");
    seenHeaders.push({ path: request.url ?? "", authorization: request.headers.authorization });
    if (request.url === "/v1/bounce") {
      response.writeHead(302, { location: "https://example.com/away" });
      response.end();
      return;
    }
    if (request.url === "/v1/waiting" || request.url === "/v1/streaming") {
      // Open until the client leaves.
      response.on("close", () => left.push(request.url ?? ""));
      if (request.url === "/v1/streaming") response.writeHead(200, { "content-type": "text/event-stream" }).write("data: 1\n\n");
      return;
    }
    if (request.url === "/v1/chat/completions") {
      const chunks: Buffer[] = [];
      request.on("data", (chunk: Buffer) => chunks.push(chunk));
      request.on("end", () => {
        response.writeHead(200, { "content-type": "application/json" });
        response.end(Buffer.concat(chunks));
      });
      return;
    }
    response.writeHead(200, { "content-type": "application/json" });
    response.end("{}");
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("no port");
  origin = `https://127.0.0.1:${address.port}`;
});

afterAll(async () => {
  const closed = new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
  server.closeAllConnections();
  await closed;
});

describe("enclave URL", () => {
  it("accepts an https origin and rejects anything else", () => {
    expect(parseEnclave("https://router.inference.aptoslabs.com").host).toBe("router.inference.aptoslabs.com");
    expect(() => parseEnclave("http://router.inference.aptoslabs.com")).toThrow(OriginError);
    expect(() => parseEnclave("https://user:pw@router.inference.aptoslabs.com")).toThrow(OriginError);
    expect(() => parseEnclave("https://router.inference.aptoslabs.com/v1")).toThrow(OriginError);
    expect(() => parseEnclave("https://router.inference.aptoslabs.com/?x=1")).toThrow(OriginError);
  });

  it("rejects a request URL that carries userinfo", () => {
    const origin = "https://router.inference.aptoslabs.com";
    sameOrigin(new URL(`${origin}/v1/chat/completions`), origin);
    expect(() => sameOrigin(new URL(`${origin.replace("https://", "https://user:pw@")}/v1`), origin)).toThrow(OriginError);
  });
});

describe("transport", () => {
  it("refuses tls under Bun, which never runs the hook that checks the pin", () => {
    Object.defineProperty(process.versions, "bun", { value: "1.4.5", configurable: true });
    try {
      expect(() => new SecureClient({ transport: "tls" })).toThrow("the tls transport needs Node.js: under Bun, use transport ehbp");
      expect(() => new SecureClient()).toThrow(OriginError);
      expect(new SecureClient({ transport: "ehbp" }).transport).toBe("ehbp");
    } finally {
      Reflect.deleteProperty(process.versions, "bun");
    }
    expect(new SecureClient({ transport: "tls" }).transport).toBe("tls");
  });
});

describe("secure client", () => {
  it("uses the attested key and refuses a redirect", async () => {
    const secure = createTestClient(
      { enclaveURL: origin, apiKey: "test", userCacheSecret: "cache-secret" },
      { ca: certPem, fetchDocument: fetchThrough, verify: () => evidence() },
    );
    const response = await secure.fetch(`${origin}/v1/models`);
    expect(response.status).toBe(200);
    expect(secure.getVerificationDocument().tlsPublicKey).toBe(fingerprint);
    await expect(secure.fetch(`${origin}/v1/bounce`)).rejects.toBeInstanceOf(RedirectRefusedError);
    expect(seen.some((url) => url.includes("example.com"))).toBe(false);
  });

  it("keeps the request length correct when it injects the cache secret", async () => {
    const body = JSON.stringify({ model: "m", messages: [] });
    const secure = createTestClient(
      { enclaveURL: origin, apiKey: "test", userCacheSecret: "cache-secret" },
      { ca: certPem, fetchDocument: fetchThrough, verify: () => evidence() },
    );
    const response = await secure.fetch(`${origin}/v1/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json", "content-length": String(Buffer.byteLength(body)) },
      body,
    });
    expect(response.status).toBe(200);
    expect(JSON.parse(await response.text()).user_cache_secret).toBe("cache-secret");
  });

  it("authenticates application requests without sending the key for attestation", async () => {
    const start = seenHeaders.length;
    const secure = createTestClient(
      { enclaveURL: origin, apiKey: "configured-key", userCacheSecret: "cache-secret" },
      { ca: certPem, fetchDocument: fetchThrough, verify: () => evidence() },
    );
    try {
      const response = await secure.fetch(`${origin}/v1/models`);
      await response.text();
      const requests = seenHeaders.slice(start);
      expect(requests).toHaveLength(2);
      expect(requests[0]?.path).toContain("tinfoil-attestation?nonce=");
      expect(requests[0]?.authorization).toBeUndefined();
      expect(requests[1]?.authorization).toBe("Bearer configured-key");

      const override = await secure.fetch(`${origin}/v1/models`, {
        headers: { Authorization: "Bearer explicit-key" },
      });
      await override.text();
      expect(seenHeaders.at(-1)?.authorization).toBe("Bearer explicit-key");
    } finally {
      secure.reset();
    }
  });

  it("uses the API key from the environment for raw fetch", async () => {
    vi.stubEnv("APTOS_INFERENCE_API_KEY", "environment-key");
    const secure = createTestClient(
      { enclaveURL: origin, userCacheSecret: "cache-secret" },
      { ca: certPem, fetchDocument: fetchThrough, verify: () => evidence() },
    );
    try {
      const response = await secure.fetch(`${origin}/v1/models`);
      await response.text();
      expect(seenHeaders.at(-1)?.authorization).toBe("Bearer environment-key");
    } finally {
      secure.reset();
      vi.unstubAllEnvs();
    }
  });

  it("closes a request that the caller aborts", async () => {
    const secure = createTestClient(
      { enclaveURL: origin, apiKey: "test-key", userCacheSecret: "cache-secret" },
      { ca: certPem, fetchDocument: fetchThrough, verify: () => evidence() },
    );
    const streaming = new AbortController();
    const waiting = new AbortController();
    try {
      const response = await secure.fetch(`${origin}/v1/streaming`, { signal: streaming.signal });
      streaming.abort();
      await vi.waitFor(() => expect(left).toEqual(["/v1/streaming"]));
      await expect(response.text()).rejects.toMatchObject({ name: "AbortError" });

      const pending = secure.fetch(`${origin}/v1/waiting`, { signal: waiting.signal });
      await vi.waitFor(() => expect(seen).toContain("/v1/waiting"));
      waiting.abort();
      await expect(pending).rejects.toMatchObject({ name: "AbortError" });
      await vi.waitFor(() => expect(left).toEqual(["/v1/streaming", "/v1/waiting"]));
    } finally {
      secure.reset();
    }
  });

  it("checks an already aborted signal before opening a session and honors RequestInit overrides", async () => {
    const fetchDocument = vi.fn(fetchThrough);
    const secure = createTestClient(
      { enclaveURL: origin, userCacheSecret: "cache-secret" },
      { ca: certPem, fetchDocument, verify: () => evidence() },
    );
    const reason = new Error("cancelled before verification");
    const url = `${origin}/v1/models`;
    const request = new Request(url, { signal: AbortSignal.abort(reason) });
    try {
      await expect(secure.fetch(request)).rejects.toBe(reason);
      await expect(secure.fetch(url, { signal: AbortSignal.abort(reason) })).rejects.toBe(reason);
      expect(fetchDocument).not.toHaveBeenCalled();
      expect(await (await secure.fetch(request, { signal: null })).text()).toBe("{}");
    } finally {
      secure.reset();
    }
  });

  it.each(["cold", "expired"])("cancels one caller while sharing verification for a %s session", async (state) => {
    let now = Date.now();
    const gate = Promise.withResolvers<void>();
    const fetchDocument = vi.fn(fetchThrough);
    const secure = createTestClient(
      { enclaveURL: origin, userCacheSecret: "cache-secret" },
      { ca: certPem, fetchDocument, now: () => now, verify: () => ({ ...evidence(), collateralExpiresAt: Math.floor(now / 1000) + 3600 }) },
    );
    try {
      if (state === "expired") {
        await secure.ready();
        now += 3_600_000;
      }
      fetchDocument.mockClear().mockImplementation(async (url, agent) => {
        await gate.promise;
        return fetchThrough(url, agent);
      });
      const abort = new AbortController();
      const cancelledPath = `/v1/cancelled-${state}`;
      const cancelled = secure.fetch(`${origin}${cancelledPath}`, { signal: abort.signal });
      const other = secure.ready();
      abort.abort();
      await expect(cancelled).rejects.toBe(abort.signal.reason);
      const later = secure.fetch(`${origin}/v1/models`);
      gate.resolve();
      await other;
      expect(await (await later).text()).toBe("{}");
      expect(fetchDocument).toHaveBeenCalledTimes(1);
      expect(seen).not.toContain(cancelledPath);
    } finally {
      gate.resolve();
      secure.reset();
    }
  });

  it("rejects another origin without contacting the enclave", async () => {
    let calls = 0;
    const secure = createTestClient(
      { enclaveURL: origin, apiKey: "test-key", userCacheSecret: "cache-secret" },
      {
        fetchDocument: async () => {
          calls += 1;
          return new Uint8Array();
        },
        verify: () => evidence(),
      },
    );
    await expect(secure.fetch("https://example.com/v1/models")).rejects.toBeInstanceOf(OriginError);
    expect(calls).toBe(0);
  });

  it("does not install a verification reset() discarded", async () => {
    let release: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const secure = createTestClient(
      { enclaveURL: origin, apiKey: "test-key", userCacheSecret: "cache-secret" },
      {
        ca: certPem,
        fetchDocument: async (url, agent) => {
          await gate;
          return fetchThrough(url, agent);
        },
        verify: () => evidence(),
      },
    );
    const pending = secure.ready();
    secure.reset();
    release();
    await expect(pending).rejects.toBeInstanceOf(SessionClosedError);
    expect(() => secure.getVerificationDocument()).toThrow();
  });

  it("rejects a release other than the pinned tag", async () => {
    const secure = createTestClient(
      { enclaveURL: origin, apiKey: "test-key", configRepo: "aptos-labs/confidential-inference-router@v0.0.1", userCacheSecret: "cache-secret" },
      { ca: certPem, fetchDocument: fetchThrough, verify: () => evidence("v0.0.13") },
    );
    await expect(secure.ready()).rejects.toThrow(/v0.0.13/);
  });

  it("accepts a pinned release digest and refuses any other digest", async () => {
    const pinned = "ee".repeat(32);
    const other = "ff".repeat(32);
    const accepted = createTestClient(
      { enclaveURL: origin, apiKey: "test-key", releaseDigests: pinned.toUpperCase(), userCacheSecret: "cache-secret" },
      { ca: certPem, fetchDocument: fetchThrough, verify: () => evidence() },
    );
    let digest = pinned;
    const rotating = createTestClient(
      { enclaveURL: origin, apiKey: "test-key", releaseDigests: [other, pinned], userCacheSecret: "cache-secret" },
      {
        ca: certPem,
        fetchDocument: fetchThrough,
        verify: () => ({ ...evidence(), releaseDigest: digest }),
      },
    );
    try {
      await accepted.ready();
      expect(accepted.getVerificationDocument().releaseDigest).toBe(pinned);
      await rotating.ready();
      digest = "ab".repeat(32);
      rotating.reset();
      await expect(rotating.ready()).rejects.toEqual(expect.objectContaining({ releaseDigest: digest }));
      await expect(rotating.ready()).rejects.toBeInstanceOf(ReleaseNotPinnedError);
    } finally {
      accepted.reset();
      rotating.reset();
    }
  });

  it("rejects a release digest that is empty or not 64 hexadecimal characters", () => {
    const options = { enclaveURL: origin, apiKey: "test-key", userCacheSecret: "cache-secret" };
    expect(() => createTestClient({ ...options, releaseDigests: [] }, { verify: () => evidence() })).toThrow(OriginError);
    expect(() => createTestClient({ ...options, releaseDigests: "ee" }, { verify: () => evidence() })).toThrow(OriginError);
    expect(() => createTestClient({ ...options, releaseDigests: `${"ee".repeat(32)}zz` }, { verify: () => evidence() })).toThrow(OriginError);
  });
});

import { createHash, generateKeyPairSync } from "node:crypto";
import { once } from "node:events";
import { request } from "node:http";
import { createServer } from "node:https";
import type { AddressInfo } from "node:net";

import { expect, it, vi } from "vitest";

import { createTestClient } from "../../sdk/src/secure-client.js";
import { selfSigned } from "../../sdk/test/certificate.js";
import { createProxy } from "../src/server.js";

const keys = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const key = keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const cert = selfSigned(key);
const evidence = {
  tlsPublicKey: createHash("sha256").update(keys.publicKey.export({ type: "spki", format: "der" })).digest("hex"),
  hpkePublicKey: "ab".repeat(32),
  mrtd: "cd".repeat(48),
  rtmrs: ["11".repeat(48), "22".repeat(48), "33".repeat(48), "00".repeat(48)] as [string, string, string, string],
  hardware: "small_0d_v011@example",
  releaseDigest: "ee".repeat(32),
  releaseTag: "v0.0.13",
  codeMeasurement: { type: "code", registers: ["aa"] },
  tcbStatus: "UpToDate" as const,
  collateralExpiresAt: Math.floor(Date.now() / 1000) + 3600,
};

it.each([true, false])("stops the request of the SDK client when the caller leaves (stream: %s)", async (stream) => {
  let left = false;
  let arrived = false;
  const router = createServer({ key, cert }, (req, res) => {
    if (req.method === "GET") return res.end("{}");
    // Generates until the caller leaves.
    arrived = true;
    res.on("close", () => (left = true));
    if (stream) res.writeHead(200, { "content-type": "text/event-stream" }).write(": working\n\n");
  }).listen(0, "127.0.0.1");
  await once(router, "listening");
  const enclaveURL = `https://127.0.0.1:${(router.address() as AddressInfo).port}`;
  const client = createTestClient({ enclaveURL, userCacheSecret: "cache-secret" }, { ca: cert, verify: () => evidence });
  const proxy = createProxy({ upstream: client }).listen(0, "127.0.0.1");
  try {
    await once(proxy, "listening");
    const { port } = proxy.address() as AddressInfo;
    const headers = { authorization: "Bearer router-key" };
    const call = request({ host: "127.0.0.1", port, method: "POST", path: "/v1/messages", headers });
    call.on("error", () => undefined);
    call.end(JSON.stringify({ model: "glm-5.3", max_tokens: 100, messages: [{ role: "user", content: "Hello" }], stream }));
    await vi.waitFor(() => expect(arrived).toBe(true));
    expect(left).toBe(false);
    call.destroy();
    await vi.waitFor(() => expect(left).toBe(true));
  } finally {
    client.reset();
    for (const server of [proxy, router]) server.close().closeAllConnections();
  }
});

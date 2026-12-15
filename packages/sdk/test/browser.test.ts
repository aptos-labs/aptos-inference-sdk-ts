import { generateKeyPairSync } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:https";
import { fileURLToPath } from "node:url";

import { Agent, buildConnector, fetch as undiciFetch } from "undici";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { attest, ChannelError } from "../src/browser.js";
import { sealRequest, sealResponse } from "../src/ehbp.js";
import { selfSigned } from "./certificate.js";
import { bundle, input } from "./portable/fixture.js";

type Route = (request: IncomingMessage, body: Buffer, response: ServerResponse) => void;

const tls = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const tlsKey = tls.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const tlsCert = selfSigned(tlsKey);
const agent = new Agent({ connect: { ca: tlsCert } });
const ephemeral = new Uint8Array(32).fill(5);
const prompt = Buffer.from('{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}]}');
const sealed = sealRequest(input.publicKey, prompt, ephemeral);
const responseNonce = Buffer.alloc(32, 9);
const reply = sealResponse(sealed.responseSecret, sealed.encapsulatedKey, responseNonce, [Buffer.from("hello "), Buffer.from("browser")]);
const firstFrame = reply.subarray(0, 4 + "hello ".length + 16);
const encrypted = { "content-type": "text/event-stream", "ehbp-response-nonce": responseNonce.toString("hex") };

let server: Server;
let origin = "";
const routes = new Map<string, Route>();

async function attested() {
  const check = await attest({ origin, policy: input.policy, signal: new AbortController().signal });
  if (!check.ok) throw new Error(check.error.message);
  return check;
}

beforeAll(async () => {
  server = createServer({ key: tlsKey, cert: tlsCert }, (request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      const route = routes.get(request.url!.split("?")[0]!);
      if (route === undefined) response.writeHead(404).end();
      else route(request, Buffer.concat(chunks), response);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("no port");
  origin = `https://127.0.0.1:${address.port}`;
});

afterAll(async () => {
  server.closeAllConnections();
  await new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
});

beforeEach(() => {
  routes.clear();
  routes.set("/.well-known/tinfoil-attestation", (_request, _body, response) => response.writeHead(200).end(input.document));
  routes.set("/.well-known/hpke-keys", (_request, _body, response) => response.writeHead(200).end(input.keyConfig));
  vi.stubGlobal("fetch", (url: string, init: Parameters<typeof undiciFetch>[1]) => undiciFetch(url, { ...init, dispatcher: agent }));
  const draws = [input.nonce];
  const random = crypto.getRandomValues.bind(crypto);
  vi.stubGlobal("crypto", {
    getRandomValues: (array: Uint8Array) => {
      if (array.length !== 32) return random(array);
      array.set(draws.shift() ?? ephemeral);
      return array;
    },
  });
  vi.spyOn(Date, "now").mockReturnValue(input.time);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("browser entry", () => {
  it("bundles for browsers with no Node built-in, undici or Buffer", async () => {
    const alias = { "@aptos-labs/inference-verifier": fileURLToPath(new URL("../../verifier/src/index.ts", import.meta.url)) };
    const code = await bundle(new URL("../src/browser.ts", import.meta.url), { alias, platform: "browser", conditions: ["browser", "import"] });
    expect(code).not.toMatch(/\bundici\b|node:|\bBuffer\b|\bprocess\./);
  });

  it("attests with the page's fetch, crypto and clock, then streams the sealed reply as frames arrive", async () => {
    let received: unknown;
    const rest = Promise.withResolvers<void>();
    routes.set("/v1/chat/completions", (request, body, response) => {
      received = { authorization: request.headers.authorization, key: request.headers["ehbp-encapsulated-key"], sealed: body.equals(sealed.body) };
      response.writeHead(200, encrypted).write(firstFrame);
      void rest.promise.then(() => response.end(reply.subarray(firstFrame.length)));
    });
    const check = await attested();
    expect(check.evidence.matched).toEqual({ release: "release", entry: "hardware" });
    const response = await check.channel.request({
      path: "/v1/chat/completions",
      method: "POST",
      headers: { authorization: "Bearer page-token", "content-type": "application/json" },
      body: prompt,
      signal: new AbortController().signal,
    });
    const reader = response.body!.getReader();
    expect(Buffer.from((await reader.read()).value!).toString()).toBe("hello ");
    rest.resolve();
    expect(Buffer.from((await reader.read()).value!).toString()).toBe("browser");
    expect((await reader.read()).done).toBe(true);
    expect(received).toEqual({ authorization: "Bearer page-token", key: Buffer.from(sealed.encapsulatedKey).toString("hex"), sealed: true });
  });

  it("attests and seals through an origin that spells out the default port", async () => {
    const connect = buildConnector({ ca: tlsCert });
    const port = new URL(origin).port;
    const defaultPortAgent = new Agent({ connect: (options, callback) => connect({ ...options, port }, callback) });
    vi.stubGlobal("fetch", (url: string, init: Parameters<typeof undiciFetch>[1]) => undiciFetch(url, { ...init, dispatcher: defaultPortAgent }));
    routes.set("/v1/chat/completions", (_request, _body, response) => response.writeHead(200, encrypted).end(reply));
    const check = await attest({ origin: "https://127.0.0.1:443", policy: input.policy, signal: new AbortController().signal });
    if (!check.ok) throw new Error(`${check.error.code}: ${check.error.message}`);
    const response = await check.channel.request({ path: "/v1/chat/completions", method: "POST", headers: {}, body: prompt, signal: new AbortController().signal });
    const reader = response.body!.getReader();
    expect(Buffer.from((await reader.read()).value!).toString()).toBe("hello ");
    expect(Buffer.from((await reader.read()).value!).toString()).toBe("browser");
  });

  it("keeps a path that fetch normalizes on the attested origin", async () => {
    routes.set("/v1/models", (_request, _body, response) => response.writeHead(200, { "content-type": "application/json" }).end('{"data":[]}'));
    const check = await attested();
    const response = await check.channel.request({ path: "/v1/./models", method: "GET", headers: {}, signal: new AbortController().signal });
    expect(response.status).toBe(200);
    expect(Buffer.from((await response.body!.getReader().read()).value!).toString()).toBe('{"data":[]}');
  });

  it.each([
    ["another path", (url: string) => url.replace("/v1/models", "/v1/elsewhere")],
    ["the origin without its port", (url: string) => url.replace(/:\d+\//, "/")],
  ])("refuses a response whose final URL has %s", async (_case, finalUrl) => {
    routes.set("/v1/models", (_request, _body, response) => response.writeHead(200).end("{}"));
    const check = await attested();
    vi.stubGlobal("fetch", async (url: string, init: Parameters<typeof undiciFetch>[1]) =>
      Object.defineProperty(await undiciFetch(url, { ...init, dispatcher: agent }), "url", { value: finalUrl(url) }),
    );
    const error = await check.channel.request({ path: "/v1/models", method: "GET", headers: {}, signal: new AbortController().signal }).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ChannelError);
    expect((error as ChannelError).code).toBe("redirect");
  });

  it.each(["https://127.0.0.1:443:443", "https://Router.example:443", "http://router.example:443", "https://router.example:0443", "https://router.example:443/"])(
    "rejects the malformed origin %s",
    async (malformed) => {
      await expect(attest({ origin: malformed, policy: input.policy, signal: new AbortController().signal })).rejects.toThrow(TypeError);
    },
  );

  it("refuses a redirect and sends nothing to its target", async () => {
    const targets: string[] = [];
    routes.set("/v1/moved", (_request, _body, response) => response.writeHead(307, { location: "/v1/target" }).end());
    routes.set("/v1/target", (request, _body, response) => {
      targets.push(request.method!);
      response.writeHead(200, encrypted).end(reply);
    });
    const check = await attested();
    const error = await check.channel
      .request({ path: "/v1/moved", method: "POST", headers: {}, body: prompt, signal: new AbortController().signal })
      .catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ChannelError);
    expect((error as ChannelError).code).toBe("redirect");
    expect(targets).toEqual([]);
  });

  it("ends attest with aborted when the signal aborts the document download", async () => {
    const arrived = Promise.withResolvers<void>();
    const closed = Promise.withResolvers<void>();
    routes.set("/.well-known/tinfoil-attestation", (_request, _body, response) => {
      response.on("close", closed.resolve);
      arrived.resolve();
    });
    const controller = new AbortController();
    const pending = attest({ origin, policy: input.policy, signal: controller.signal });
    await arrived.promise;
    controller.abort();
    const check = await pending;
    expect(check.ok ? null : check.error.code).toBe("aborted");
    await closed.promise;
  });

  it("cancels an encrypted stream and its connection when the request's signal aborts", async () => {
    const closed = Promise.withResolvers<void>();
    routes.set("/v1/chat/completions", (_request, _body, response) => {
      response.on("close", closed.resolve);
      response.writeHead(200, encrypted).write(firstFrame);
    });
    const check = await attested();
    const controller = new AbortController();
    const response = await check.channel.request({ path: "/v1/chat/completions", method: "POST", headers: {}, body: prompt, signal: controller.signal });
    const reader = response.body!.getReader();
    expect(Buffer.from((await reader.read()).value!).toString()).toBe("hello ");
    controller.abort();
    await expect(reader.read()).rejects.toMatchObject({ name: "AbortError" });
    await closed.promise;
  });
});

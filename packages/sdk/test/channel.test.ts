import { generateKeyPairSync, randomBytes } from "node:crypto";

import type { PinnedRouterEvidence } from "@aptos-labs/inference-verifier";
import { describe, expect, it } from "vitest";

import { openChannel } from "../src/channel.js";
import { acceptRequest, sealResponse } from "../src/ehbp.js";
import { ChannelError, type ByteRequest, type ChannelRequest, type RequestAttempt } from "../src/react-native.js";
import { fakeFetch, readBody, respond, split, type FakeResponse, type Handler } from "./byte-fetch.js";

const pair = generateKeyPairSync("x25519");
const publicKey = new Uint8Array(pair.publicKey.export({ type: "spki", format: "der" }).subarray(-32));
const secretKey = new Uint8Array(pair.privateKey.export({ type: "pkcs8", format: "der" }).subarray(-32));
const origin = "https://router.example";
const chat = `${origin}/v1/chat/completions`;
const prompt = new TextEncoder().encode('{"model":"m","messages":[]}');

function encrypted(status: number, frames: Uint8Array[], alter: (body: Uint8Array) => Uint8Array[] = (body) => split(body, 1), headers: [string, string][] = []): Handler {
  return (request: ByteRequest) => {
    const encapsulatedKey = Buffer.from(request.headers["ehbp-encapsulated-key"]!, "hex");
    const accepted = acceptRequest(secretKey, encapsulatedKey, request.body!);
    expect(accepted.plaintext).toEqual(prompt);
    const nonce = randomBytes(32);
    const body = sealResponse(accepted.responseSecret, encapsulatedKey, nonce, frames);
    return respond(request.url, status, [["Ehbp-Response-Nonce", nonce.toString("hex")], ["content-length", String(body.length)], ...headers], alter(body));
  };
}

function channel(handler: Handler, clock = () => 1_000) {
  const fetch = fakeFetch(handler);
  const draws: number[] = [];
  const opened = openChannel({
    origin,
    evidence: {} as PinnedRouterEvidence,
    expiresAt: 2_000,
    publicKey,
    fetch,
    randomBytes: (n) => {
      draws.push(n);
      return new Uint8Array(randomBytes(n));
    },
    now: clock,
  });
  return { opened, fetch, draws };
}

function post(extra: Partial<ChannelRequest> = {}): ChannelRequest {
  return { path: "/v1/chat/completions", method: "POST", headers: { authorization: "Bearer k" }, body: prompt, signal: new AbortController().signal, ...extra };
}

async function failure(promise: Promise<unknown>): Promise<ChannelError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(ChannelError);
    return error as ChannelError;
  }
  throw new Error("expected a ChannelError");
}

const text = (value: string) => new TextEncoder().encode(value);

describe("channel.request", () => {
  it("seals the body once and decrypts a response read one byte at a time", async () => {
    const { opened, fetch, draws } = channel(encrypted(200, [text("data: one\n\n"), text("data: two\n\n")], undefined, [["retry-after", "3"]]));
    const response = await opened.request(post());
    expect(response.status).toBe(200);
    expect(response.headers).toContainEqual(["retry-after", "3"]);
    expect(response.headers.some(([name]) => name === "content-length")).toBe(false);
    expect(new TextDecoder().decode(await readBody(response))).toBe("data: one\n\ndata: two\n\n");
    expect(draws).toEqual([32]);
    expect(fetch.requests[0]!.headers).toMatchObject({ authorization: "Bearer k" });
  });

  it("decrypts an encrypted error status", async () => {
    const { opened } = channel(encrypted(429, [text('{"error":"slow down"}')]));
    const response = await opened.request(post());
    expect(response.status).toBe(429);
    expect(new TextDecoder().decode(await readBody(response))).toBe('{"error":"slow down"}');
  });

  it("passes a bodyless request and its plaintext answer through unchanged", async () => {
    const answer = respond(`${origin}/v1/models`, 401, [["content-type", "application/json"]], [text('{"error":"bad key"}')]);
    const { opened, draws } = channel(() => answer);
    const response = await opened.request({ path: "/v1/models", method: "GET", headers: {}, signal: new AbortController().signal });
    expect(response).toBe(answer);
    expect(draws).toEqual([]);
  });

  it("reports the EHBP key-config problem, and only that one, as key-config", async () => {
    const problem = respond(chat, 422, [["Content-Type", "application/problem+json; charset=utf-8"]], [text('{"type":"urn:ietf:params:ehbp:error:key-config","title":"stale"}')]);
    const keyConfig = await failure(channel(() => problem).opened.request(post()));
    expect(keyConfig.code).toBe("key-config");
    expect(problem.settled()).toBe(true);

    const validation = respond(chat, 422, [["content-type", "application/problem+json"]], [text('{"type":"about:blank"}')]);
    expect(await failure(channel(() => validation).opened.request(post()))).toMatchObject({ code: "unencrypted", status: 422 });
    const json = respond(chat, 422, [["content-type", "application/json"]], [text('{"type":"urn:ietf:params:ehbp:error:key-config"}')]);
    expect(await failure(channel(() => json).opened.request(post()))).toMatchObject({ code: "unencrypted", status: 422 });
  });

  it("refuses an unrelated plaintext 422 from a real ReadableStream body", async () => {
    for (const type of ["application/json", "application/problem+json"]) {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(text('{"type":"about:blank","detail":"bad field"}'));
          controller.close();
        },
      });
      const answer = { status: 422, headers: [["content-type", type]] as [string, string][], url: chat, body: stream };
      expect(await failure(channel(() => answer).opened.request(post()))).toMatchObject({ code: "unencrypted", status: 422 });
    }
  });

  it("refuses plaintext answers to a sealed request", async () => {
    for (const status of [200, 401, 502]) {
      const answer = respond(chat, status, [], [text("plaintext")]);
      expect(await failure(channel(() => answer).opened.request(post()))).toMatchObject({ code: "unencrypted", status });
      expect(answer.settled()).toBe(true);
    }
  });

  it("refuses redirects", async () => {
    expect(await failure(channel(() => respond(chat, 307, [["location", "https://evil.example/"]], null)).opened.request(post()))).toMatchObject({ code: "redirect" });
    expect(await failure(channel(() => respond("https://evil.example/v1", 200, [], [text("x")])).opened.request(post()))).toMatchObject({ code: "redirect" });
  });

  it("sends nothing and reports no attempt for a path off the origin, an EHBP header or an expired channel", async () => {
    const cases: [ChannelRequest, string, () => number][] = [
      [post({ path: "https://evil.example/v1" }), "cross-origin", () => 1_000],
      [post({ path: "//evil.example/v1" }), "cross-origin", () => 1_000],
      [post({ path: "v1/chat/completions" }), "cross-origin", () => 1_000],
      [post({ headers: { "Ehbp-Encapsulated-Key": "00" } }), "invalid-input", () => 1_000],
      [post(), "expired", () => 2_000],
    ];
    for (const [request, code, clock] of cases) {
      const { opened, fetch } = channel(encrypted(200, [text("x")]), clock);
      const attempts: RequestAttempt[] = [];
      expect(await failure(opened.request({ ...request, onAttempt: (attempt) => attempts.push(attempt) }))).toMatchObject({ code });
      expect(fetch.requests).toEqual([]);
      expect(attempts).toEqual([]);
    }
  });

  it("reports a bodyless response with its status and Tinfoil-Enclave host only, redirects included", async () => {
    const models = `${origin}/v1/models`;
    const answer = respond(models, 401, [["set-cookie", "s=1"], ["TINFOIL-ENCLAVE", "enclave-1.router.test"]], [text('{"error":"bad key"}')]);
    const { opened, fetch } = channel(() => answer);
    const signal = new AbortController().signal;
    const attempts: RequestAttempt[] = [];
    const get: ChannelRequest = { path: "/v1/models", method: "GET", headers: { authorization: "Bearer k" }, signal, onAttempt: (attempt) => attempts.push(attempt) };
    expect(await opened.request(get)).toBe(answer);
    expect(attempts).toStrictEqual([{ kind: "response", status: 401, backendHost: "enclave-1.router.test" }]);
    expect(fetch.requests[0]!.signal).toBe(signal);

    attempts.length = 0;
    const redirect = respond(models, 302, [["location", "https://evil.example/"]], null);
    expect(await failure(channel(() => redirect).opened.request(get))).toMatchObject({ code: "redirect", status: 302 });
    expect(attempts).toStrictEqual([{ kind: "response", status: 302, backendHost: null }]);
  });

  it("reports a sealed response once, even when the redirect, nonce or frame checks then fail", async () => {
    const enclave: [string, string] = ["Tinfoil-Enclave", "enclave-2.router.test"];
    const garbage = (body: Uint8Array) => [Uint8Array.from([0, 0, 0, 17, ...new Uint8Array(17)]), body];
    const cases: [Handler, string | undefined, RequestAttempt][] = [
      [encrypted(200, [text("ok")], undefined, [enclave]), undefined, { kind: "response", status: 200, backendHost: "enclave-2.router.test" }],
      [() => respond(chat, 307, [["location", "https://evil.example/"]], null), "redirect", { kind: "response", status: 307, backendHost: null }],
      [() => respond(chat, 502, [enclave], [text("bad gateway")]), "unencrypted", { kind: "response", status: 502, backendHost: "enclave-2.router.test" }],
      [encrypted(200, [text("x")], garbage, [enclave]), "authentication", { kind: "response", status: 200, backendHost: "enclave-2.router.test" }],
    ];
    for (const [handler, code, expected] of cases) {
      const attempts: RequestAttempt[] = [];
      const sent = channel(handler).opened.request(post({ onAttempt: (attempt) => attempts.push(attempt) }));
      if (code === undefined) expect(new TextDecoder().decode(await readBody(await sent))).toBe("ok");
      else expect(await failure(sent)).toMatchObject({ code });
      expect(attempts).toStrictEqual([expected]);
    }
  });

  it("reports a sealed response before its first frame arrives", async () => {
    let end!: (next: { done: boolean }) => void;
    const stalled = new Promise<{ done: boolean }>((resolve) => (end = resolve));
    const handler: Handler = (request) => {
      const sealed = encrypted(200, [text("x")], undefined, [["tinfoil-enclave", "enclave-3.router.test"]])(request);
      return { ...sealed, body: { getReader: () => ({ read: () => stalled, cancel: async () => undefined }) } };
    };
    let onAttempt!: (attempt: RequestAttempt) => void;
    const reported = new Promise<RequestAttempt>((resolve) => (onAttempt = resolve));
    const sent = channel(handler).opened.request(post({ onAttempt }));
    expect(await reported).toStrictEqual({ kind: "response", status: 200, backendHost: "enclave-3.router.test" });
    end({ done: true });
    expect(await failure(sent)).toMatchObject({ code: "truncated", status: 200 });
  });

  it("reports a failed or aborted fetch as a network error, sends it once and rethrows its error", async () => {
    const reset = new Error("connection reset");
    const stop = new Error("stop");
    const controller = new AbortController();
    const abortable: Handler = () => new Promise((_, reject) => controller.signal.addEventListener("abort", () => reject(controller.signal.reason)));
    const failures: [Handler, AbortSignal, () => void, Error][] = [
      [() => Promise.reject(reset), new AbortController().signal, () => undefined, reset],
      [abortable, controller.signal, () => controller.abort(stop), stop],
    ];
    for (const [handler, signal, interrupt, error] of failures) {
      const { opened, fetch } = channel(handler);
      const attempts: RequestAttempt[] = [];
      const sent = opened.request(post({ signal, onAttempt: (attempt) => attempts.push(attempt) }));
      interrupt();
      await expect(sent).rejects.toBe(error);
      expect(attempts).toStrictEqual([{ kind: "network-error" }]);
      expect(fetch.requests).toHaveLength(1);
    }
  });

  it("rejects at once with the error onAttempt throws, starts cancelling the response and reports no network error", async () => {
    const thrown = new Error("observer failed");
    const attempts: RequestAttempt[] = [];
    const onAttempt = (attempt: RequestAttempt) => {
      attempts.push(attempt);
      throw thrown;
    };
    let cancels = 0;
    const handler: Handler = (request) => {
      const sealed = encrypted(200, [text("x")])(request);
      const cancel = () => {
        cancels += 1;
        return new Promise<void>(() => undefined);
      };
      return { ...sealed, body: { getReader: () => ({ read: async () => ({ done: true }), cancel }) } };
    };
    await expect(channel(handler).opened.request(post({ onAttempt }))).rejects.toBe(thrown);
    expect(attempts).toStrictEqual([{ kind: "response", status: 200, backendHost: null }]);
    expect(cancels).toBe(1);

    attempts.length = 0;
    await expect(channel(() => Promise.reject(new Error("connection reset"))).opened.request(post({ onAttempt }))).rejects.toBe(thrown);
    expect(attempts).toStrictEqual([{ kind: "network-error" }]);
  });

  it("delivers authenticated frames, then fails a tampered frame and releases nothing after it", async () => {
    const tamper = (body: Uint8Array) => {
      const copy = new Uint8Array(body);
      copy[copy.length - 1]! ^= 1;
      return [copy.subarray(0, 20), copy.subarray(20)];
    };
    const response = await channel(encrypted(200, [text("first"), text("second")], tamper)).opened.request(post());
    const reader = response.body!.getReader();
    expect(new TextDecoder().decode((await reader.read()).value)).toBe("first");
    const error = await failure(reader.read());
    expect(error).toMatchObject({ code: "authentication", status: 200 });
    await expect(reader.read()).rejects.toBe(error);
  });

  it("ends the body on cancel and drops frames already decrypted", async () => {
    const whole = (body: Uint8Array) => [body];
    const handler = encrypted(200, [text("first"), text("second"), text("third")], whole);
    let source: FakeResponse | undefined;
    const response = await channel((request) => (source = handler(request) as FakeResponse)).opened.request(post());
    const reader = response.body!.getReader();
    expect(new TextDecoder().decode((await reader.read()).value)).toBe("first");
    await reader.cancel();
    expect(await reader.read()).toEqual({ done: true });
    expect(source!.settled()).toBe(true);
  });

  it("keeps a source read failure terminal, with its original reason", async () => {
    for (const reason of [undefined, new Error("connection reset")]) {
      const handler: Handler = (request) => {
        let frames: Uint8Array[] = [];
        const sealed = encrypted(200, [text("first"), text("second")], (body) => (frames = [body.subarray(0, 25), body.subarray(25)]))(request);
        const steps: (() => Promise<{ done: boolean; value?: Uint8Array }>)[] = [
          async () => ({ done: false, value: frames[0]! }),
          async () => Promise.reject(reason),
          async () => ({ done: false, value: frames[1]! }),
        ];
        const reader = { read: () => (steps.shift() ?? (async () => ({ done: true })))(), cancel: async () => undefined };
        return { ...sealed, body: { getReader: () => reader } };
      };
      const response = await channel(handler).opened.request(post());
      const body = response.body!.getReader();
      expect(new TextDecoder().decode((await body.read()).value)).toBe("first");
      await expect(body.read()).rejects.toBe(reason);
      await expect(body.read()).rejects.toBe(reason);
    }
  });

  it("keeps the first failure when reads overlap, and releases no frame after it", async () => {
    const first = new Error("A");
    const second = new Error("B");
    const handler: Handler = (request) => {
      let frames: Uint8Array[] = [];
      const sealed = encrypted(200, [text("one"), text("two"), text("three")], (body) => (frames = [body.subarray(0, 23), body.subarray(23, 46), body.subarray(46)]))(request);
      const later = (settle: () => void) => new Promise<void>((resolve) => setTimeout(resolve, 5)).then(settle);
      const steps: (() => Promise<{ done: boolean; value?: Uint8Array }>)[] = [
        async () => ({ done: false, value: frames[0]! }),
        () => later(() => Promise.reject(first)).then(() => ({ done: true })),
        () => later(() => undefined).then(() => later(() => Promise.reject(second))).then(() => ({ done: true })),
        async () => ({ done: false, value: frames[1]! }),
      ];
      const reader = { read: () => steps.shift()!(), cancel: async () => undefined };
      return { ...sealed, body: { getReader: () => reader } };
    };
    const response = await channel(handler).opened.request(post());
    const body = response.body!.getReader();
    expect(new TextDecoder().decode((await body.read()).value)).toBe("one");
    const overlapping = [body.read(), body.read()];
    await expect(overlapping[0]).rejects.toBe(first);
    await expect(overlapping[1]).rejects.toBe(first);
    await expect(body.read()).rejects.toBe(first);
  });

  it("fails a body that ends inside a frame as truncated", async () => {
    const cut = (body: Uint8Array) => [body.subarray(0, body.length - 1)];
    const response = await channel(encrypted(200, [text("first"), text("second")], cut)).opened.request(post());
    const reader = response.body!.getReader();
    expect(new TextDecoder().decode((await reader.read()).value)).toBe("first");
    const error = await failure(reader.read());
    expect(error).toMatchObject({ code: "truncated", status: 200 });
    await expect(reader.read()).rejects.toBe(error);
  });

  it("does not expose an encrypted response before a frame authenticates", async () => {
    expect(await failure(channel(encrypted(200, [], () => [])).opened.request(post()))).toMatchObject({ code: "truncated", status: 200 });
    const garbage = (body: Uint8Array) => [Uint8Array.from([0, 0, 0, 17, ...new Uint8Array(17)]), body];
    expect(await failure(channel(encrypted(200, [text("x")], garbage)).opened.request(post()))).toMatchObject({ code: "authentication", status: 200 });
    expect(await failure(channel(encrypted(502, [text("x")], garbage)).opened.request(post()))).toMatchObject({ code: "authentication", status: 502 });
    const oversized = () => [Uint8Array.of(0x7f, 0xff, 0xff, 0xff)];
    expect(await failure(channel(encrypted(200, [text("x")], oversized)).opened.request(post()))).toMatchObject({ code: "malformed", status: 200 });
  });

  it("rejects a malformed or repeated response nonce", async () => {
    const malformed = respond(chat, 200, [["ehbp-response-nonce", "zz".repeat(32)]], [text("x")]);
    expect(await failure(channel(() => malformed).opened.request(post()))).toMatchObject({ code: "malformed" });
    const nonce = "00".repeat(32);
    const repeated = respond(chat, 200, [["ehbp-response-nonce", nonce], ["Ehbp-Response-Nonce", nonce]], [text("x")]);
    expect(await failure(channel(() => repeated).opened.request(post()))).toMatchObject({ code: "malformed" });
  });

  it("propagates a fetch failure unwrapped", async () => {
    const reason = new Error("aborted by caller");
    await expect(channel(() => Promise.reject(reason)).opened.request(post())).rejects.toBe(reason);
  });
});

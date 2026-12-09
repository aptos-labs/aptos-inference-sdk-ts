import { once } from "node:events";
import { request, type IncomingHttpHeaders, type Server } from "node:http";
import type { AddressInfo } from "node:net";

import OpenAI from "openai";
import { accumulateResponse } from "openai/lib/responses/ResponseAccumulator";
import type { Response as ResponsesReply, Tool } from "openai/resources/responses/responses";
import { afterEach, describe, expect, it } from "vitest";

import { createProxy, type ProxyOptions } from "../src/server.js";
import { UsageTally } from "../src/usage.js";

interface Call {
  url: string;
  method: string | undefined;
  headers: Record<string, string>;
  body: unknown;
  signal: AbortSignal | undefined;
}

interface Reply {
  status: number;
  headers: IncomingHttpHeaders;
  text: string;
}

const BASE = "https://router.example/v1";
const USAGE = { prompt_tokens: 100, completion_tokens: 7, prompt_tokens_details: { cached_tokens: 60 }, completion_tokens_details: { reasoning_tokens: 3 } };
const servers: Server[] = [];

afterEach(() => {
  for (const server of servers.splice(0)) {
    server.close();
    server.closeAllConnections();
  }
});

/** Starts a proxy in front of a fake router. `calls` records what reached the router. */
async function start(respond: (call: Call) => Response | Promise<Response>, options: Partial<ProxyOptions> = {}) {
  const calls: Call[] = [];
  const upstream = {
    baseURL: BASE,
    fetch: async (url: string, init: RequestInit): Promise<Response> => {
      const body = typeof init.body === "string" ? (JSON.parse(init.body) as unknown) : undefined;
      const call: Call = { url, method: init.method, headers: init.headers as Record<string, string>, body, signal: init.signal ?? undefined };
      calls.push(call);
      return respond(call);
    },
  };
  const server = createProxy({ upstream, ...options });
  servers.push(server);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address() as AddressInfo;
  const call = (method: string, path: string, body?: unknown, headers: Record<string, string> = { authorization: "Bearer router-key" }): Promise<Reply> =>
    new Promise((resolve, reject) => {
      const req = request({ host: "127.0.0.1", port, method, path, headers }, (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, text: Buffer.concat(chunks).toString("utf8") }));
      });
      req.on("error", reject);
      req.end(body === undefined ? undefined : JSON.stringify(body));
    });
  return { calls, call, port };
}

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
}

function completion(message: Record<string, unknown>, finish = "stop"): Response {
  return json({ id: "chatcmpl-1", choices: [{ index: 0, message: { role: "assistant", ...message }, finish_reason: finish }], usage: USAGE });
}

/** A chat-completions stream. `done: false` ends it with no finish reason and no [DONE]. */
function stream(deltas: Record<string, unknown>[], { done = true, delayMs = 0, last = {} as Record<string, unknown> } = {}): Response {
  const encoder = new TextEncoder();
  const chunks: unknown[] = deltas.map((delta) => ({ choices: [{ index: 0, delta: { p: "abc", ...delta }, finish_reason: null }], usage: null }));
  if (done) {
    chunks.push({ choices: [{ index: 0, delta: { p: "abc" }, finish_reason: "stop", ...last }], usage: null });
    chunks.push({ choices: [], usage: USAGE });
  }
  const body = new ReadableStream<Uint8Array>({
    async start(controller) {
      if (delayMs > 0) await new Promise((resolve) => setTimeout(resolve, delayMs));
      for (const chunk of chunks) controller.enqueue(encoder.encode(`data: ${JSON.stringify(chunk)}\n\n`));
      if (done) controller.enqueue(encoder.encode("data: [DONE]\n\n"));
      controller.close();
    },
  });
  return new Response(body, { status: 200, headers: { "content-type": "text/event-stream" } });
}

function events(text: string): { event: string; data: Record<string, unknown> }[] {
  return text
    .split("\n\n")
    .filter((block) => block.trim() !== "")
    .map((block) => {
      const lines = block.split("\n");
      const event = lines.find((line) => line.startsWith("event: "))?.slice(7) ?? "";
      const data = lines.find((line) => line.startsWith("data: "))?.slice(6) ?? "{}";
      return { event, data: JSON.parse(data) as Record<string, unknown> };
    });
}

const HELLO = { model: "glm-5.3", max_tokens: 100, messages: [{ role: "user", content: "Hello" }] };

describe("local access", () => {
  it("refuses a request for another host name", async () => {
    const { call, calls } = await start(() => json({}));
    const reply = await call("POST", "/v1/messages", HELLO, { authorization: "Bearer router-key", host: "attacker.example" });
    expect(reply.status).toBe(403);
    expect(calls).toHaveLength(0);
  });

  it("refuses a request from a web page", async () => {
    const usage = new UsageTally();
    const { call, calls } = await start(() => json({}), { usage });
    const reply = await call("POST", "/v1/chat/completions", HELLO, { authorization: "Bearer router-key", origin: "https://attacker.example" });
    expect(reply.status).toBe(403);
    expect(JSON.parse(reply.text)).toMatchObject({ error: { type: "invalid_request_error" } });
    expect(calls).toHaveLength(0);
    // The request did not come from the tool, so it is not one of the tool's failures.
    expect(usage.failed).toBe(0);
  });

  it("answers a request target that is not a URL and keeps running", async () => {
    const usage = new UsageTally();
    const { call, calls } = await start(() => json({}), { usage });
    expect((await call("GET", "//", undefined, { host: "attacker.example", origin: "https://attacker.example" })).status).toBe(403);
    expect((await call("GET", "//", undefined, {})).status).toBe(400);
    expect((await call("GET", "/health", undefined, {})).status).toBe(200);
    expect(calls).toHaveLength(0);
    // Neither request came from the tool.
    expect([usage.failed, usage.refused]).toEqual([0, 0]);
  });

  it("answers the health probes without a credential", async () => {
    const { call, calls } = await start(() => json({}));
    expect((await call("HEAD", "/api/hello", undefined, {})).status).toBe(200);
    expect((await call("GET", "/health", undefined, {})).status).toBe(200);
    expect(calls).toHaveLength(0);
  });
});

describe("credentials", () => {
  it("refuses a request with no credential and does not call the router", async () => {
    const { call, calls } = await start(() => json({}));
    const reply = await call("POST", "/v1/messages", HELLO, {});
    expect(reply.status).toBe(401);
    expect(JSON.parse(reply.text)).toMatchObject({ type: "error", error: { type: "authentication_error" } });
    expect(calls).toHaveLength(0);
  });

  it("sends on the credential of the request", async () => {
    const { call, calls } = await start(() => completion({ content: "Hi" }));
    await call("POST", "/v1/messages", HELLO, { authorization: "Bearer router-key" });
    await call("POST", "/v1/messages", HELLO, { "x-api-key": "other-key" });
    expect(calls.map((entry) => entry.headers.authorization)).toEqual(["Bearer router-key", "Bearer other-key"]);
  });

  it("accepts only the session token and sends the API key in its place", async () => {
    const session = { token: "local-token", apiKey: "router-key" };
    const usage = new UsageTally();
    const { call, calls } = await start(() => completion({ content: "Hi" }), { session, usage });
    expect((await call("POST", "/v1/messages", HELLO, { authorization: "Bearer router-key" })).status).toBe(401);
    expect((await call("GET", "/v1/models", undefined, { "x-api-key": "guess" })).status).toBe(401);
    expect(calls).toHaveLength(0);
    expect(usage.refused).toBe(2);
    expect((await call("POST", "/v1/messages", HELLO, { authorization: "Bearer local-token" })).status).toBe(200);
    expect(calls).toHaveLength(1);
    expect([usage.refused, usage.requests]).toEqual([2, 1]);
    // A refusal is not a failure of the router.
    expect(usage.failed).toBe(0);
    expect(calls[0]?.headers.authorization).toBe("Bearer router-key");
    expect(JSON.stringify(calls[0])).not.toContain("local-token");
  });
});

describe("POST /v1/messages", () => {
  it.each([false, true])("honors omitted thinking when stream is %s", async (streaming) => {
    const { call } = await start(() => streaming
      ? stream([{ reasoning: "Hidden reasoning." }, { reasoning: "More hidden reasoning." }, { content: "Answer." }])
      : completion({ reasoning: "Hidden reasoning.", content: "Answer." }));
    const reply = await call("POST", "/v1/messages", { ...HELLO, stream: streaming, thinking: { type: "adaptive", display: "omitted" } });
    expect(reply.status).toBe(200);
    expect(reply.text).not.toContain("reasoning.");
    if (streaming) {
      const deltas = events(reply.text).filter(({ event }) => event === "content_block_delta");
      expect(deltas.map(({ data }) => data.delta)).toEqual([
        { type: "thinking_delta", thinking: "" },
        { type: "signature_delta", signature: "" },
        { type: "text_delta", text: "Answer." },
      ]);
    } else {
      expect(JSON.parse(reply.text).content).toEqual([{ type: "thinking", thinking: "", signature: "" }, { type: "text", text: "Answer." }]);
    }
  });
  it("translates a request and its reply", async () => {
    const usage = new UsageTally();
    const { call, calls } = await start(() => completion({ content: "Hi", reasoning: "Greet." }), { usage });
    const reply = await call("POST", "/v1/messages?beta=true", { ...HELLO, system: "Be terse.", metadata: { user_id: "device" } });
    expect(reply.status).toBe(200);
    expect(calls[0]).toMatchObject({
      url: `${BASE}/chat/completions`,
      method: "POST",
      body: {
        model: "glm-5.3",
        max_tokens: 100,
        messages: [
          { role: "system", content: "Be terse." },
          { role: "user", content: "Hello" },
        ],
      },
    });
    // Only the credential and the content type go to the router: no client identifiers.
    expect(Object.keys(calls[0]?.headers ?? {}).sort()).toEqual(["authorization", "content-type"]);
    expect(JSON.stringify(calls[0]?.body)).not.toContain("device");
    expect(JSON.parse(reply.text)).toMatchObject({
      type: "message",
      model: "glm-5.3",
      content: [
        { type: "thinking", thinking: "Greet." },
        { type: "text", text: "Hi" },
      ],
      stop_reason: "end_turn",
      usage: { input_tokens: 40, cache_read_input_tokens: 60, output_tokens: 7 },
    });
    expect(usage.requests).toBe(1);
    expect(usage.summary()).toEqual(["glm-5.3: 1 requests, 100 input tokens (60 cached), 7 output tokens"]);
  });

  it("sends a Claude model name to the default model and drops a window suffix", async () => {
    const { call, calls } = await start(() => completion({ content: "Hi" }), { defaultModel: "glm-5.3" });
    const background = await call("POST", "/v1/messages", { ...HELLO, model: "claude-haiku-5-5" });
    await call("POST", "/v1/messages", { ...HELLO, model: "other-model[1m]" });
    expect(calls.map((entry) => (entry.body as { model: string }).model)).toEqual(["glm-5.3", "other-model"]);
    // The reply names the model the tool asked for.
    expect(JSON.parse(background.text)).toMatchObject({ model: "claude-haiku-5-5" });
  });

  it("translates a stream", async () => {
    const usage = new UsageTally();
    const { call, calls } = await start(() => stream([{ role: "assistant", content: "" }, { reasoning: "Greet." }, { content: "Hi" }]), { usage });
    const reply = await call("POST", "/v1/messages", { ...HELLO, stream: true });
    expect(reply.status).toBe(200);
    expect(reply.headers["content-type"]).toContain("text/event-stream");
    expect(calls[0]?.body).toMatchObject({ stream: true, stream_options: { include_usage: true } });
    const seen = events(reply.text);
    expect(seen.map((entry) => entry.event)).toEqual([
      "message_start",
      "content_block_start",
      "content_block_delta",
      "content_block_stop",
      "content_block_start",
      "content_block_delta",
      "content_block_stop",
      "message_delta",
      "message_stop",
    ]);
    expect(seen.at(-2)?.data).toMatchObject({ delta: { stop_reason: "end_turn" }, usage: { input_tokens: 40, cache_read_input_tokens: 60, output_tokens: 7 } });
    expect(usage.requests).toBe(1);
  });

  it("reports the stop sequence that ended a reply", async () => {
    const ended = { finish_reason: "stop", stop_reason: "END" };
    const reply = { choices: [{ index: 0, message: { role: "assistant", content: "Hi" }, ...ended }], usage: USAGE };
    const { call } = await start((entry) => ((entry.body as { stream?: boolean }).stream ? stream([{ content: "Hi" }], { last: ended }) : json(reply)));
    const expected = { stop_reason: "stop_sequence", stop_sequence: "END" };
    const request = { ...HELLO, stop_sequences: ["STOP", "END"] };
    expect(JSON.parse((await call("POST", "/v1/messages", request)).text)).toMatchObject(expected);
    const seen = events((await call("POST", "/v1/messages", { ...request, stream: true })).text);
    expect(seen.at(-2)?.data).toMatchObject({ type: "message_delta", delta: expected });
  });

  it("reports a stream that the router cut", async () => {
    const usage = new UsageTally();
    const { call } = await start(() => stream([{ content: "Hi" }], { done: false }), { usage });
    const seen = events((await call("POST", "/v1/messages", { ...HELLO, stream: true })).text);
    expect(seen.at(-1)).toMatchObject({ event: "error", data: { type: "error", error: { type: "api_error" } } });
    expect(seen.map((entry) => entry.event)).not.toContain("message_stop");
    // A failed stream is a failure, not a request in the token counts.
    expect([usage.requests, usage.failed]).toEqual([0, 1]);
    expect(usage.lastFailure).toBe("stream: the router closed the stream before the reply was complete");
  });

  it("sends pings while the router is silent", async () => {
    const { call } = await start(() => stream([{ content: "Hi" }], { delayMs: 150 }), { pingMs: 20 });
    const seen = events((await call("POST", "/v1/messages", { ...HELLO, stream: true })).text);
    expect(seen.filter((entry) => entry.event === "ping").length).toBeGreaterThan(0);
    expect(seen.at(-1)?.event).toBe("message_stop");
  });

  it("relays a router error in the Anthropic format", async () => {
    const usage = new UsageTally();
    const error = { message: "Too many requests.", type: "rate_limit_error", code: "rate_limit_exceeded" };
    const { call } = await start(() => json({ error }, 429, { "retry-after": "7" }), { usage });
    const reply = await call("POST", "/v1/messages", HELLO);
    expect(reply.status).toBe(429);
    expect([usage.requests, usage.failed]).toEqual([0, 1]);
    expect(usage.lastFailure).toBe("429: the router answered POST /v1/messages with an error (rate_limit_exceeded)");
    expect(reply.headers["retry-after"]).toBe("7");
    expect(JSON.parse(reply.text)).toEqual({ type: "error", error: { type: "rate_limit_error", message: "Too many requests." } });
  });

  it("keeps the router's text out of the usage tally", async () => {
    // A model server quotes the request in some of its errors.
    const text = "the input 'my private prompt' is not valid";
    const error = `the router answered POST /v1/messages with an error`;
    const cases: [Response, string][] = [
      [json({ error: { message: text, type: "invalid_request_error", code: null } }, 400), `400: ${error} (invalid_request_error)`],
      [json({ error: { message: text, type: text, code: text } }, 400), `400: ${error}`],
      [new Response(text, { status: 500 }), `500: ${error}`],
      [new Response(text, { status: 200 }), "502: the router sent a reply that is not JSON"],
      [new Response(`data: ${JSON.stringify({ error: { message: text, code: "upstream_error" } })}\n\n`), "stream: the router reported an error (upstream_error)"],
      [new Response(`data: ${text}\n\n`), "stream: the router sent a stream chunk that is not JSON"],
    ];
    for (const [response, failure] of cases) {
      const usage = new UsageTally();
      const { call } = await start(() => response, { usage });
      await call("POST", "/v1/messages", { ...HELLO, stream: failure.startsWith("stream") });
      expect(usage.lastFailure).toBe(failure);
    }
  });

  it("refuses a request it cannot translate and does not call the router", async () => {
    const usage = new UsageTally();
    const { call, calls } = await start(() => json({}), { usage });
    const reply = await call("POST", "/v1/messages", { ...HELLO, tools: [{ name: "Later", defer_loading: true }] });
    expect(reply.status).toBe(400);
    expect(JSON.parse(reply.text)).toMatchObject({ type: "error", error: { type: "invalid_request_error" } });
    expect((await call("POST", "/v1/messages", undefined)).status).toBe(400);
    expect(calls).toHaveLength(0);
    expect(usage.failed).toBe(2);
    expect(usage.lastFailure).toBe("400: the request body is not valid JSON");
  });

  it("reports a failed connection to the router with the name of the error", async () => {
    const usage = new UsageTally();
    const { call } = await start(() => {
      const error = new Error("certificate key is not the attested key");
      error.name = "PinMismatchError";
      throw error;
    }, { usage });
    const reply = await call("POST", "/v1/messages", HELLO);
    expect(reply.status).toBe(502);
    expect(usage.lastFailure).toContain("502: the request did not complete: PinMismatchError");
    expect(JSON.parse(reply.text)).toMatchObject({ type: "error", error: { type: "api_error", message: expect.stringContaining("PinMismatchError") as string } });
  });

  it("has no token counting route", async () => {
    const usage = new UsageTally();
    const { call, calls } = await start(() => json({}), { usage });
    const reply = await call("POST", "/v1/messages/count_tokens", HELLO);
    expect(reply.status).toBe(404);
    expect(JSON.parse(reply.text)).toMatchObject({ type: "error", error: { type: "not_found_error" } });
    expect(calls).toHaveLength(0);
    // Claude Code estimates the count itself after the 404: the request did not fail.
    expect(usage.failed).toBe(0);
  });

  it("stops the router request when the caller leaves", async () => {
    let seen: AbortSignal | undefined;
    const { port } = await start((entry) => {
      seen = entry.signal;
      return new Response(new ReadableStream<Uint8Array>({ start: () => undefined }), { status: 200, headers: { "content-type": "text/event-stream" } });
    });
    const req = request({ host: "127.0.0.1", port, method: "POST", path: "/v1/messages", headers: { authorization: "Bearer router-key" } });
    req.on("error", () => undefined);
    req.end(JSON.stringify({ ...HELLO, stream: true }));
    await once(req, "response");
    const signal = seen;
    expect(signal?.aborted).toBe(false);
    req.destroy();
    await new Promise<void>((resolve) => signal?.addEventListener("abort", () => resolve()));
    expect(signal?.aborted).toBe(true);
  });
});

describe("POST /v1/responses", () => {
  const body = { model: "glm-5.3", input: "Hello", tools: [{ type: "web_search" }, { type: "function", name: "run", parameters: { type: "object" } }] };

  it("refuses a forced hosted tool before sending the request to the router", async () => {
    const { call, calls } = await start(() => json({}));
    const reply = await call("POST", "/v1/responses", { ...body, tool_choice: { type: "web_search" } });
    expect(reply.status).toBe(400);
    expect(JSON.parse(reply.text).error.type).toBe("invalid_request_error");
    expect(calls).toEqual([]);
  });

  it("translates a request and its reply", async () => {
    const lines: string[] = [];
    const warnings: string[] = [];
    const toolCalls = [{ id: "call_1", type: "function", function: { name: "run", arguments: "{}" } }];
    const { call, calls } = await start(() => completion({ content: null, tool_calls: toolCalls }, "tool_calls"), {
      log: (line) => lines.push(line),
      warn: (line) => warnings.push(line),
    });
    const reply = await call("POST", "/v1/responses", body);
    await call("POST", "/v1/responses", body);
    expect(reply.status).toBe(200);
    expect(calls[0]?.body).toEqual({
      model: "glm-5.3",
      messages: [{ role: "user", content: "Hello" }],
      tools: [{ type: "function", function: { name: "run", parameters: { type: "object" } } }],
    });
    expect(JSON.parse(reply.text)).toMatchObject({
      object: "response",
      status: "completed",
      output: [{ type: "function_call", call_id: "call_1", name: "run", arguments: "{}" }],
      usage: { input_tokens: 100, output_tokens: 7 },
    });
    // One line names the tool type the proxy left out, however many requests carry it.
    expect(warnings).toEqual([expect.stringContaining("web_search")]);
    expect(lines).toEqual([expect.stringMatching(/^POST \/v1\/responses 200 /), expect.stringMatching(/^POST \/v1\/responses 200 /)]);
  });

  it("translates a stream", async () => {
    const { call } = await start(() => stream([{ reasoning: "Greet." }, { content: "Hi" }]));
    const seen = events((await call("POST", "/v1/responses", { ...body, stream: true })).text);
    expect(seen[0]?.event).toBe("response.created");
    expect(seen.at(-1)).toMatchObject({
      event: "response.completed",
      data: { response: { status: "completed", output: [{ type: "reasoning" }, { type: "message", content: [{ text: "Hi" }] }], usage: { total_tokens: 107 } } },
    });
  });

  it("reports a stream that the router cut", async () => {
    const usage = new UsageTally();
    const { call } = await start(() => stream([{ content: "Hi" }], { done: false }), { usage });
    const seen = events((await call("POST", "/v1/responses", { ...body, stream: true })).text);
    expect(seen.at(-1)).toMatchObject({ event: "response.failed", data: { response: { status: "failed" } } });
    expect([usage.requests, usage.failed]).toEqual([0, 1]);
  });

  it("relays a router error as the router wrote it", async () => {
    const error = { error: { message: "The model does not support structured output.", type: "invalid_request_error", param: null } };
    const { call } = await start(() => json(error, 400));
    const reply = await call("POST", "/v1/responses", body);
    expect(reply.status).toBe(400);
    expect(JSON.parse(reply.text)).toEqual(error);
  });
});

describe("OpenAI routes that need no translation", () => {
  it("forwards a chat completion as it is", async () => {
    const { call, calls } = await start(() => json({ id: "chatcmpl-1", p: "pad" }, 200));
    const chat = { model: "glm-5.3", messages: [{ role: "user", content: "Hello" }], custom_field: 1 };
    const reply = await call("POST", "/v1/chat/completions", chat, { authorization: "Bearer router-key", "user-agent": "tool/1.0", "x-session-id": "abc" });
    expect(reply.status).toBe(200);
    expect(JSON.parse(reply.text)).toEqual({ id: "chatcmpl-1", p: "pad" });
    expect(calls[0]).toMatchObject({ url: `${BASE}/chat/completions`, method: "POST", body: chat });
    expect(Object.keys(calls[0]?.headers ?? {}).sort()).toEqual(["authorization", "content-type"]);
  });

  it("forwards the model list and a router error status", async () => {
    const usage = new UsageTally();
    const { call, calls } = await start((entry) => (entry.url.endsWith("/models") ? json({ data: [{ id: "glm-5.3" }] }) : json({ error: "no" }, 503)), { usage });
    expect(JSON.parse((await call("GET", "/v1/models")).text)).toEqual({ data: [{ id: "glm-5.3" }] });
    expect(calls[0]).toMatchObject({ url: `${BASE}/models`, method: "GET" });
    expect([usage.dispatched, usage.failed]).toEqual([0, 0]);
    expect((await call("POST", "/v1/completions", { model: "m", prompt: "x" })).status).toBe(503);
    expect([usage.dispatched, usage.failed, usage.lastFailure]).toEqual([1, 1, "503: the router answered POST /v1/completions with an error"]);
  });

  it("breaks off its reply when the router's reply breaks off", async () => {
    const usage = new UsageTally();
    let breakOff = (): void => undefined;
    const { port } = await start(() => {
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode("data: {}\n\n"));
          breakOff = () => controller.error(new Error("connection reset"));
        },
      });
      return new Response(body, { status: 200, headers: { "content-type": "text/event-stream" } });
    }, { usage });
    const headers = { authorization: "Bearer router-key" };
    const reply = await fetch(`http://127.0.0.1:${port}/v1/chat/completions`, { method: "POST", headers, body: JSON.stringify(HELLO) });
    expect(reply.status).toBe(200);
    breakOff();
    // A reply with a normal end would look complete to the caller.
    await expect(reply.text()).rejects.toThrow();
    expect(usage.failed).toBe(1);
  });

  it("has no other route", async () => {
    const { call, calls } = await start(() => json({}));
    const reply = await call("POST", "/v1/embeddings", { model: "m", input: "x" });
    expect(reply.status).toBe(404);
    expect(JSON.parse(reply.text)).toMatchObject({ error: { type: "invalid_request_error" } });
    expect(calls).toHaveLength(0);
  });
});

describe("the OpenAI SDK", () => {
  const tools: Tool[] = [
    { type: "custom", name: "apply_patch" },
    { type: "function", name: "run", parameters: { type: "object" }, strict: false },
  ];
  const fragment = (index: number, args: string, start?: { id: string; name: string }) => ({
    tool_calls: [{ index, ...(start && { id: start.id }), function: { ...(start && { name: start.name }), arguments: args } }],
  });
  const deltas = [
    { reasoning: "Pl" },
    { reasoning: "an." },
    { content: "Hi" },
    fragment(0, '{"input":', { id: "call_a", name: "apply_patch" }),
    fragment(1, "{}", { id: "call_b", name: "run" }),
    fragment(0, '"*** Begin Patch"}'),
  ];
  const output = [
    { type: "reasoning", content: [{ type: "reasoning_text", text: "Plan." }] },
    { type: "message", status: "completed", content: [{ type: "output_text", text: "Hi" }] },
    { type: "custom_tool_call", call_id: "call_a", name: "apply_patch", input: "*** Begin Patch" },
    { type: "function_call", call_id: "call_b", name: "run", arguments: "{}", status: "completed" },
  ];

  it("reads a Responses stream with reasoning, text and tool calls", async () => {
    const { port } = await start(() => stream(deltas));
    const client = new OpenAI({ apiKey: "router-key", baseURL: `http://127.0.0.1:${port}/v1`, maxRetries: 0 });
    const request = { model: "glm-5.3", input: "Hello", tools };
    expect((await client.responses.stream(request).finalResponse()).output).toMatchObject(output);

    let before: ResponsesReply | undefined;
    for await (const event of await client.responses.create({ ...request, stream: true })) {
      // The final event carries the whole response: the events before it must build the same one.
      if (event.type === "response.completed") break;
      before = accumulateResponse(event, before);
    }
    expect(before?.output).toMatchObject(output);
  });

  it.each(["tool_calls", "length"])("reads parallel namespaced tools when the router finishes with %s", async (reason) => {
    const complete = reason === "tool_calls";
    const namespacedTools: Tool[] = [{
      type: "namespace", name: "editor", description: "Editing tools", tools: [
        { type: "function", name: "read", strict: true, parameters: { type: "object" } },
        { type: "custom", name: "edit" },
      ],
    }];
    const deltas = [
      fragment(0, '{"file":', { id: "call_a", name: "editor__read" }),
      fragment(1, '{"input":"change', { id: "call_b", name: "editor__edit" }),
    ];
    if (complete) deltas.push(fragment(0, '"a"}'), fragment(1, ' text"}'));
    const { port } = await start(() => stream(deltas, { last: { finish_reason: reason } }));
    const client = new OpenAI({ apiKey: "router-key", baseURL: `http://127.0.0.1:${port}/v1`, maxRetries: 0 });
    const result = client.responses.stream({ model: "m", input: "Hello", tools: namespacedTools });
    const finishedCalls = [];
    for await (const event of result) {
      if (event.type === "response.output_item.done") finishedCalls.push(event.item);
    }
    expect(finishedCalls).toHaveLength(complete ? 2 : 0);
    const final = await result.finalResponse();
    expect(final.status).toBe(complete ? "completed" : "incomplete");
    expect(final.output).toMatchObject([
      { type: "function_call", namespace: "editor", name: "read", call_id: "call_a", parsed_arguments: complete ? { file: "a" } : null },
      { type: "custom_tool_call", namespace: "editor", name: "edit", call_id: "call_b", input: complete ? "change text" : '{"input":"change' },
    ]);
  });
});

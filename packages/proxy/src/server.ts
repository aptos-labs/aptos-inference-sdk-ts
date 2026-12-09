import { createHash, timingSafeEqual } from "node:crypto";
import { once } from "node:events";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";

import {
  errorMessage,
  isObject,
  parseChunk,
  parseCompletion,
  RequestError,
  UpstreamError,
  withErrorCode,
  type ChatDelta,
  type ChatRequest,
  type ChatUsage,
  type JsonObject,
} from "./chat.js";
import { anthropicError, chatToMessage, MessageStream, messagesToChat } from "./messages.js";
import { ResponseBuilder, responsesToChat } from "./responses.js";
import { answerModelProbe, PROBE_HEADER } from "./service-probe.js";
import { formatEvent, sseData, type SseEvent } from "./sse.js";
import type { UsageTally } from "./usage.js";

/** The verified connection to the router. `SecureClient` from the SDK fits. */
export interface Upstream {
  /** The router API root, ending in `/v1`. */
  readonly baseURL: string;
  fetch(url: string, init: RequestInit): Promise<Response>;
}

export interface ProxyOptions {
  upstream: Upstream;
  /**
   * Makes the proxy hold the router API key. A request must then present `token`, and the
   * proxy sends `apiKey` to the router. Without a session, the proxy sends on the credential
   * of each request.
   */
  session?: { token: string; apiKey: string };
  /** Model for requests that name a Claude model. Claude Code names one for some background requests. */
  defaultModel?: string;
  usage?: UsageTally;
  /** Receives one content-free line per request, the HTTP status and whether the exchange failed. */
  log?: (line: string, status: number, failed: boolean) => void;
  /** Receives one line per tool type that the proxy leaves out of the requests. */
  warn?: (line: string) => void;
  /** Milliseconds of silence on a Messages stream before the proxy sends a ping. */
  pingMs?: number;
}

type Family = "anthropic" | "openai";

interface Exchange {
  req: IncomingMessage;
  res: ServerResponse;
  options: ProxyOptions;
  path: string;
  family: Family;
  authorization: string;
  signal: AbortSignal;
  warned: Set<string>;
  note: { model?: string; usage?: ChatUsage; failure?: string };
}

interface StreamTranslator {
  readonly complete: boolean;
  start(): SseEvent[];
  push(delta: ChatDelta): SseEvent[];
  finish(): SseEvent[];
  fail(message: string): SseEvent[];
}

const MAX_BODY_BYTES = 128 * 1024 * 1024;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);
const PING: SseEvent = { event: "ping", data: { type: "ping" } };

/** Creates the local HTTP server. Listen on a loopback address only. */
export function createProxy(options: ProxyOptions): Server {
  const warned = new Set<string>();
  return createServer((req, res) => {
    handle(req, res, options, warned).catch(() => res.destroy());
  });
}

async function handle(req: IncomingMessage, res: ServerResponse, options: ProxyOptions, warned: Set<string>): Promise<void> {
  const started = Date.now();
  const path = targetPath(req);
  const family: Family = path?.startsWith("/v1/messages") === true ? "anthropic" : "openai";
  const controller = new AbortController();
  res.on("close", () => {
    // The caller left: stop the router's generation.
    if (!res.writableEnded) controller.abort();
  });
  res.on("error", () => undefined);
  const note: Exchange["note"] = {};
  let authorized = false;
  try {
    guardLocal(req);
    if (path === undefined) throw new RequestError(400, "the request target is not a valid URL");
    const probe = req.method === "GET" || req.method === "HEAD";
    if (probe && (path === "/" || path === "/health" || path === "/api/hello")) {
      sendJson(res, 200, { status: "ok" });
    } else {
      const authorization = authorize(req, res, path, options);
      authorized = true;
      await route({ req, res, options, path, family, authorization, signal: controller.signal, warned, note });
    }
  } catch (error) {
    const status = error instanceof RequestError ? error.status : 502;
    if (status === 401 && options.usage !== undefined) options.usage.refused += 1;
    // Not failures of the tool's requests: a 404 answers an optional route such as count_tokens,
    // and a request that is not authorized did not come from the tool.
    else if (authorized && status !== 404 && !controller.signal.aborted) note.failure = `${status}: ${failureSummary(error)}`;
    if (controller.signal.aborted) res.end();
    // The caller has a part of the reply. A normal end would make that part look complete.
    else if (res.headersSent) res.destroy();
    else sendError(res, family, status, failureText(error));
  }
  if (note.failure !== undefined) options.usage?.fail(note.failure);
  const usage = note.usage;
  const counts = usage === undefined ? "" : ` in=${usage.promptTokens} cached=${usage.cachedTokens} out=${usage.completionTokens}`;
  const failed = res.statusCode >= 400 || note.failure !== undefined;
  const outcome = failed && res.statusCode < 400 ? " failed" : "";
  options.log?.(`${req.method} ${path ?? "(invalid target)"} ${res.statusCode} ${Date.now() - started}ms${note.model === undefined ? "" : ` model=${note.model}`}${counts}${outcome}`, res.statusCode, failed);
}

/** The path that the request asks for, or undefined when the target is not a URL. */
function targetPath(req: IncomingMessage): string | undefined {
  try {
    return new URL(req.url ?? "/", "http://localhost").pathname.replace(/\/+$/, "") || "/";
  } catch {
    return undefined;
  }
}

/** Refuses web pages and DNS rebinding: both can reach a loopback port from a browser. */
function guardLocal(req: IncomingMessage): void {
  const host = (req.headers.host ?? "").replace(/:\d+$/, "").toLowerCase();
  if (!LOOPBACK_HOSTS.has(host)) throw new RequestError(403, "this proxy answers only requests for a loopback host name");
  if (req.headers.origin !== undefined) throw new RequestError(403, "this proxy does not answer requests from web pages");
}

function credential(req: IncomingMessage): string | undefined {
  const bearer = /^Bearer\s+(\S+)$/i.exec((req.headers.authorization ?? "").trim());
  if (bearer?.[1] !== undefined) return bearer[1];
  const key = req.headers["x-api-key"];
  return typeof key === "string" && key !== "" ? key : undefined;
}

function sameSecret(left: string, right: string): boolean {
  const digest = (value: string): Buffer => createHash("sha256").update(value).digest();
  return timingSafeEqual(digest(left), digest(right));
}

function authorize(req: IncomingMessage, res: ServerResponse, path: string, options: ProxyOptions): string {
  const probe = req.headers[PROBE_HEADER];
  if (probe !== undefined) {
    if (req.method !== "GET" || path !== "/v1/models" || options.session === undefined) throw new RequestError(401, "invalid service probe");
    res.setHeader(PROBE_HEADER, answerModelProbe(probe, req.socket.localPort, options.session.token));
    return `Bearer ${options.session.apiKey}`;
  }
  const presented = credential(req);
  // Always send an explicit credential: the SDK client would otherwise add the key from its own environment.
  if (presented === undefined) throw new RequestError(401, "no credential: send it as a bearer token or in x-api-key");
  if (options.session === undefined) return `Bearer ${presented}`;
  if (!sameSecret(presented, options.session.token)) throw new RequestError(401, "this credential is not the token of this proxy session");
  return `Bearer ${options.session.apiKey}`;
}

function route(x: Exchange): Promise<void> {
  const { method } = x.req;
  if (method === "GET" && x.path === "/v1/models") return forward(x);
  if (method === "POST" && (x.path === "/v1/chat/completions" || x.path === "/v1/completions")) return forward(x);
  if (method === "POST" && x.path === "/v1/messages") return messages(x);
  if (method === "POST" && x.path === "/v1/responses") return responses(x);
  throw new RequestError(404, `this proxy has no route for ${method} ${x.path}`);
}

/** Sends a request to the router as it is and relays the reply. */
async function forward(x: Exchange): Promise<void> {
  const init: RequestInit = { method: x.req.method ?? "GET", headers: { authorization: x.authorization }, signal: x.signal };
  if (x.req.method === "POST") {
    // A string body lets the SDK client add the caller's prompt-cache secret.
    init.body = await readBody(x.req);
    init.headers = { authorization: x.authorization, "content-type": "application/json" };
    if (x.options.usage !== undefined) x.options.usage.dispatched += 1;
  }
  const upstream = await x.options.upstream.fetch(x.options.upstream.baseURL + x.path.slice("/v1".length), init);
  if (!upstream.ok) x.note.failure = routerFailure(x, upstream);
  const headers: Record<string, string> = {};
  for (const name of ["content-type", "retry-after"]) {
    const value = upstream.headers.get(name);
    if (value !== null) headers[name] = value;
  }
  x.res.writeHead(upstream.status, headers);
  if (upstream.body !== null) {
    const reader = upstream.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      await write(x, value);
    }
  }
  x.res.end();
}

async function messages(x: Exchange): Promise<void> {
  const body = readJson(await readBody(x.req));
  const chat = messagesToChat(body);
  const omitThinking = isObject(body) && isObject(body.thinking) && body.thinking.display === "omitted";
  const requested = chat.model;
  const upstream = await post(x, chat);
  if (!upstream.ok) return relayError(x, upstream);
  if (chat.stream !== true) {
    const completion = parseCompletion(routerJson(await upstream.text(), "reply"));
    record(x, chat.model, completion.usage);
    sendJson(x.res, 200, chatToMessage(completion, requested, chat.stop, omitThinking));
    return;
  }
  const stream = new MessageStream(requested, chat.stop, omitThinking);
  if (await relayStream(x, upstream, stream, PING)) record(x, chat.model, stream.usage);
}

async function responses(x: Exchange): Promise<void> {
  const { request: chat, context } = responsesToChat(readJson(await readBody(x.req)));
  for (const type of context.dropped) {
    if (x.warned.has(type)) continue;
    x.warned.add(type);
    x.options.warn?.(`not sent to the model: tool type ${JSON.stringify(type)}, which the router cannot serve`);
  }
  const builder = new ResponseBuilder(chat.model, context);
  const upstream = await post(x, chat);
  if (!upstream.ok) return relayError(x, upstream);
  if (chat.stream !== true) {
    const completion = parseCompletion(routerJson(await upstream.text(), "reply"));
    const delta: ChatDelta = { toolCalls: completion.toolCalls.map((call, index) => ({ index, ...call })), usage: completion.usage };
    if (completion.reasoning !== "") delta.reasoning = completion.reasoning;
    if (completion.content !== "") delta.content = completion.content;
    if (completion.finishReason !== undefined) delta.finishReason = completion.finishReason;
    builder.push(delta);
    builder.finish();
    record(x, chat.model, completion.usage);
    sendJson(x.res, 200, builder.result());
    return;
  }
  if (await relayStream(x, upstream, builder)) record(x, chat.model, builder.usage);
}

/** Sends the translated request. It changes `chat.model` to the model the router serves. */
function post(x: Exchange, chat: ChatRequest): Promise<Response> {
  // Claude Code marks a 1M-token variant with a suffix such as "[1m]".
  const name = chat.model.replace(/\[[^\]]*\]$/, "");
  chat.model = x.options.defaultModel !== undefined && /^claude-/i.test(name) ? x.options.defaultModel : name;
  x.note.model = chat.model;
  if (x.options.usage !== undefined) x.options.usage.dispatched += 1;
  return x.options.upstream.fetch(`${x.options.upstream.baseURL}/chat/completions`, {
    method: "POST",
    headers: { authorization: x.authorization, "content-type": "application/json" },
    body: JSON.stringify(chat),
    signal: x.signal,
  });
}

/** Relays a stream as translated events. Returns false when the stream failed or the caller left. */
async function relayStream(x: Exchange, upstream: Response, translator: StreamTranslator, ping?: SseEvent): Promise<boolean> {
  if (upstream.body === null) throw new UpstreamError("the router sent a stream with no body");
  const { res } = x;
  res.writeHead(200, { "content-type": "text/event-stream; charset=utf-8", "cache-control": "no-cache" });
  let lastWrite = Date.now();
  const send = async (events: SseEvent[]): Promise<void> => {
    for (const event of events) await write(x, formatEvent(event));
    if (events.length > 0) lastWrite = Date.now();
  };
  // Claude Code drops a stream that stays silent, and the router sends nothing while the model reads a long prompt.
  const pingMs = x.options.pingMs ?? 15_000;
  const timer =
    ping === undefined
      ? undefined
      : setInterval(() => {
          if (Date.now() - lastWrite < pingMs || res.writableEnded) return;
          res.write(formatEvent(ping));
          lastWrite = Date.now();
        }, Math.max(1, Math.floor(pingMs / 3)));
  timer?.unref();
  try {
    await send(translator.start());
    for await (const data of sseData(upstream.body)) {
      if (data === "[DONE]") break;
      await send(translator.push(parseChunk(routerJson(data, "stream chunk"))));
    }
    if (!translator.complete) throw new UpstreamError("the router closed the stream before the reply was complete");
    await send(translator.finish());
    return true;
  } catch (error) {
    if (!x.signal.aborted) {
      x.note.failure = `stream: ${failureSummary(error)}`;
      await send(translator.fail(failureText(error))).catch(() => undefined);
    }
    return false;
  } finally {
    clearInterval(timer);
    res.end();
  }
}

async function relayError(x: Exchange, upstream: Response): Promise<void> {
  const text = await upstream.text();
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = undefined;
  }
  const message = errorMessage(parsed, text.trim().slice(0, 500) || `the router answered ${upstream.status}`);
  x.note.failure = routerFailure(x, upstream, parsed);
  const retryAfter = upstream.headers.get("retry-after");
  const headers: Record<string, string> = retryAfter === null ? {} : { "retry-after": retryAfter };
  const relayed = x.family === "openai" && isObject(parsed) && parsed.error !== undefined;
  sendJson(x.res, upstream.status, relayed ? parsed : errorBody(x.family, upstream.status, message), headers);
}

function record(x: Exchange, model: string, usage: ChatUsage): void {
  x.note.usage = usage;
  x.options.usage?.add(model, usage);
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw new RequestError(413, "the request body is too large");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function readJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new RequestError(400, "the request body is not valid JSON");
  }
}

function routerJson(text: string, part: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new UpstreamError(`the router sent a ${part} that is not JSON`);
  }
}

async function write(x: Exchange, chunk: string | Uint8Array): Promise<void> {
  if (!x.res.write(chunk)) await once(x.res, "drain", { signal: x.signal });
}

function failureText(error: unknown): string {
  if (error instanceof RequestError || error instanceof UpstreamError) return error.message;
  if (!(error instanceof Error)) return String(error);
  // Attestation and transport errors of the SDK client arrive here. Their name says which one.
  const cause = error.cause instanceof Error ? ` (${error.cause.message})` : "";
  return `the request did not complete: ${error.name}: ${error.message}${cause}`;
}

/** The text of a failure for the usage tally. */
function failureSummary(error: unknown): string {
  return error instanceof UpstreamError ? error.summary : failureText(error);
}

/** The text of an error reply of the router for the usage tally. */
function routerFailure(x: Exchange, upstream: Response, body?: unknown): string {
  return withErrorCode(`${upstream.status}: the router answered ${x.req.method} ${x.path} with an error`, body);
}

function errorBody(family: Family, status: number, message: string): JsonObject {
  if (family === "anthropic") return anthropicError(status, message);
  return { error: { message, type: status >= 500 ? "server_error" : "invalid_request_error", code: null } };
}

function sendError(res: ServerResponse, family: Family, status: number, message: string): void {
  sendJson(res, status, errorBody(family, status, message));
}

function sendJson(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(JSON.stringify(body));
}

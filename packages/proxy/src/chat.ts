import { randomBytes } from "node:crypto";

/** The router's chat-completions shapes that the proxy writes and reads. */

export type JsonObject = Record<string, unknown>;

export function isObject(value: unknown): value is JsonObject {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function randomId(prefix: string): string {
  return `${prefix}_${randomBytes(12).toString("hex")}`;
}

/** A request the proxy refuses before it reaches the router. */
export class RequestError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "RequestError";
  }
}

/** A failure reported by the router, or a reply the proxy cannot translate. */
export class UpstreamError extends Error {
  constructor(
    message: string,
    /** The message with no text of the router, which can quote the request. */
    readonly summary = message,
  ) {
    super(message);
    this.name = "UpstreamError";
  }
}

export type ChatContentPart = { type: "text"; text: string } | { type: "image_url"; image_url: { url: string } };

export interface ChatToolCall {
  id: string;
  type: "function";
  function: { name: string; arguments: string };
}

export interface ChatMessage {
  role: "system" | "user" | "assistant" | "tool";
  content: string | ChatContentPart[] | null;
  reasoning?: string;
  tool_calls?: ChatToolCall[];
  tool_call_id?: string;
}

export interface ChatTool {
  type: "function";
  function: { name: string; description?: string; parameters?: JsonObject };
}

export type ChatToolChoice = "auto" | "none" | "required" | { type: "function"; function: { name: string } };

export interface ChatRequest {
  model: string;
  messages: ChatMessage[];
  stream?: boolean;
  stream_options?: { include_usage: boolean };
  max_tokens?: number;
  temperature?: number;
  top_p?: number;
  top_k?: number;
  stop?: string[];
  tools?: ChatTool[];
  tool_choice?: ChatToolChoice;
  parallel_tool_calls?: boolean;
  reasoning_effort?: string;
  response_format?: JsonObject;
}

export interface ChatUsage {
  /** Prompt tokens, cached ones included. */
  promptTokens: number;
  cachedTokens: number;
  /** Completion tokens, reasoning ones included. */
  completionTokens: number;
  reasoningTokens: number;
}

export const NO_USAGE: ChatUsage = { promptTokens: 0, cachedTokens: 0, completionTokens: 0, reasoningTokens: 0 };

export interface ToolCallDelta {
  index: number;
  id?: string;
  name?: string;
  arguments?: string;
}

export interface ChatDelta {
  reasoning?: string;
  content?: string;
  toolCalls?: ToolCallDelta[];
  finishReason?: string;
  /** The stop string that ended the reply. */
  stopString?: string;
  usage?: ChatUsage;
}

export interface CompletedToolCall {
  id: string;
  name: string;
  arguments: string;
}

export interface ChatCompletion {
  reasoning: string;
  content: string;
  toolCalls: CompletedToolCall[];
  finishReason: string | undefined;
  stopString: string | undefined;
  usage: ChatUsage;
}

/** Maps an effort level to one the router's models accept. `none` turns reasoning off. */
const EFFORT: Record<string, string> = {
  none: "none",
  minimal: "low",
  low: "low",
  medium: "medium",
  high: "high",
  xhigh: "max",
  max: "max",
};

export function mapEffort(value: unknown): string | undefined {
  return typeof value === "string" ? EFFORT[value] : undefined;
}

/** Joins text parts into one string. A message with an image keeps its parts. */
export function collapseParts(parts: ChatContentPart[]): string | ChatContentPart[] {
  if (parts.some((part) => part.type !== "text")) return parts;
  return parts.map((part) => (part.type === "text" ? part.text : "")).join("\n\n");
}

function count(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : 0;
}

function text(value: unknown): string | undefined {
  return typeof value === "string" && value !== "" ? value : undefined;
}

export function parseUsage(value: unknown): ChatUsage | undefined {
  if (!isObject(value)) return undefined;
  const prompt = isObject(value.prompt_tokens_details) ? value.prompt_tokens_details : {};
  const completion = isObject(value.completion_tokens_details) ? value.completion_tokens_details : {};
  return {
    promptTokens: count(value.prompt_tokens),
    cachedTokens: count(prompt.cached_tokens),
    completionTokens: count(value.completion_tokens),
    reasoningTokens: count(completion.reasoning_tokens),
  };
}

export function errorMessage(body: unknown, fallback: string): string {
  if (isObject(body)) {
    if (isObject(body.error) && typeof body.error.message === "string") return body.error.message;
    if (typeof body.error === "string") return body.error;
    if (typeof body.message === "string") return body.message;
    if (typeof body.detail === "string") return body.detail;
  }
  return fallback;
}

/** The error codes and types of the router. A field with another value can quote the request. */
const ERROR_CODES = new Set([
  "authentication_error",
  "body_read_failed",
  "document_processing_failed",
  "insufficient_quota",
  "invalid_api_key",
  "invalid_json",
  "invalid_request_error",
  "method_not_allowed",
  "missing_api_key",
  "model_mismatch",
  "model_not_found",
  "model_unavailable",
  "not_found_error",
  "permission_error",
  "rate_limit_error",
  "rate_limit_exceeded",
  "request_too_large",
  "server_error",
  "server_is_overloaded",
  "service_unavailable_error",
  "upstream_error",
]);

/** `text`, with the code of the router error in `body` when the error has a known one. */
export function withErrorCode(text: string, body: unknown): string {
  const error = isObject(body) && isObject(body.error) ? body.error : {};
  const code = [error.code, error.type].find((value) => typeof value === "string" && ERROR_CODES.has(value));
  return code === undefined ? text : `${text} (${String(code)})`;
}

/** Reads one `chat.completion.chunk`. Fields the proxy does not know are ignored. */
export function parseChunk(chunk: unknown): ChatDelta {
  if (!isObject(chunk)) throw new UpstreamError("the router sent a stream chunk that is not an object");
  if (chunk.error !== undefined) {
    const summary = "the router reported an error";
    throw new UpstreamError(errorMessage(chunk, summary), withErrorCode(summary, chunk));
  }
  const delta: ChatDelta = {};
  const usage = parseUsage(chunk.usage);
  if (usage !== undefined) delta.usage = usage;
  const choice = Array.isArray(chunk.choices) ? chunk.choices[0] : undefined;
  if (!isObject(choice)) return delta;
  if (typeof choice.finish_reason === "string") delta.finishReason = choice.finish_reason;
  if (typeof choice.stop_reason === "string") delta.stopString = choice.stop_reason;
  const body = choice.delta;
  if (!isObject(body)) return delta;
  const reasoning = text(body.reasoning) ?? text(body.reasoning_content);
  if (reasoning !== undefined) delta.reasoning = reasoning;
  const content = text(body.content);
  if (content !== undefined) delta.content = content;
  if (Array.isArray(body.tool_calls)) {
    const calls: ToolCallDelta[] = [];
    for (const [position, raw] of body.tool_calls.entries()) {
      if (!isObject(raw)) continue;
      const call: ToolCallDelta = { index: typeof raw.index === "number" ? raw.index : position };
      const id = text(raw.id);
      if (id !== undefined) call.id = id;
      if (isObject(raw.function)) {
        const name = text(raw.function.name);
        if (name !== undefined) call.name = name;
        const args = text(raw.function.arguments);
        if (args !== undefined) call.arguments = args;
      }
      calls.push(call);
    }
    if (calls.length > 0) delta.toolCalls = calls;
  }
  return delta;
}

/** Reads one non-streamed `chat.completion`. */
export function parseCompletion(body: unknown): ChatCompletion {
  if (!isObject(body)) throw new UpstreamError("the router sent a reply that is not an object");
  const choice = Array.isArray(body.choices) ? body.choices[0] : undefined;
  if (!isObject(choice) || !isObject(choice.message)) throw new UpstreamError("the router sent a reply with no message");
  const message = choice.message;
  const toolCalls: CompletedToolCall[] = [];
  if (Array.isArray(message.tool_calls)) {
    for (const raw of message.tool_calls) {
      if (!isObject(raw) || !isObject(raw.function)) continue;
      toolCalls.push({
        id: text(raw.id) ?? randomId("call"),
        name: text(raw.function.name) ?? "",
        arguments: text(raw.function.arguments) ?? "",
      });
    }
  }
  return {
    reasoning: text(message.reasoning) ?? text(message.reasoning_content) ?? "",
    content: text(message.content) ?? "",
    toolCalls,
    finishReason: typeof choice.finish_reason === "string" ? choice.finish_reason : undefined,
    stopString: typeof choice.stop_reason === "string" ? choice.stop_reason : undefined,
    usage: parseUsage(body.usage) ?? NO_USAGE,
  };
}

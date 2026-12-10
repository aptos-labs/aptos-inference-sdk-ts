import {
  collapseParts,
  isObject,
  mapEffort,
  NO_USAGE,
  randomId,
  RequestError,
  type ChatCompletion,
  type ChatContentPart,
  type ChatDelta,
  type ChatMessage,
  type ChatRequest,
  type ChatTool,
  type ChatToolCall,
  type ChatUsage,
  type JsonObject,
} from "./chat.js";
import type { SseEvent } from "./sse.js";

/** Translation between the Anthropic Messages API and the router's chat-completions API. */

// Claude Code puts this block first in `system`. Only Anthropic's own endpoint reads it.
const ATTRIBUTION_PREFIX = "x-anthropic-billing-header:";

function toolSearchError(): RequestError {
  // Claude Code repeats the request without these fields when a 400 names tool search.
  return new RequestError(400, "tool search is not supported by this endpoint: remove defer_loading tools and tool_reference blocks");
}

function contentBlocks(content: unknown): JsonObject[] {
  if (typeof content === "string") return content === "" ? [] : [{ type: "text", text: content }];
  if (content === undefined || content === null) return [];
  if (!Array.isArray(content)) throw new RequestError(400, "message content must be a string or an array of blocks");
  return content.map((block) => {
    if (typeof block === "string") return { type: "text", text: block };
    if (!isObject(block)) throw new RequestError(400, "each content block must be an object");
    return block;
  });
}

function unsupported(block: JsonObject): RequestError {
  return new RequestError(400, `content block type ${JSON.stringify(block.type)} is not supported by this endpoint`);
}

function systemText(system: unknown): string {
  const texts: string[] = [];
  for (const block of contentBlocks(system)) {
    if (block.type !== "text" || typeof block.text !== "string") throw unsupported(block);
    if (block.text === "" || block.text.startsWith(ATTRIBUTION_PREFIX)) continue;
    texts.push(block.text);
  }
  return texts.join("\n\n");
}

function imagePart(block: JsonObject): ChatContentPart {
  const source = block.source;
  if (isObject(source) && source.type === "base64" && typeof source.media_type === "string" && typeof source.data === "string") {
    return { type: "image_url", image_url: { url: `data:${source.media_type};base64,${source.data}` } };
  }
  if (isObject(source) && source.type === "url" && typeof source.url === "string") {
    return { type: "image_url", image_url: { url: source.url } };
  }
  throw new RequestError(400, "image blocks need a base64 or url source");
}

/**
 * The text that stands for a document block. The router's models read text and images only,
 * and the base64 data of a PDF as text would fill the context window.
 */
function documentText(block: JsonObject): string {
  const source = isObject(block.source) ? block.source : {};
  if (source.type === "text" && typeof source.data === "string") return source.data;
  if (source.type === "content" && typeof source.content === "string") return source.content;
  if (source.type === "content" && Array.isArray(source.content)) {
    const texts = source.content.flatMap((part) => (isObject(part) && part.type === "text" && typeof part.text === "string" ? [part.text] : []));
    if (texts.length > 0) return texts.join("\n\n");
  }
  const title = typeof block.title === "string" && block.title !== "" ? ` "${block.title}"` : "";
  const media = typeof source.media_type === "string" ? source.media_type : "unknown type";
  const size = typeof source.data === "string" ? `, ${Math.ceil((source.data.length * 3) / 4 / 1024)} KiB` : "";
  return `[Document${title} (${media}${size}) not sent: this model reads text and images only. Extract the text with a tool to read it.]`;
}

function toolResult(content: unknown): { text: string; images: ChatContentPart[] } {
  const texts: string[] = [];
  const images: ChatContentPart[] = [];
  for (const block of contentBlocks(content)) {
    if (block.type === "text" && typeof block.text === "string") texts.push(block.text);
    else if (block.type === "image") images.push(imagePart(block));
    else if (block.type === "tool_reference") throw toolSearchError();
    // Any block with a source can hold binary data, so it gets the same short text as a document.
    else if (block.type === "document" || isObject(block.source)) texts.push(documentText(block));
    else texts.push(JSON.stringify(block));
  }
  return { text: texts.join("\n"), images };
}

function appendUser(out: ChatMessage[], blocks: JsonObject[]): void {
  const parts: ChatContentPart[] = [];
  for (const block of blocks) {
    if (block.type === "text" && typeof block.text === "string") {
      if (block.text !== "") parts.push({ type: "text", text: block.text });
    } else if (block.type === "image") {
      parts.push(imagePart(block));
    } else if (block.type === "document") {
      parts.push({ type: "text", text: documentText(block) });
    } else if (block.type === "tool_result") {
      if (typeof block.tool_use_id !== "string") throw new RequestError(400, "tool_result blocks need tool_use_id");
      const result = toolResult(block.content);
      // Tool messages come first: chat completions wants them right after the assistant's calls.
      out.push({ role: "tool", tool_call_id: block.tool_use_id, content: result.text });
      if (result.images.length > 0) {
        parts.push({ type: "text", text: `Images returned by tool call ${block.tool_use_id}:` }, ...result.images);
      }
    } else if (block.type === "tool_reference") {
      throw toolSearchError();
    } else {
      throw unsupported(block);
    }
  }
  if (parts.length > 0) out.push({ role: "user", content: collapseParts(parts) });
}

function appendAssistant(out: ChatMessage[], blocks: JsonObject[]): void {
  let text = "";
  const reasoning: string[] = [];
  const calls: ChatToolCall[] = [];
  for (const block of blocks) {
    if (block.type === "text" && typeof block.text === "string") {
      text += block.text;
    } else if (block.type === "thinking") {
      if (typeof block.thinking === "string" && block.thinking !== "") reasoning.push(block.thinking);
    } else if (block.type === "redacted_thinking") {
      // Opaque to every model but the one that wrote it.
    } else if (block.type === "tool_use") {
      if (typeof block.id !== "string" || typeof block.name !== "string") throw new RequestError(400, "tool_use blocks need id and name");
      calls.push({ id: block.id, type: "function", function: { name: block.name, arguments: JSON.stringify(block.input ?? {}) } });
    } else {
      throw unsupported(block);
    }
  }
  const message: ChatMessage = { role: "assistant", content: text === "" && calls.length > 0 ? null : text };
  if (reasoning.length > 0) message.reasoning = reasoning.join("\n");
  if (calls.length > 0) message.tool_calls = calls;
  out.push(message);
}

function chatTools(tools: unknown): ChatTool[] {
  if (!Array.isArray(tools)) return [];
  const out: ChatTool[] = [];
  for (const tool of tools) {
    if (!isObject(tool)) throw new RequestError(400, "each tool must be an object");
    if (tool.defer_loading === true) throw toolSearchError();
    if (typeof tool.type === "string" && tool.type !== "custom") {
      throw new RequestError(400, `tool type ${JSON.stringify(tool.type)} is not supported by this endpoint: only tools with an input_schema are`);
    }
    if (typeof tool.name !== "string" || tool.name === "") throw new RequestError(400, "each tool needs a name");
    const fn: ChatTool["function"] = { name: tool.name };
    if (typeof tool.description === "string") fn.description = tool.description;
    if (isObject(tool.input_schema)) fn.parameters = tool.input_schema;
    out.push({ type: "function", function: fn });
  }
  return out;
}

/** Builds the chat-completions request for an Anthropic Messages request body. */
export function messagesToChat(body: unknown): ChatRequest {
  if (!isObject(body)) throw new RequestError(400, "the request body must be a JSON object");
  if (typeof body.model !== "string" || body.model === "") throw new RequestError(400, "model is required");
  if (!Array.isArray(body.messages)) throw new RequestError(400, "messages must be an array");

  const messages: ChatMessage[] = [];
  const system = systemText(body.system);
  if (system !== "") messages.push({ role: "system", content: system });
  for (const message of body.messages) {
    if (!isObject(message)) throw new RequestError(400, "each message must be an object");
    const blocks = contentBlocks(message.content);
    if (message.role === "user") {
      appendUser(messages, blocks);
    } else if (message.role === "assistant") {
      appendAssistant(messages, blocks);
    } else if (message.role === "system") {
      // Claude Code sends instructions that arrive during a conversation as system entries.
      const text = systemText(blocks);
      if (text !== "") messages.push({ role: "system", content: text });
    } else {
      throw new RequestError(400, `message role ${JSON.stringify(message.role)} is not supported`);
    }
  }

  const request: ChatRequest = { model: body.model, messages };
  if (body.stream === true) {
    request.stream = true;
    request.stream_options = { include_usage: true };
  }
  if (typeof body.max_tokens === "number") request.max_tokens = body.max_tokens;
  if (typeof body.temperature === "number") request.temperature = body.temperature;
  if (typeof body.top_p === "number") request.top_p = body.top_p;
  if (typeof body.top_k === "number") request.top_k = body.top_k;
  if (Array.isArray(body.stop_sequences)) {
    const stop = body.stop_sequences.filter((value): value is string => typeof value === "string");
    if (stop.length > 0) request.stop = stop;
  }

  const tools = chatTools(body.tools);
  const choice = isObject(body.tool_choice) ? body.tool_choice : {};
  if (tools.length > 0 && choice.type !== "none") {
    request.tools = tools;
    if (choice.type === "any") request.tool_choice = "required";
    if (choice.type === "tool" && typeof choice.name === "string") {
      request.tool_choice = { type: "function", function: { name: choice.name } };
    }
    if (choice.disable_parallel_tool_use === true) request.parallel_tool_calls = false;
  }

  const config = isObject(body.output_config) ? body.output_config : {};
  // With no thinking field, or a disabled one, an Anthropic model does not think. The router's
  // models reason by default, so they need the instruction.
  const thinking = isObject(body.thinking) ? body.thinking.type : undefined;
  const effort = thinking === undefined || thinking === "disabled" ? "none" : mapEffort(config.effort);
  if (effort !== undefined) request.reasoning_effort = effort;
  if (isObject(config.format) && config.format.type === "json_schema" && isObject(config.format.schema)) {
    request.response_format = { type: "json_schema", json_schema: { name: "response", schema: config.format.schema } };
  }
  return request;
}

function messageUsage(usage: ChatUsage): JsonObject {
  // Anthropic counts cached prompt tokens apart from `input_tokens`.
  return {
    input_tokens: Math.max(0, usage.promptTokens - usage.cachedTokens),
    output_tokens: usage.completionTokens,
    cache_creation_input_tokens: 0,
    cache_read_input_tokens: usage.cachedTokens,
  };
}

/** How a reply ended. `stops` holds the stop sequences of the request. */
function stopFields(
  reply: Pick<ChatCompletion, "finishReason" | "stopString">,
  calledTools: boolean,
  stops: readonly string[],
): { stop_reason: string; stop_sequence: string | null } {
  // A reply cut off inside a tool call has incomplete input: the tool must not run.
  if (reply.finishReason === "length") return { stop_reason: "max_tokens", stop_sequence: null };
  // The router ends a forced tool call with "stop", so the calls decide.
  if (calledTools) return { stop_reason: "tool_use", stop_sequence: null };
  // A model can also end at a stop string of its own.
  const sequence = stops.find((stop) => stop === reply.stopString);
  return sequence === undefined ? { stop_reason: "end_turn", stop_sequence: null } : { stop_reason: "stop_sequence", stop_sequence: sequence };
}

function toolInput(args: string): JsonObject {
  if (args.trim() === "") return {};
  try {
    const parsed: unknown = JSON.parse(args);
    if (isObject(parsed)) return parsed;
  } catch {
    // Reported to the caller below.
  }
  return { _invalid_arguments: args };
}

/** Builds the Anthropic message for a non-streamed chat completion. */
export function chatToMessage(completion: ChatCompletion, model: string, stops: readonly string[] = [], omitThinking = false): JsonObject {
  const content: JsonObject[] = [];
  if (completion.reasoning !== "") content.push({ type: "thinking", thinking: omitThinking ? "" : completion.reasoning, signature: "" });
  if (completion.content !== "") content.push({ type: "text", text: completion.content });
  for (const call of completion.toolCalls) {
    content.push({ type: "tool_use", id: call.id, name: call.name, input: toolInput(call.arguments) });
  }
  return {
    id: randomId("msg"),
    type: "message",
    role: "assistant",
    model,
    content,
    ...stopFields(completion, completion.toolCalls.length > 0, stops),
    usage: messageUsage(completion.usage),
  };
}

type OpenBlock = { kind: "thinking" } | { kind: "text" } | { kind: "tool"; tool: number };
type ToolBlock = { kind: "tool"; index: number; id?: string; name?: string; args: string };
type BufferedBlock = ToolBlock | { kind: "thinking" | "text"; text: string };

/** Turns chat-completion stream deltas into Anthropic stream events. */
export class MessageStream {
  private readonly id = randomId("msg");
  private open: OpenBlock | undefined;
  private index = -1;
  private readonly tools = new Map<number, ToolBlock>();
  // The router can interleave calls by index. Keep the first call live and emit later
  // blocks in arrival order once the router has finished all outstanding calls.
  private readonly pending: BufferedBlock[] = [];
  private finishReason: string | undefined;
  private stopString: string | undefined;
  private totals: ChatUsage = NO_USAGE;

  constructor(
    private readonly model: string,
    private readonly stops: readonly string[] = [],
    private readonly omitThinking = false,
  ) {}

  /** True after the router sent a finish reason. */
  get complete(): boolean {
    return this.finishReason !== undefined;
  }

  get usage(): ChatUsage {
    return this.totals;
  }

  start(): SseEvent[] {
    const message = {
      id: this.id,
      type: "message",
      role: "assistant",
      model: this.model,
      content: [],
      stop_reason: null,
      stop_sequence: null,
      usage: messageUsage(NO_USAGE),
    };
    return [{ event: "message_start", data: { type: "message_start", message } }];
  }

  push(delta: ChatDelta): SseEvent[] {
    const events: SseEvent[] = [];
    if (delta.usage !== undefined) this.totals = delta.usage;
    if (delta.finishReason !== undefined) this.finishReason = delta.finishReason;
    if (delta.stopString !== undefined) this.stopString = delta.stopString;
    if (delta.reasoning !== undefined) this.acceptText("thinking", this.omitThinking ? "" : delta.reasoning, events);
    if (delta.content !== undefined) this.acceptText("text", delta.content, events);
    for (const call of delta.toolCalls ?? []) {
      let block = this.tools.get(call.index);
      if (block === undefined) {
        block = { kind: "tool", index: call.index, args: "" };
        this.tools.set(call.index, block);
        this.pending.push(block);
      }
      if (call.id !== undefined) block.id = call.id;
      if (call.name !== undefined) block.name = call.name;
      block.args += call.arguments ?? "";
      if (block === this.pending[0] && block.id !== undefined && block.name !== undefined) this.emitTool(block, events);
    }
    return events;
  }

  finish(): SseEvent[] {
    const events: SseEvent[] = [];
    for (const block of this.pending) {
      if (block.kind === "tool") this.emitTool(block, events);
      else this.emitText(block.kind, block.text, events);
    }
    this.close(events);
    events.push({
      event: "message_delta",
      data: {
        type: "message_delta",
        delta: stopFields({ finishReason: this.finishReason, stopString: this.stopString }, this.tools.size > 0, this.stops),
        usage: messageUsage(this.totals),
      },
    });
    events.push({ event: "message_stop", data: { type: "message_stop" } });
    return events;
  }

  fail(message: string): SseEvent[] {
    return [{ event: "error", data: anthropicError(502, message) }];
  }

  private acceptText(kind: "thinking" | "text", text: string, events: SseEvent[]): void {
    if (this.pending.length === 0) {
      this.emitText(kind, text, events);
      return;
    }
    const last = this.pending.at(-1);
    if (last?.kind === kind) last.text += text;
    else this.pending.push({ kind, text });
  }

  private emitText(kind: "thinking" | "text", text: string, events: SseEvent[]): void {
    if (kind === "thinking") {
      if (this.omitThinking && this.open?.kind === kind) return;
      this.begin({ kind }, { type: "thinking", thinking: "", signature: "" }, events);
      events.push(this.delta({ type: "thinking_delta", thinking: text }));
    } else {
      this.begin({ kind }, { type: "text", text: "" }, events);
      events.push(this.delta({ type: "text_delta", text }));
    }
  }

  private emitTool(call: ToolBlock, events: SseEvent[]): void {
    if (this.open?.kind !== "tool" || this.open.tool !== call.index) {
      const block = { type: "tool_use", id: call.id ?? randomId("toolu"), name: call.name ?? "", input: {} };
      this.begin({ kind: "tool", tool: call.index }, block, events, true);
    }
    if (call.args !== "") {
      events.push(this.delta({ type: "input_json_delta", partial_json: call.args }));
      call.args = "";
    }
  }

  private begin(next: OpenBlock, block: JsonObject, events: SseEvent[], always = false): void {
    if (!always && this.open?.kind === next.kind) return;
    this.close(events);
    this.index += 1;
    this.open = next;
    events.push({ event: "content_block_start", data: { type: "content_block_start", index: this.index, content_block: block } });
  }

  private close(events: SseEvent[]): void {
    if (this.open === undefined) return;
    if (this.omitThinking && this.open.kind === "thinking") events.push(this.delta({ type: "signature_delta", signature: "" }));
    this.open = undefined;
    events.push({ event: "content_block_stop", data: { type: "content_block_stop", index: this.index } });
  }

  private delta(delta: JsonObject): SseEvent {
    return { event: "content_block_delta", data: { type: "content_block_delta", index: this.index, delta } };
  }
}

const ERROR_TYPES: Record<number, string> = {
  400: "invalid_request_error",
  401: "authentication_error",
  403: "permission_error",
  404: "not_found_error",
  413: "request_too_large",
  429: "rate_limit_error",
  529: "overloaded_error",
};

export function anthropicError(status: number, message: string): JsonObject {
  const type = ERROR_TYPES[status] ?? (status >= 500 ? "api_error" : "invalid_request_error");
  return { type: "error", error: { type, message } };
}

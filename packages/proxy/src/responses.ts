import {
  collapseParts,
  isObject,
  mapEffort,
  NO_USAGE,
  randomId,
  RequestError,
  UpstreamError,
  type ChatContentPart,
  type ChatDelta,
  type ChatMessage,
  type ChatRequest,
  type ChatTool,
  type ChatUsage,
  type JsonObject,
} from "./chat.js";
import type { SseEvent } from "./sse.js";

/** Translation between the OpenAI Responses API and the router's chat-completions API. */

/** The Responses tool that a chat function name stands for. */
interface ToolRef {
  kind: "function" | "custom";
  name: string;
  namespace?: string;
}

export interface ResponsesContext {
  /** Chat function name to the Responses tool it stands for. */
  tools: Map<string, ToolRef>;
  /** Tool types the router cannot serve. The proxy leaves them out of the request. */
  dropped: string[];
  /** The translated function names permitted by an explicit tool selection. */
  allowedTools?: Set<string>;
}

const CUSTOM_PARAMETERS: JsonObject = {
  type: "object",
  properties: { input: { type: "string", description: "The raw text input of the tool." } },
  required: ["input"],
  additionalProperties: false,
};

function chatName(name: string, namespace?: string): string {
  return namespace === undefined ? name : `${namespace}__${name}`;
}

function customDescription(tool: JsonObject): string {
  const lines = typeof tool.description === "string" ? [tool.description] : [];
  if (isObject(tool.format) && typeof tool.format.definition === "string") {
    const syntax = typeof tool.format.syntax === "string" ? `${tool.format.syntax} ` : "";
    lines.push(`The input must follow this ${syntax}grammar:\n${tool.format.definition}`);
  }
  return lines.join("\n\n");
}

function chatTools(tools: unknown, context: ResponsesContext): ChatTool[] {
  if (!Array.isArray(tools)) return [];
  const out: ChatTool[] = [];
  const add = (tool: JsonObject, namespace?: string): void => {
    if (typeof tool.name !== "string" || tool.name === "") throw new RequestError(400, "each tool needs a name");
    const ref: ToolRef = { kind: tool.type === "custom" ? "custom" : "function", name: tool.name };
    if (namespace !== undefined) ref.namespace = namespace;
    const name = chatName(tool.name, namespace);
    if (context.tools.has(name)) throw new RequestError(400, "multiple tool definitions map to the same chat function name");
    const fn: ChatTool["function"] = { name };
    if (ref.kind === "custom") {
      fn.description = customDescription(tool);
      fn.parameters = CUSTOM_PARAMETERS;
    } else {
      if (typeof tool.description === "string") fn.description = tool.description;
      if (isObject(tool.parameters)) fn.parameters = tool.parameters;
    }
    context.tools.set(name, ref);
    out.push({ type: "function", function: fn });
  };
  for (const tool of tools) {
    if (!isObject(tool)) throw new RequestError(400, "each tool must be an object");
    if (tool.type === "function" || tool.type === "custom") {
      add(tool);
    } else if (tool.type === "namespace" && typeof tool.name === "string" && Array.isArray(tool.tools)) {
      for (const nested of tool.tools) {
        if (isObject(nested) && (nested.type === "function" || nested.type === "custom")) add(nested, tool.name);
        else context.dropped.push(`${tool.name}/${isObject(nested) ? String(nested.type) : "unknown"}`);
      }
    } else {
      context.dropped.push(String(tool.type));
    }
  }
  return out;
}

function messageParts(content: unknown): ChatContentPart[] {
  if (typeof content === "string") return content === "" ? [] : [{ type: "text", text: content }];
  if (!Array.isArray(content)) return [];
  const parts: ChatContentPart[] = [];
  for (const part of content) {
    if (!isObject(part)) throw new RequestError(400, "each content part must be an object");
    if ((part.type === "input_text" || part.type === "output_text" || part.type === "text") && typeof part.text === "string") {
      if (part.text !== "") parts.push({ type: "text", text: part.text });
    } else if (part.type === "refusal" && typeof part.refusal === "string") {
      parts.push({ type: "text", text: part.refusal });
    } else if (part.type === "input_image" && typeof part.image_url === "string") {
      parts.push({ type: "image_url", image_url: { url: part.image_url } });
    } else {
      throw new RequestError(400, `content part type ${JSON.stringify(part.type)} is not supported by this endpoint`);
    }
  }
  return parts;
}

function partsText(parts: ChatContentPart[]): string {
  return parts.map((part) => (part.type === "text" ? part.text : "")).join("");
}

function toolOutput(output: unknown): { text: string; images: ChatContentPart[] } {
  if (typeof output === "string") return { text: output, images: [] };
  if (Array.isArray(output)) {
    const parts = messageParts(output);
    return {
      text: parts.filter((part) => part.type === "text").map((part) => (part.type === "text" ? part.text : "")).join("\n"),
      images: parts.filter((part) => part.type === "image_url"),
    };
  }
  if (isObject(output) && typeof output.content === "string") return { text: output.content, images: [] };
  return { text: output === undefined || output === null ? "" : JSON.stringify(output), images: [] };
}

function reasoningText(item: JsonObject): string | undefined {
  for (const field of [item.content, item.summary]) {
    if (!Array.isArray(field)) continue;
    const texts = field.flatMap((part) => (isObject(part) && typeof part.text === "string" && part.text !== "" ? [part.text] : []));
    if (texts.length > 0) return texts.join("\n");
  }
  return undefined;
}

function appendItems(messages: ChatMessage[], items: unknown[]): void {
  // Reasoning opens a new assistant step. Its text goes on the assistant message that follows.
  let reasoning: string | undefined;
  let fresh = false;
  let images: ChatContentPart[] = [];
  const flushImages = (): void => {
    if (images.length === 0) return;
    messages.push({ role: "user", content: images });
    images = [];
  };
  const assistant = (): ChatMessage => {
    const last = messages.at(-1);
    if (!fresh && last?.role === "assistant") return last;
    const message: ChatMessage = { role: "assistant", content: null };
    if (reasoning !== undefined) message.reasoning = reasoning;
    reasoning = undefined;
    fresh = false;
    messages.push(message);
    return message;
  };
  const other = (message: ChatMessage): void => {
    reasoning = undefined;
    fresh = false;
    messages.push(message);
  };
  const callId = (item: JsonObject): string => {
    if (typeof item.call_id !== "string" || item.call_id === "") throw new RequestError(400, `${String(item.type)} items need call_id`);
    return item.call_id;
  };

  for (const item of items) {
    if (!isObject(item)) throw new RequestError(400, "each input item must be an object");
    const type = typeof item.type === "string" ? item.type : typeof item.role === "string" ? "message" : undefined;
    // Chat completions requires consecutive replies to parallel calls, including calls that returned images.
    if (type !== "function_call_output" && type !== "custom_tool_call_output") flushImages();
    if (type === "message") {
      const parts = messageParts(item.content);
      if (item.role === "assistant") {
        const target = assistant();
        target.content = (typeof target.content === "string" ? target.content : "") + partsText(parts);
      } else if (item.role === "user") {
        if (parts.length > 0) other({ role: "user", content: collapseParts(parts) });
      } else if (item.role === "system" || item.role === "developer") {
        const text = collapseParts(parts.filter((part) => part.type === "text"));
        if (text !== "") other({ role: "system", content: text });
      } else {
        throw new RequestError(400, `message role ${JSON.stringify(item.role)} is not supported`);
      }
    } else if (type === "reasoning") {
      reasoning = reasoningText(item);
      fresh = true;
    } else if (type === "function_call" || type === "custom_tool_call") {
      if (typeof item.name !== "string") throw new RequestError(400, `${type} items need a name`);
      const name = chatName(item.name, typeof item.namespace === "string" ? item.namespace : undefined);
      const args = type === "custom_tool_call" ? JSON.stringify({ input: item.input ?? "" }) : typeof item.arguments === "string" ? item.arguments : "{}";
      const target = assistant();
      (target.tool_calls ??= []).push({ id: callId(item), type: "function", function: { name, arguments: args } });
    } else if (type === "function_call_output" || type === "custom_tool_call_output") {
      const output = toolOutput(item.output);
      const id = callId(item);
      other({ role: "tool", tool_call_id: id, content: output.text });
      if (output.images.length > 0) {
        images.push({ type: "text", text: `Images returned by tool call ${id}:` }, ...output.images);
      }
    } else {
      throw new RequestError(400, `input item type ${JSON.stringify(item.type)} is not supported by this endpoint`);
    }
  }
  flushImages();
}

function selectedToolName(tool: unknown, context: ResponsesContext, field: string): string {
  if (
    !isObject(tool) ||
    (tool.type !== "function" && tool.type !== "custom") ||
    typeof tool.name !== "string" ||
    (tool.namespace !== undefined && typeof tool.namespace !== "string")
  ) {
    throw new RequestError(400, `${field} supports only named function and custom tools`);
  }
  const name = chatName(tool.name, tool.namespace);
  const ref = context.tools.get(name);
  if (ref?.kind !== tool.type || ref.name !== tool.name || ref.namespace !== tool.namespace) {
    throw new RequestError(400, `${field} must refer to tools defined in the request`);
  }
  return name;
}

function allowedTools(choice: JsonObject, tools: ChatTool[], context: ResponsesContext): ChatTool[] {
  if ((choice.mode !== "auto" && choice.mode !== "required") || !Array.isArray(choice.tools) || choice.tools.length === 0) {
    throw new RequestError(400, "allowed_tools needs an auto or required mode and a nonempty tools list");
  }
  const names = new Set(choice.tools.map((tool) => selectedToolName(tool, context, "allowed_tools")));
  const selected = tools.filter((tool) => names.has(tool.function.name));
  context.allowedTools = names;
  return selected;
}

/** Builds the chat-completions request for a Responses request body. */
export function responsesToChat(body: unknown): { request: ChatRequest; context: ResponsesContext } {
  if (!isObject(body)) throw new RequestError(400, "the request body must be a JSON object");
  if (typeof body.model !== "string" || body.model === "") throw new RequestError(400, "model is required");
  if (typeof body.previous_response_id === "string") {
    throw new RequestError(400, "previous_response_id is not supported: this endpoint keeps no state, so send the full input");
  }

  const context: ResponsesContext = { tools: new Map(), dropped: [] };
  let tools = chatTools(body.tools, context);
  const messages: ChatMessage[] = [];
  if (typeof body.instructions === "string" && body.instructions !== "") messages.push({ role: "system", content: body.instructions });
  if (typeof body.input === "string") messages.push({ role: "user", content: body.input });
  else if (Array.isArray(body.input)) appendItems(messages, body.input);
  else throw new RequestError(400, "input must be a string or an array of items");

  const request: ChatRequest = { model: body.model, messages };
  if (body.stream === true) {
    request.stream = true;
    request.stream_options = { include_usage: true };
  }
  if (typeof body.max_output_tokens === "number") request.max_tokens = body.max_output_tokens;
  if (typeof body.temperature === "number") request.temperature = body.temperature;
  if (typeof body.top_p === "number") request.top_p = body.top_p;

  let choice = body.tool_choice;
  if (isObject(choice) && choice.type === "allowed_tools") {
    tools = allowedTools(choice, tools, context);
    choice = choice.mode;
  }
  if (isObject(choice)) {
    const name = selectedToolName(choice, context, "tool_choice");
    context.allowedTools = new Set([name]);
    request.tool_choice = { type: "function", function: { name } };
  } else if (choice === "required") {
    if (tools.length === 0) throw new RequestError(400, "tool_choice required needs at least one supported tool");
    request.tool_choice = "required";
  } else if (choice != null && choice !== "auto" && choice !== "none") {
    throw new RequestError(400, "unsupported tool_choice");
  }
  if (tools.length > 0 && choice !== "none") {
    request.tools = tools;
    if (body.parallel_tool_calls === false) request.parallel_tool_calls = false;
  }

  const effort = mapEffort(isObject(body.reasoning) ? body.reasoning.effort : undefined);
  if (effort !== undefined) request.reasoning_effort = effort;
  const format = isObject(body.text) ? body.text.format : undefined;
  if (isObject(format) && format.type === "json_schema" && isObject(format.schema)) {
    const name = typeof format.name === "string" ? format.name : "response";
    request.response_format = { type: "json_schema", json_schema: { name, schema: format.schema } };
  } else if (isObject(format) && format.type === "json_object") {
    request.response_format = { type: "json_object" };
  }
  return { request, context };
}

interface TextItem {
  index: number;
  id: string;
  text: string;
}

interface CallItem {
  /** The place in the output, or undefined before the call is announced. */
  index: number | undefined;
  id: string;
  callId: string;
  name: string;
  args: string;
}

/** Collects chat-completion deltas into a Responses reply, as stream events and as one object. */
export class ResponseBuilder {
  private readonly id = randomId("resp");
  private readonly createdAt = Math.floor(Date.now() / 1000);
  private readonly output: JsonObject[] = [];
  private readonly calls = new Map<number, CallItem>();
  private sequence = 0;
  private reasoning: TextItem | undefined;
  private message: TextItem | undefined;
  private finishReason: string | undefined;
  private totals: ChatUsage = NO_USAGE;

  constructor(
    private readonly model: string,
    private readonly context: ResponsesContext,
  ) {}

  /** True after the router sent a finish reason. */
  get complete(): boolean {
    return this.finishReason !== undefined;
  }

  get usage(): ChatUsage {
    return this.totals;
  }

  start(): SseEvent[] {
    const response = this.response("in_progress");
    return [this.event("response.created", { response }), this.event("response.in_progress", { response })];
  }

  push(delta: ChatDelta): SseEvent[] {
    const events: SseEvent[] = [];
    if (delta.usage !== undefined) this.totals = delta.usage;
    if (delta.finishReason !== undefined) this.finishReason = delta.finishReason;
    if (delta.reasoning !== undefined) {
      if (this.reasoning === undefined) {
        this.closeMessage(events);
        this.reasoning = { index: this.reserve(), id: randomId("rs"), text: "" };
        const where = { item_id: this.reasoning.id, output_index: this.reasoning.index, content_index: 0 };
        const item = { type: "reasoning", id: this.reasoning.id, summary: [], content: [] };
        events.push(this.event("response.output_item.added", { output_index: this.reasoning.index, item }));
        events.push(this.event("response.content_part.added", { ...where, part: { type: "reasoning_text", text: "" } }));
      }
      this.reasoning.text += delta.reasoning;
      events.push(
        this.event("response.reasoning_text.delta", {
          item_id: this.reasoning.id,
          output_index: this.reasoning.index,
          content_index: 0,
          delta: delta.reasoning,
        }),
      );
    }
    if (delta.content !== undefined) {
      if (this.message === undefined) {
        this.closeReasoning(events);
        this.message = { index: this.reserve(), id: randomId("msg"), text: "" };
        const where = { item_id: this.message.id, output_index: this.message.index, content_index: 0 };
        const item = { type: "message", id: this.message.id, role: "assistant", status: "in_progress", content: [] };
        events.push(this.event("response.output_item.added", { output_index: this.message.index, item }));
        events.push(this.event("response.content_part.added", { ...where, part: { type: "output_text", text: "", annotations: [] } }));
      }
      this.message.text += delta.content;
      events.push(
        this.event("response.output_text.delta", {
          item_id: this.message.id,
          output_index: this.message.index,
          content_index: 0,
          delta: delta.content,
        }),
      );
    }
    for (const fragment of delta.toolCalls ?? []) {
      let call = this.calls.get(fragment.index);
      if (call === undefined) {
        this.closeReasoning(events);
        this.closeMessage(events);
        call = { index: undefined, id: randomId("fc"), callId: fragment.id ?? randomId("call"), name: "", args: "" };
        this.calls.set(fragment.index, call);
      }
      let fresh = fragment.arguments ?? "";
      call.args += fresh;
      if (call.name === "") {
        if (!fragment.name) continue;
        call.name = fragment.name;
        this.announce(call, events);
        fresh = call.args;
      }
      // The input of a custom tool is inside the JSON arguments, so it is sent when they are whole.
      if (fresh !== "" && !this.isCustom(call)) {
        events.push(this.event("response.function_call_arguments.delta", { item_id: call.id, output_index: call.index, delta: fresh }));
      }
    }
    return events;
  }

  finish(): SseEvent[] {
    const events: SseEvent[] = [];
    // The token limit can cut off a call. A client must not run that call.
    const status = this.finishReason === "length" ? "incomplete" : "completed";
    this.closeReasoning(events);
    this.closeMessage(events, status);
    for (const call of this.calls.values()) {
      // A cutoff can arrive before the router names the tool. Preserve its partial
      // arguments in the response without announcing it for dispatch.
      const index = call.index ?? (status === "incomplete" ? this.reserve() : this.announce(call, events));
      const where = { item_id: call.id, output_index: index };
      const item = this.callItem(call, status, call.args);
      this.output[index] = item;
      // Codex dispatches output_item.done immediately, before it sees response.incomplete.
      // Keep partial calls in the terminal response without signaling that they are ready.
      if (status === "incomplete") continue;
      if (this.isCustom(call)) {
        events.push(this.event("response.custom_tool_call_input.delta", { ...where, delta: item.input }));
        events.push(this.event("response.custom_tool_call_input.done", { ...where, input: item.input }));
      } else {
        events.push(this.event("response.function_call_arguments.done", { ...where, arguments: call.args }));
      }
      events.push(this.event("response.output_item.done", { output_index: index, item }));
    }
    events.push(this.event(`response.${status}`, { response: this.response(status) }));
    return events;
  }

  fail(message: string): SseEvent[] {
    const response = { ...this.response("failed"), error: { code: "server_error", message } };
    return [this.event("response.failed", { response })];
  }

  /** The finished response object. Call it after `finish()`. */
  result(): JsonObject {
    return this.response(this.finishReason === "length" ? "incomplete" : "completed");
  }

  private reserve(): number {
    this.output.push({});
    return this.output.length - 1;
  }

  private event(type: string, fields: JsonObject): SseEvent {
    const data = { type, sequence_number: this.sequence, ...fields };
    this.sequence += 1;
    return { event: type, data };
  }

  /** Gives the call the next place in the output, so that clients get the places in order. */
  private announce(call: CallItem, events: SseEvent[]): number {
    if (this.context.allowedTools !== undefined && !this.context.allowedTools.has(call.name)) {
      throw new UpstreamError("the router returned a tool call outside the requested tool selection");
    }
    const index = this.reserve();
    call.index = index;
    events.push(this.event("response.output_item.added", { output_index: index, item: this.callItem(call, "in_progress", "") }));
    return index;
  }

  private isCustom(call: CallItem): boolean {
    return this.context.tools.get(call.name)?.kind === "custom";
  }

  private callItem(call: CallItem, status: string, args: string): JsonObject {
    const ref = this.context.tools.get(call.name);
    const item: JsonObject = { id: call.id, call_id: call.callId, name: ref?.name ?? call.name, status };
    if (ref?.namespace !== undefined) item.namespace = ref.namespace;
    return ref?.kind === "custom"
      ? { ...item, type: "custom_tool_call", input: customInput(args) }
      : { ...item, type: "function_call", arguments: args };
  }

  private closeReasoning(events: SseEvent[]): void {
    const open = this.reasoning;
    if (open === undefined) return;
    this.reasoning = undefined;
    const where = { item_id: open.id, output_index: open.index, content_index: 0 };
    const part = { type: "reasoning_text", text: open.text };
    const item = { type: "reasoning", id: open.id, summary: [], content: [part] };
    this.output[open.index] = item;
    events.push(this.event("response.reasoning_text.done", { ...where, text: open.text }));
    events.push(this.event("response.content_part.done", { ...where, part }));
    events.push(this.event("response.output_item.done", { output_index: open.index, item }));
  }

  private closeMessage(events: SseEvent[], status = "completed"): void {
    const open = this.message;
    if (open === undefined) return;
    this.message = undefined;
    const where = { item_id: open.id, output_index: open.index, content_index: 0 };
    const part = { type: "output_text", text: open.text, annotations: [] };
    const item = { type: "message", id: open.id, role: "assistant", status, content: [part] };
    this.output[open.index] = item;
    events.push(this.event("response.output_text.done", { ...where, text: open.text }));
    events.push(this.event("response.content_part.done", { ...where, part }));
    events.push(this.event("response.output_item.done", { output_index: open.index, item }));
  }

  private response(status: string): JsonObject {
    const done = status === "completed" || status === "incomplete";
    const usage = this.totals;
    return {
      id: this.id,
      object: "response",
      created_at: this.createdAt,
      status,
      model: this.model,
      output: done ? this.output : [],
      error: null,
      incomplete_details: status === "incomplete" ? { reason: "max_output_tokens" } : null,
      usage: done
        ? {
            input_tokens: usage.promptTokens,
            input_tokens_details: { cached_tokens: usage.cachedTokens },
            output_tokens: usage.completionTokens,
            output_tokens_details: { reasoning_tokens: usage.reasoningTokens },
            total_tokens: usage.promptTokens + usage.completionTokens,
          }
        : null,
    };
  }
}

function customInput(args: string): string {
  try {
    const parsed: unknown = JSON.parse(args);
    if (isObject(parsed) && typeof parsed.input === "string") return parsed.input;
  } catch {
    // The raw text is the best input left.
  }
  return args;
}

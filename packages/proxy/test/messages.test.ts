import { describe, expect, it } from "vitest";

import { RequestError, type ChatCompletion } from "../src/chat.js";
import { anthropicError, chatToMessage, MessageStream, messagesToChat } from "../src/messages.js";

const usage = { promptTokens: 100, cachedTokens: 60, completionTokens: 7, reasoningTokens: 3 };

function completion(fields: Partial<ChatCompletion>): ChatCompletion {
  return { reasoning: "", content: "", toolCalls: [], finishReason: "stop", stopString: undefined, usage, ...fields };
}

function refusal(body: unknown): RequestError {
  try {
    messagesToChat(body);
  } catch (error) {
    if (error instanceof RequestError) return error;
    throw error;
  }
  throw new Error("the request was accepted");
}

describe("messagesToChat", () => {
  it("translates a tool round trip of Claude Code", () => {
    const chat = messagesToChat({
      model: "glm-5.3",
      max_tokens: 32000,
      stream: true,
      system: [
        { type: "text", text: "x-anthropic-billing-header: cc_version=2.1.331; cc_entrypoint=cli;" },
        { type: "text", text: "You are an agent.", cache_control: { type: "ephemeral" } },
        { type: "text", text: "Follow the rules." },
      ],
      messages: [
        { role: "user", content: [{ type: "text", text: "<reminder>" }, { type: "text", text: "Read hello.txt" }] },
        { role: "system", content: "The sandbox is on." },
        { role: "system", content: [] },
        {
          role: "assistant",
          content: [
            { type: "thinking", thinking: "I will read the file.", signature: "" },
            { type: "redacted_thinking", data: "opaque" },
            { type: "tool_use", id: "toolu_1", name: "Read", input: { file_path: "hello.txt" } },
          ],
        },
        { role: "user", content: [{ type: "tool_result", tool_use_id: "toolu_1", content: "hello", cache_control: { type: "ephemeral" } }] },
      ],
      tools: [{ name: "Read", description: "Reads a file.", input_schema: { type: "object", properties: { file_path: { type: "string" } } } }],
      thinking: { type: "adaptive", display: "omitted" },
      output_config: { effort: "xhigh" },
      metadata: { user_id: "device" },
      context_management: { edits: [] },
    });

    expect(chat).toEqual({
      model: "glm-5.3",
      max_tokens: 32000,
      stream: true,
      stream_options: { include_usage: true },
      reasoning_effort: "max",
      messages: [
        { role: "system", content: "You are an agent.\n\nFollow the rules." },
        { role: "user", content: "<reminder>\n\nRead hello.txt" },
        { role: "system", content: "The sandbox is on." },
        {
          role: "assistant",
          content: null,
          reasoning: "I will read the file.",
          tool_calls: [{ id: "toolu_1", type: "function", function: { name: "Read", arguments: '{"file_path":"hello.txt"}' } }],
        },
        { role: "tool", tool_call_id: "toolu_1", content: "hello" },
      ],
      tools: [
        {
          type: "function",
          function: { name: "Read", description: "Reads a file.", parameters: { type: "object", properties: { file_path: { type: "string" } } } },
        },
      ],
    });
  });

  it("puts tool results before the other content of a user message", () => {
    const chat = messagesToChat({
      model: "m",
      messages: [
        {
          role: "user",
          content: [
            { type: "text", text: "Continue." },
            {
              type: "tool_result",
              tool_use_id: "toolu_2",
              content: [
                { type: "text", text: "line 1" },
                { type: "text", text: "line 2" },
                { type: "image", source: { type: "base64", media_type: "image/png", data: "AAAA" } },
              ],
            },
          ],
        },
      ],
    });
    expect(chat.messages).toEqual([
      { role: "tool", tool_call_id: "toolu_2", content: "line 1\nline 2" },
      {
        role: "user",
        content: [
          { type: "text", text: "Continue." },
          { type: "text", text: "Images returned by tool call toolu_2:" },
          { type: "image_url", image_url: { url: "data:image/png;base64,AAAA" } },
        ],
      },
    ]);
  });

  it("maps the tool choice", () => {
    const tools = [{ name: "a", input_schema: { type: "object" } }];
    const base = { model: "m", messages: [{ role: "user", content: "hi" }], tools };
    expect(messagesToChat({ ...base, tool_choice: { type: "auto" } }).tool_choice).toBeUndefined();
    expect(messagesToChat({ ...base, tool_choice: { type: "any", disable_parallel_tool_use: true } })).toMatchObject({
      tool_choice: "required",
      parallel_tool_calls: false,
    });
    expect(messagesToChat({ ...base, tool_choice: { type: "tool", name: "a" } }).tool_choice).toEqual({ type: "function", function: { name: "a" } });
    expect(messagesToChat({ ...base, tool_choice: { type: "none" } }).tools).toBeUndefined();
  });

  it("maps sampling fields and the output format", () => {
    const chat = messagesToChat({
      model: "m",
      messages: [{ role: "user", content: "hi" }],
      temperature: 0.2,
      top_p: 0.9,
      top_k: 40,
      stop_sequences: ["END"],
      output_config: { format: { type: "json_schema", schema: { type: "object" } } },
    });
    expect(chat).toMatchObject({ temperature: 0.2, top_p: 0.9, top_k: 40, stop: ["END"] });
    expect(chat.response_format).toEqual({ type: "json_schema", json_schema: { name: "response", schema: { type: "object" } } });
    expect(chat.stream).toBeUndefined();
  });

  it("turns reasoning off when the request asks for no thinking", () => {
    const base = { model: "m", messages: [{ role: "user", content: "hi" }], output_config: { effort: "high" } };
    // With no thinking field, an Anthropic model does not think.
    expect(messagesToChat(base).reasoning_effort).toBe("none");
    expect(messagesToChat({ ...base, thinking: { type: "disabled" } }).reasoning_effort).toBe("none");
    expect(messagesToChat({ ...base, thinking: { type: "adaptive" } }).reasoning_effort).toBe("high");
    expect(messagesToChat({ ...base, thinking: { type: "enabled", budget_tokens: 2000 }, output_config: {} }).reasoning_effort).toBeUndefined();
  });

  it("sends a short text in place of a document, in a tool result and in a message", () => {
    const pdf = { type: "base64", media_type: "application/pdf", data: "A".repeat(4096) };
    const chat = messagesToChat({
      model: "m",
      messages: [
        { role: "assistant", content: [{ type: "tool_use", id: "t", name: "Read", input: { file_path: "a.pdf" } }] },
        {
          role: "user",
          content: [
            { type: "tool_result", tool_use_id: "t", content: [{ type: "text", text: "PDF file read" }, { type: "document", source: pdf }] },
            { type: "document", title: "notes", source: { type: "text", media_type: "text/plain", data: "Plain notes." } },
            { type: "document", source: { type: "content", content: "String notes." } },
            { type: "document", source: { type: "content", content: [{ type: "text", text: "Block notes." }] } },
          ],
        },
      ],
    });
    expect(chat.messages[1]).toEqual({
      role: "tool",
      tool_call_id: "t",
      content: "PDF file read\n[Document (application/pdf, 3 KiB) not sent: this model reads text and images only. Extract the text with a tool to read it.]",
    });
    expect(chat.messages[2]).toEqual({ role: "user", content: "Plain notes.\n\nString notes.\n\nBlock notes." });
    expect(JSON.stringify(chat)).not.toContain("AAAA");
  });

  it("names tool search in the refusal, so that Claude Code retries without it", () => {
    const messages = [{ role: "user", content: "hi" }];
    const deferred = refusal({ model: "m", messages, tools: [{ name: "Placeholder", defer_loading: true }] });
    expect(deferred.status).toBe(400);
    expect(deferred.message).toContain("tool search");
    const reference = refusal({
      model: "m",
      messages: [{ role: "user", content: [{ type: "tool_result", tool_use_id: "t", content: [{ type: "tool_reference", tool_name: "x" }] }] }],
    });
    expect(reference.message).toContain("tool search");
  });

  it("refuses what the router cannot serve", () => {
    const messages = [{ role: "user", content: "hi" }];
    expect(refusal({ model: "m", messages, tools: [{ type: "web_search_20250305", name: "web_search" }] }).message).toContain("web_search_20250305");
    // This tool runs on the caller's side, so the refusal must not call it a server tool.
    const editor = refusal({ model: "m", messages, tools: [{ type: "text_editor_20250728", name: "str_replace_based_edit_tool" }] });
    expect(editor.message).toMatch(/"text_editor_20250728".*input_schema/);
    expect(editor.message).not.toContain("server tool");
    expect(refusal({ model: "m", messages: [{ role: "user", content: [{ type: "search_result", content: [] }] }] }).message).toContain("search_result");
    expect(refusal({ messages }).message).toContain("model");
    expect(refusal({ model: "m", messages: [{ role: "tool", content: "x" }] }).status).toBe(400);
    expect(refusal("text").status).toBe(400);
  });
});

describe("chatToMessage", () => {
  it("builds thinking, text and tool blocks", () => {
    const message = chatToMessage(
      completion({ reasoning: "Plan.", content: "Done.", toolCalls: [{ id: "call_1", name: "Read", arguments: '{"file_path":"a"}' }] }),
      "glm-5.3",
    );
    expect(message).toMatchObject({
      type: "message",
      role: "assistant",
      model: "glm-5.3",
      content: [
        { type: "thinking", thinking: "Plan.", signature: "" },
        { type: "text", text: "Done." },
        { type: "tool_use", id: "call_1", name: "Read", input: { file_path: "a" } },
      ],
      // The router ends a forced tool call with "stop".
      stop_reason: "tool_use",
      stop_sequence: null,
      usage: { input_tokens: 40, cache_read_input_tokens: 60, cache_creation_input_tokens: 0, output_tokens: 7 },
    });
  });

  it("names a stop sequence of the request that ended the reply", () => {
    const stop = (fields: Partial<ChatCompletion>) => {
      const { stop_reason, stop_sequence } = chatToMessage(completion({ content: "x", ...fields }), "m", ["END"]);
      return [stop_reason, stop_sequence];
    };
    expect(stop({ stopString: "END" })).toEqual(["stop_sequence", "END"]);
    // A model host can have stop strings of its own.
    expect(stop({ stopString: "<|end|>" })).toEqual(["end_turn", null]);
    expect(stop({})).toEqual(["end_turn", null]);
    expect(stop({ stopString: "END", toolCalls: [{ id: "c", name: "Read", arguments: "{}" }] })).toEqual(["tool_use", null]);
  });

  it("maps the stop reason and keeps arguments that are not JSON", () => {
    expect(chatToMessage(completion({ content: "x", finishReason: "length" }), "m").stop_reason).toBe("max_tokens");
    expect(chatToMessage(completion({ content: "x" }), "m").stop_reason).toBe("end_turn");
    // A tool call cut off by max_tokens has incomplete input: Claude Code must not run it.
    const cut = completion({ toolCalls: [{ id: "c", name: "Write", arguments: '{"content":"ab' }], finishReason: "length" });
    expect(chatToMessage(cut, "m").stop_reason).toBe("max_tokens");
    const broken = chatToMessage(completion({ toolCalls: [{ id: "c", name: "Read", arguments: '{"file_path":' }] }), "m");
    expect(broken.content).toEqual([{ type: "tool_use", id: "c", name: "Read", input: { _invalid_arguments: '{"file_path":' } }]);
    const empty = chatToMessage(completion({ toolCalls: [{ id: "c", name: "List", arguments: "" }] }), "m");
    expect(empty.content).toEqual([{ type: "tool_use", id: "c", name: "List", input: {} }]);
  });
});

describe("MessageStream", () => {
  it("emits Anthropic stream events in order", () => {
    const stream = new MessageStream("glm-5.3");
    const events = [
      ...stream.start(),
      ...stream.push({ reasoning: "Think" }),
      ...stream.push({ reasoning: "ing." }),
      ...stream.push({ content: "Hello" }),
      ...stream.push({ toolCalls: [{ index: 0, id: "call_a", name: "Read", arguments: '{"file_path":' }] }),
      ...stream.push({ toolCalls: [{ index: 0, arguments: '"a"}' }] }),
      ...stream.push({ toolCalls: [{ index: 1, id: "call_b", name: "List" }] }),
      ...stream.push({ finishReason: "tool_calls" }),
      ...stream.push({ usage }),
    ];
    expect(stream.complete).toBe(true);
    events.push(...stream.finish());

    const summary = events.map(({ event, data }) => {
      const block = data.content_block as { type: string } | undefined;
      const delta = data.delta as { type?: string } | undefined;
      return [event, data.index, block?.type ?? delta?.type].filter((part) => part !== undefined).join(" ");
    });
    expect(summary).toEqual([
      "message_start",
      "content_block_start 0 thinking",
      "content_block_delta 0 thinking_delta",
      "content_block_delta 0 thinking_delta",
      "content_block_stop 0",
      "content_block_start 1 text",
      "content_block_delta 1 text_delta",
      "content_block_stop 1",
      "content_block_start 2 tool_use",
      "content_block_delta 2 input_json_delta",
      "content_block_delta 2 input_json_delta",
      "content_block_stop 2",
      "content_block_start 3 tool_use",
      "content_block_stop 3",
      "message_delta",
      "message_stop",
    ]);
    expect(events[8]?.data.content_block).toEqual({ type: "tool_use", id: "call_a", name: "Read", input: {} });
    expect(events.at(-2)?.data).toEqual({
      type: "message_delta",
      delta: { stop_reason: "tool_use", stop_sequence: null },
      usage: { input_tokens: 40, cache_read_input_tokens: 60, cache_creation_input_tokens: 0, output_tokens: 7 },
    });
    expect(stream.usage).toEqual(usage);
  });

  it("reports max_tokens for a stream cut off inside a tool call", () => {
    const stream = new MessageStream("m");
    stream.start();
    stream.push({ toolCalls: [{ index: 0, id: "c", name: "Write", arguments: '{"content":"ab' }] });
    stream.push({ finishReason: "length" });
    expect(stream.finish().at(-2)?.data).toMatchObject({ delta: { stop_reason: "max_tokens" } });
  });

  it("names a stop sequence of the request that ended the stream", () => {
    const stream = new MessageStream("m", ["END"]);
    stream.push({ content: "x" });
    stream.push({ finishReason: "stop", stopString: "END" });
    stream.push({ usage });
    expect(stream.finish().at(-2)?.data).toMatchObject({ delta: { stop_reason: "stop_sequence", stop_sequence: "END" } });
  });

  it("is not complete before the router sends a finish reason", () => {
    const stream = new MessageStream("m");
    stream.push({ content: "partial" });
    expect(stream.complete).toBe(false);
  });

  it("serializes interleaved parallel calls without interrupting the first call", () => {
    const stream = new MessageStream("m");
    const first = stream.push({ toolCalls: [{ index: 0, id: "a", name: "A", arguments: '{"a":' }] });
    expect(first.map((event) => event.data)).toMatchObject([
      { type: "content_block_start", index: 0, content_block: { id: "a", name: "A" } },
      { type: "content_block_delta", index: 0, delta: { partial_json: '{"a":' } },
    ]);
    expect(stream.push({ toolCalls: [{ index: 1, id: "b", arguments: '{"b":' }] })).toEqual([]);
    expect(stream.push({ toolCalls: [{ index: 0, arguments: "1}" }, { index: 1, name: "B", arguments: "2}" }] })[0]?.data)
      .toMatchObject({ type: "content_block_delta", index: 0, delta: { partial_json: "1}" } });
    stream.push({ content: "Done.", finishReason: "tool_calls" });
    expect(stream.finish().map((event) => event.data)).toMatchObject([
      { type: "content_block_stop", index: 0 },
      { type: "content_block_start", index: 1, content_block: { id: "b", name: "B" } },
      { type: "content_block_delta", index: 1, delta: { partial_json: '{"b":2}' } },
      { type: "content_block_stop", index: 1 },
      { type: "content_block_start", index: 2, content_block: { type: "text" } },
      { type: "content_block_delta", index: 2, delta: { text: "Done." } },
      { type: "content_block_stop", index: 2 },
      { type: "message_delta", delta: { stop_reason: "tool_use" } },
      { type: "message_stop" },
    ]);
  });

  it("reports a failure as an Anthropic error event", () => {
    expect(new MessageStream("m").fail("cut")).toEqual([{ event: "error", data: { type: "error", error: { type: "api_error", message: "cut" } } }]);
  });
});

describe("anthropicError", () => {
  it("names the error type for the status", () => {
    expect(anthropicError(401, "x")).toEqual({ type: "error", error: { type: "authentication_error", message: "x" } });
    expect(anthropicError(429, "x").error).toMatchObject({ type: "rate_limit_error" });
    expect(anthropicError(503, "x").error).toMatchObject({ type: "api_error" });
    expect(anthropicError(422, "x").error).toMatchObject({ type: "invalid_request_error" });
  });
});

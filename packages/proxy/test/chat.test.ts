import { describe, expect, it } from "vitest";

import { errorMessage, mapEffort, parseChunk, parseCompletion, UpstreamError, withErrorCode } from "../src/chat.js";
import { sseData } from "../src/sse.js";

describe("parseChunk", () => {
  it("reads the chunk shapes of the router and ignores its extra fields", () => {
    // The padding field `p`, `token_ids` and `kv_transfer_params` come from the router's hosts.
    expect(parseChunk({ choices: [{ delta: { content: "", p: "abcdef", role: "assistant" }, finish_reason: null, index: 0 }], prompt_token_ids: null, usage: null })).toEqual({});
    expect(parseChunk({ choices: [{ delta: { p: "abc", reasoning: "I" }, finish_reason: null, token_ids: null }], kv_transfer_params: null })).toEqual({ reasoning: "I" });
    expect(parseChunk({ choices: [{ delta: { reasoning_content: "old name" } }] })).toEqual({ reasoning: "old name" });
    expect(parseChunk({ choices: [{ delta: { content: "pong", p: "abc" }, finish_reason: null }] })).toEqual({ content: "pong" });
    expect(parseChunk({ choices: [{ delta: { p: "abc" }, finish_reason: "tool_calls", stop_reason: 163586 }] })).toEqual({ finishReason: "tool_calls" });
    expect(parseChunk({ choices: [{ delta: { p: "abc" }, finish_reason: "stop", stop_reason: "END" }] })).toEqual({ finishReason: "stop", stopString: "END" });
  });

  it("reads tool call fragments", () => {
    const first = { index: 1, id: "chatcmpl-tool-1", type: "function", function: { name: "get_time", arguments: '{"city": "Paris"}' } };
    expect(parseChunk({ choices: [{ delta: { content: null, tool_calls: [first] } }] })).toEqual({
      toolCalls: [{ index: 1, id: "chatcmpl-tool-1", name: "get_time", arguments: '{"city": "Paris"}' }],
    });
    expect(parseChunk({ choices: [{ delta: { tool_calls: [{ function: { arguments: "}" } }] } }] })).toEqual({ toolCalls: [{ index: 0, arguments: "}" }] });
  });

  it("reads the usage chunk that has no choice", () => {
    const usage = { prompt_tokens: 204, total_tokens: 574, completion_tokens: 370, prompt_tokens_details: { cached_tokens: 128 }, completion_tokens_details: { reasoning_tokens: 321 } };
    expect(parseChunk({ choices: [], usage })).toEqual({ usage: { promptTokens: 204, cachedTokens: 128, completionTokens: 370, reasoningTokens: 321 } });
  });

  it("raises an error that the router reports inside a stream", () => {
    expect(() => parseChunk({ error: { message: "The engine stopped." } })).toThrow("The engine stopped.");
    expect(() => parseChunk({ error: { message: "The engine stopped." } })).toThrow(UpstreamError);
    expect(() => parseChunk("text")).toThrow(UpstreamError);
  });
});

describe("parseCompletion", () => {
  it("reads a reply with reasoning and tool calls", () => {
    const message = {
      role: "assistant",
      content: null,
      refusal: null,
      reasoning: "I call the tool.",
      tool_calls: [{ id: "chatcmpl-tool-1", type: "function", function: { name: "get_time", arguments: '{"city": "UTC"}' } }],
    };
    expect(parseCompletion({ choices: [{ message, finish_reason: "tool_calls" }], usage: { prompt_tokens: 10, completion_tokens: 5 }, prompt_text: null })).toEqual({
      reasoning: "I call the tool.",
      content: "",
      toolCalls: [{ id: "chatcmpl-tool-1", name: "get_time", arguments: '{"city": "UTC"}' }],
      finishReason: "tool_calls",
      stopString: undefined,
      usage: { promptTokens: 10, cachedTokens: 0, completionTokens: 5, reasoningTokens: 0 },
    });
    expect(parseCompletion({ choices: [{ message: { content: "x" }, finish_reason: "stop", stop_reason: "END" }] }).stopString).toBe("END");
  });

  it("refuses a body with no message", () => {
    expect(() => parseCompletion({ choices: [] })).toThrow(UpstreamError);
    expect(() => parseCompletion(null)).toThrow(UpstreamError);
  });
});

describe("mapEffort", () => {
  it("maps each level to one the router's models accept", () => {
    expect(["none", "minimal", "low", "medium", "high", "xhigh", "max"].map(mapEffort)).toEqual(["none", "low", "low", "medium", "high", "max", "max"]);
    expect(mapEffort("auto")).toBeUndefined();
    expect(mapEffort(undefined)).toBeUndefined();
  });
});

describe("errorMessage", () => {
  it("finds the message in the error shapes of the router", () => {
    expect(errorMessage({ error: { message: "a" } }, "f")).toBe("a");
    expect(errorMessage({ error: "b" }, "f")).toBe("b");
    expect(errorMessage({ detail: "c" }, "f")).toBe("c");
    expect(errorMessage(undefined, "f")).toBe("f");
  });
});

describe("withErrorCode", () => {
  it("adds only a code or a type that the router defines", () => {
    expect(withErrorCode("failed", { error: { code: "model_not_found", type: "invalid_request_error", message: "m" } })).toBe("failed (model_not_found)");
    expect(withErrorCode("failed", { error: { code: null, type: "server_error" } })).toBe("failed (server_error)");
    expect(withErrorCode("failed", { error: { code: 400, type: "text of the request" } })).toBe("failed");
    expect(withErrorCode("failed", { error: "server_error" })).toBe("failed");
    expect(withErrorCode("failed", undefined)).toBe("failed");
  });
});

describe("sseData", () => {
  async function read(pieces: string[]): Promise<string[]> {
    const encoder = new TextEncoder();
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        for (const piece of pieces) controller.enqueue(encoder.encode(piece));
        controller.close();
      },
    });
    const out: string[] = [];
    for await (const data of sseData(body)) out.push(data);
    return out;
  }

  it("joins events that arrive in pieces", async () => {
    expect(await read(['data: {"a"', ':1}\n', "\ndata: [DO", "NE]\n\n"])).toEqual(['{"a":1}', "[DONE]"]);
  });

  it("reads CRLF lines, comments, multi-line data and a last event with no blank line", async () => {
    expect(await read([": keepalive\r\n\r\nevent: x\r\ndata: one\r\ndata: two\r\n\r\ndata:three"])).toEqual(["one\ntwo", "three"]);
  });

  it("keeps a multi-byte character that is split between two pieces", async () => {
    const bytes = new TextEncoder().encode("data: é\n\n");
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(bytes.slice(0, 7));
        controller.enqueue(bytes.slice(7));
        controller.close();
      },
    });
    const out: string[] = [];
    for await (const data of sseData(body)) out.push(data);
    expect(out).toEqual(["é"]);
  });
});

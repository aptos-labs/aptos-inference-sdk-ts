import { describe, expect, it } from "vitest";

import { RequestError } from "../src/chat.js";
import { ResponseBuilder, responsesToChat, type ResponsesContext } from "../src/responses.js";

const usage = { promptTokens: 100, cachedTokens: 60, completionTokens: 7, reasoningTokens: 3 };

function refusal(body: unknown): RequestError {
  try {
    responsesToChat(body);
  } catch (error) {
    if (error instanceof RequestError) return error;
    throw error;
  }
  throw new Error("the request was accepted");
}

const codexTools = [
  { type: "function", name: "exec_command", description: "Runs a command.", strict: false, parameters: { type: "object", properties: { cmd: { type: "string" } } } },
  {
    type: "namespace",
    name: "multi_agent_v1",
    description: "Sub-agents.",
    tools: [{ type: "function", name: "close_agent", description: "Closes an agent.", parameters: { type: "object" } }],
  },
  { type: "custom", name: "apply_patch", description: "Edits files.", format: { type: "grammar", syntax: "lark", definition: "start: patch" } },
  { type: "web_search", external_web_access: false },
];

describe("responsesToChat", () => {
  it("translates a tool round trip of Codex", () => {
    const { request, context } = responsesToChat({
      model: "glm-5.3",
      stream: true,
      store: false,
      instructions: "",
      tool_choice: "auto",
      parallel_tool_calls: true,
      reasoning: { summary: "auto" },
      include: ["reasoning.encrypted_content"],
      prompt_cache_key: "session",
      client_metadata: { installation: "id" },
      tools: codexTools,
      input: [
        { type: "message", role: "developer", content: [{ type: "input_text", text: "You are a coding agent." }] },
        { type: "message", role: "user", content: [{ type: "input_text", text: "<environment_context>" }] },
        { type: "message", role: "user", content: [{ type: "input_text", text: "Run echo hi." }] },
        { type: "reasoning", id: "rs_1", summary: [], content: [{ type: "reasoning_text", text: "I will run echo." }], encrypted_content: null },
        { type: "function_call", id: "fc_1", call_id: "call_1", name: "exec_command", arguments: '{"cmd":"echo hi"}', status: "completed" },
        { type: "function_call", id: "fc_2", call_id: "call_2", name: "close_agent", namespace: "multi_agent_v1", arguments: '{"target":"a"}' },
        { type: "function_call_output", call_id: "call_1", output: "hi\n" },
        { type: "function_call_output", call_id: "call_2", output: { content: "closed", success: true } },
        { type: "reasoning", id: "rs_2", summary: [{ type: "summary_text", text: "Report." }] },
        { type: "message", role: "assistant", content: [{ type: "output_text", text: "The output is hi." }] },
        { type: "custom_tool_call", call_id: "call_3", name: "apply_patch", input: "*** Begin Patch" },
        { type: "custom_tool_call_output", call_id: "call_3", output: "Done" },
      ],
    });

    expect(request).toEqual({
      model: "glm-5.3",
      stream: true,
      stream_options: { include_usage: true },
      messages: [
        { role: "system", content: "You are a coding agent." },
        { role: "user", content: "<environment_context>" },
        { role: "user", content: "Run echo hi." },
        {
          role: "assistant",
          content: null,
          reasoning: "I will run echo.",
          tool_calls: [
            { id: "call_1", type: "function", function: { name: "exec_command", arguments: '{"cmd":"echo hi"}' } },
            { id: "call_2", type: "function", function: { name: "multi_agent_v1__close_agent", arguments: '{"target":"a"}' } },
          ],
        },
        { role: "tool", tool_call_id: "call_1", content: "hi\n" },
        { role: "tool", tool_call_id: "call_2", content: "closed" },
        {
          role: "assistant",
          content: "The output is hi.",
          reasoning: "Report.",
          tool_calls: [{ id: "call_3", type: "function", function: { name: "apply_patch", arguments: '{"input":"*** Begin Patch"}' } }],
        },
        { role: "tool", tool_call_id: "call_3", content: "Done" },
      ],
      tools: [
        { type: "function", function: { name: "exec_command", description: "Runs a command.", parameters: { type: "object", properties: { cmd: { type: "string" } } } } },
        { type: "function", function: { name: "multi_agent_v1__close_agent", description: "Closes an agent.", parameters: { type: "object" } } },
        {
          type: "function",
          function: {
            name: "apply_patch",
            description: "Edits files.\n\nThe input must follow this lark grammar:\nstart: patch",
            parameters: {
              type: "object",
              properties: { input: { type: "string", description: "The raw text input of the tool." } },
              required: ["input"],
              additionalProperties: false,
            },
          },
        },
      ],
    });
    expect(context.dropped).toEqual(["web_search"]);
    expect(context.tools.get("multi_agent_v1__close_agent")).toEqual({ kind: "function", name: "close_agent", namespace: "multi_agent_v1" });
  });

  it("accepts a plain string input with instructions", () => {
    const { request } = responsesToChat({ model: "m", instructions: "Be terse.", input: "Hello", max_output_tokens: 50, temperature: 0, top_p: 1 });
    expect(request).toEqual({
      model: "m",
      messages: [
        { role: "system", content: "Be terse." },
        { role: "user", content: "Hello" },
      ],
      max_tokens: 50,
      temperature: 0,
      top_p: 1,
    });
  });

  it("starts a new assistant message at each reasoning item", () => {
    const { request } = responsesToChat({
      model: "m",
      input: [
        { role: "user", content: "Go." },
        { type: "message", role: "assistant", content: [{ type: "output_text", text: "First." }] },
        { type: "reasoning", content: [{ type: "reasoning_text", text: "Next step." }] },
        { type: "function_call", call_id: "c", name: "f", arguments: "{}" },
        { type: "function_call_output", call_id: "c", output: [{ type: "input_text", text: "ok" }, { type: "input_image", image_url: "data:image/png;base64,AAAA" }] },
      ],
    });
    expect(request.messages).toEqual([
      { role: "user", content: "Go." },
      { role: "assistant", content: "First." },
      { role: "assistant", content: null, reasoning: "Next step.", tool_calls: [{ id: "c", type: "function", function: { name: "f", arguments: "{}" } }] },
      { role: "tool", tool_call_id: "c", content: "ok" },
      {
        role: "user",
        content: [
          { type: "text", text: "Images returned by tool call c:" },
          { type: "image_url", image_url: { url: "data:image/png;base64,AAAA" } },
        ],
      },
    ]);
  });

  it("maps tool choice, effort and the text format", () => {
    const base = { model: "m", input: "hi", tools: codexTools };
    expect(responsesToChat({ ...base, tool_choice: "required", parallel_tool_calls: false }).request).toMatchObject({
      tool_choice: "required",
      parallel_tool_calls: false,
    });
    const named = responsesToChat({ ...base, tool_choice: { type: "function", name: "close_agent", namespace: "multi_agent_v1" } });
    expect(named.request.tool_choice).toEqual({ type: "function", function: { name: "multi_agent_v1__close_agent" } });
    const custom = responsesToChat({ ...base, tool_choice: { type: "custom", name: "apply_patch" } });
    expect(custom.request.tool_choice).toEqual({ type: "function", function: { name: "apply_patch" } });
    expect(() => new ResponseBuilder("m", custom.context).push({ toolCalls: [{ index: 0, name: "exec_command" }] }))
      .toThrow("outside the requested tool selection");
    expect(responsesToChat({ ...base, tool_choice: "none" }).request.tools).toBeUndefined();
    expect(responsesToChat({ ...base, reasoning: { effort: "minimal" } }).request.reasoning_effort).toBe("low");
    expect(responsesToChat({ ...base, reasoning: { effort: "none" } }).request.reasoning_effort).toBe("none");
    expect(responsesToChat({ ...base, reasoning: { summary: "auto" } }).request.reasoning_effort).toBeUndefined();
    const format = { type: "json_schema", name: "answer", schema: { type: "object" }, strict: true };
    expect(responsesToChat({ ...base, text: { format } }).request.response_format).toEqual({
      type: "json_schema",
      json_schema: { name: "answer", schema: { type: "object" } },
    });
  });

  it("puts images after all parallel tool replies and before the next message", () => {
    const image = { type: "input_image", image_url: "data:image/png;base64,AAAA" };
    const { request } = responsesToChat({
      model: "m",
      input: [
        { type: "function_call", call_id: "a", name: "f", arguments: "{}" },
        { type: "custom_tool_call", call_id: "b", name: "g", input: "x" },
        { type: "function_call_output", call_id: "a", output: [image] },
        { type: "custom_tool_call_output", call_id: "b", output: [{ type: "input_text", text: "ok" }, image] },
        { role: "assistant", content: "Done." },
      ],
    });
    expect(request.messages.slice(1)).toEqual([
      { role: "tool", tool_call_id: "a", content: "" },
      { role: "tool", tool_call_id: "b", content: "ok" },
      {
        role: "user",
        content: [
          { type: "text", text: "Images returned by tool call a:" }, { type: "image_url", image_url: { url: image.image_url } },
          { type: "text", text: "Images returned by tool call b:" }, { type: "image_url", image_url: { url: image.image_url } },
        ],
      },
      { role: "assistant", content: "Done." },
    ]);
  });

  it.each(["auto", "required"])("limits tool choice to the allowed definitions in %s mode", (mode) => {
    const choice = { type: "allowed_tools", mode, tools: [
      { type: "function", namespace: "multi_agent_v1", name: "close_agent" }, { type: "custom", name: "apply_patch" },
    ] };
    const base = { model: "m", input: "hi", tools: codexTools };
    const { request, context } = responsesToChat({ ...base, tool_choice: choice });
    expect(request.tools?.map((tool) => tool.function.name)).toEqual(["multi_agent_v1__close_agent", "apply_patch"]);
    expect(request.tool_choice ?? "auto").toBe(mode);
    const permitted = new ResponseBuilder("m", context);
    permitted.push({ toolCalls: [{ index: 0, name: "multi_agent_v1__close_agent", arguments: "{}" }], finishReason: "tool_calls" });
    permitted.finish();
    expect(permitted.result().output).toMatchObject([{ type: "function_call", namespace: "multi_agent_v1", name: "close_agent" }]);
    const excluded = new ResponseBuilder("m", context);
    expect(() => excluded.push({ toolCalls: [{ index: 0, name: "exec_command" }] })).toThrow("outside the requested tool selection");
  });

  it("rejects invalid or untranslatable allowed_tools selections", () => {
    const base = { model: "m", input: "hi", tools: codexTools };
    for (const tools of [[], [{ type: "web_search" }], [{ type: "function", name: "missing" }], [{ type: "function", name: "apply_patch" }]]) {
      expect(refusal({ ...base, tool_choice: { type: "allowed_tools", mode: "required", tools } }).status).toBe(400);
    }
    expect(refusal({ ...base, tool_choice: { type: "allowed_tools", mode: "bad", tools: [codexTools[0]] } }).status).toBe(400);
  });

  it("selects a namespaced custom tool and replays its output under the same chat function name", () => {
    const choice = { type: "custom", name: "patch", namespace: "editor" };
    const base = { model: "m", input: "hi", tools: [{ type: "namespace", name: "editor", tools: [{ type: "custom", name: "patch" }] }] };
    const { request, context } = responsesToChat({ ...base, tool_choice: choice });
    expect(request.tool_choice).toEqual({ type: "function", function: { name: "editor__patch" } });
    expect(request.tools?.map((tool) => tool.function.name)).toEqual(["editor__patch"]);
    expect(responsesToChat({ ...base, tool_choice: { type: "allowed_tools", mode: "required", tools: [choice] } }).request.tool_choice)
      .toBe("required");
    const builder = new ResponseBuilder("m", context);
    builder.push({ toolCalls: [{ index: 0, id: "c", name: "editor__patch", arguments: '{"input":"an edit"}' }], finishReason: "tool_calls" });
    builder.finish();
    const input = [...builder.result().output as unknown[], { type: "custom_tool_call_output", call_id: "c", output: "ok" }];
    expect(responsesToChat({ ...base, input }).request.messages).toMatchObject([
      { role: "assistant", tool_calls: [{ id: "c", function: { name: "editor__patch", arguments: '{"input":"an edit"}' } }] },
      { role: "tool", tool_call_id: "c", content: "ok" },
    ]);
  });

  it("refuses tool definitions that would map different tools to the same function name", () => {
    const tools = [
      { type: "function", name: "editor__patch" },
      { type: "namespace", name: "editor", tools: [{ type: "custom", name: "patch" }] },
    ];
    expect(refusal({ model: "m", input: "hi", tools }).status).toBe(400);
  });

  it("rejects unsupported forced choices even when no tools can be translated", () => {
    const hosted = { type: "web_search" };
    const local = { type: "function", name: "read" };
    for (const tools of [[hosted], [hosted, local], []]) {
      expect(refusal({ model: "m", input: "hi", tools, tool_choice: hosted }).status).toBe(400);
    }
    for (const tools of [[], [hosted]]) {
      expect(refusal({ model: "m", input: "hi", tools, tool_choice: "required" }).status).toBe(400);
    }
    const base = { model: "m", input: "hi", tools: [hosted, local] };
    expect(refusal({ ...base, tool_choice: { type: "function", name: "missing" } }).status).toBe(400);
    expect(refusal({ ...base, tool_choice: { type: "custom", name: "read" } }).status).toBe(400);
    expect(responsesToChat({ ...base, tool_choice: "auto" }).request.tools?.map((tool) => tool.function.name)).toEqual(["read"]);
  });

  it("refuses what it cannot translate", () => {
    expect(refusal({ model: "m", input: "hi", previous_response_id: "resp_1" }).message).toContain("previous_response_id");
    expect(refusal({ model: "m", input: [{ type: "local_shell_call", call_id: "c" }] }).message).toContain("local_shell_call");
    expect(refusal({ model: "m", input: [{ role: "user", content: [{ type: "input_file", file_id: "f" }] }] }).message).toContain("input_file");
    expect(refusal({ model: "m", input: [{ type: "function_call", name: "f", arguments: "{}" }] }).message).toContain("call_id");
    expect(refusal({ model: "m" }).status).toBe(400);
    expect(refusal({ input: "hi" }).message).toContain("model");
  });
});

describe("ResponseBuilder", () => {
  function context(): ResponsesContext {
    return responsesToChat({ model: "m", input: "hi", tools: codexTools }).context;
  }

  it("emits Responses stream events and the final object", () => {
    const builder = new ResponseBuilder("glm-5.3", context());
    const events = [
      ...builder.start(),
      ...builder.push({ reasoning: "Think" }),
      ...builder.push({ reasoning: "ing." }),
      ...builder.push({ content: "Hello" }),
      ...builder.push({ toolCalls: [{ index: 0, id: "call_a", name: "multi_agent_v1__close_agent", arguments: '{"target":' }] }),
      ...builder.push({ toolCalls: [{ index: 1, id: "call_b", name: "apply_patch", arguments: '{"input":"*** Begin' }] }),
      ...builder.push({ toolCalls: [{ index: 0, arguments: '"a"}' }] }),
      ...builder.push({ toolCalls: [{ index: 1, arguments: ' Patch"}' }] }),
      ...builder.push({ finishReason: "tool_calls", usage }),
    ];
    expect(builder.complete).toBe(true);
    events.push(...builder.finish());

    expect(events.map((event) => `${event.event} ${String(event.data.output_index ?? "")}`.trim())).toEqual([
      "response.created",
      "response.in_progress",
      "response.output_item.added 0",
      "response.content_part.added 0",
      "response.reasoning_text.delta 0",
      "response.reasoning_text.delta 0",
      "response.reasoning_text.done 0",
      "response.content_part.done 0",
      "response.output_item.done 0",
      "response.output_item.added 1",
      "response.content_part.added 1",
      "response.output_text.delta 1",
      "response.output_text.done 1",
      "response.content_part.done 1",
      "response.output_item.done 1",
      "response.output_item.added 2",
      "response.function_call_arguments.delta 2",
      "response.output_item.added 3",
      "response.function_call_arguments.delta 2",
      "response.function_call_arguments.done 2",
      "response.output_item.done 2",
      "response.custom_tool_call_input.delta 3",
      "response.custom_tool_call_input.done 3",
      "response.output_item.done 3",
      "response.completed",
    ]);
    expect(events.map((event) => event.data.sequence_number)).toEqual(events.map((_, index) => index));
    expect(events.every((event) => event.data.type === event.event)).toBe(true);

    const response = builder.result();
    expect(response).toMatchObject({
      object: "response",
      status: "completed",
      model: "glm-5.3",
      error: null,
      incomplete_details: null,
      output: [
        { type: "reasoning", summary: [], content: [{ type: "reasoning_text", text: "Thinking." }] },
        { type: "message", role: "assistant", status: "completed", content: [{ type: "output_text", text: "Hello", annotations: [] }] },
        { type: "function_call", call_id: "call_a", name: "close_agent", namespace: "multi_agent_v1", arguments: '{"target":"a"}', status: "completed" },
        { type: "custom_tool_call", call_id: "call_b", name: "apply_patch", input: "*** Begin Patch", status: "completed" },
      ],
      usage: {
        input_tokens: 100,
        input_tokens_details: { cached_tokens: 60 },
        output_tokens: 7,
        output_tokens_details: { reasoning_tokens: 3 },
        total_tokens: 107,
      },
    });
    expect(events.at(-1)?.data.response).toEqual(response);
    expect(builder.usage).toEqual(usage);
  });

  it("marks a reply cut by the token limit as incomplete", () => {
    const builder = new ResponseBuilder("m", context());
    builder.push({ content: "partial", finishReason: "length" });
    const events = builder.finish();
    expect(events.at(-1)?.event).toBe("response.incomplete");
    expect(builder.result()).toMatchObject({
      status: "incomplete",
      incomplete_details: { reason: "max_output_tokens" },
      output: [{ type: "message", status: "incomplete" }],
    });
  });

  it("keeps output-limited calls in the incomplete response without signaling dispatch", () => {
    const builder = new ResponseBuilder("m", context());
    builder.push({ content: "I will edit." });
    builder.push({ toolCalls: [{ index: 0, id: "a", name: "exec_command", arguments: '{"cmd":"echo"}' }] });
    builder.push({ toolCalls: [{ index: 1, id: "b", name: "apply_patch", arguments: '{"input":"*** Be' }], finishReason: "length" });
    const final = builder.finish();
    const calls = [
      { type: "function_call", call_id: "a", status: "incomplete" },
      { type: "custom_tool_call", call_id: "b", status: "incomplete" },
    ];
    // Even a call with syntactically complete arguments must not be dispatched.
    expect(final.map((event) => event.event)).toEqual(["response.incomplete"]);
    expect(final[0]?.data.response).toEqual(builder.result());
    // The message was finished when the first call began.
    expect(builder.result().output).toMatchObject([{ type: "message", status: "completed" }, ...calls]);
  });

  it("ends an incomplete forced call even if the router never sent its name", () => {
    const { context } = responsesToChat({ model: "m", input: "hi", tools: codexTools, tool_choice: { type: "function", name: "exec_command" } });
    const builder = new ResponseBuilder("m", context);
    expect(builder.push({ toolCalls: [{ index: 0, id: "a", arguments: "{" }], finishReason: "length" })).toEqual([]);
    expect(builder.finish().map((event) => event.event)).toEqual(["response.incomplete"]);
    expect(builder.result().output).toMatchObject([{ call_id: "a", arguments: "{", status: "incomplete" }]);
  });

  it("numbers the output items in the order it announces them", () => {
    const builder = new ResponseBuilder("m", context());
    const events = [
      ...builder.push({ toolCalls: [{ index: 0, id: "a", arguments: "{" }] }),
      ...builder.push({ toolCalls: [{ index: 1, id: "b", name: "apply_patch" }] }),
      ...builder.push({ toolCalls: [{ index: 2, id: "c", name: "exec_command" }] }),
      ...builder.push({ toolCalls: [{ index: 0, arguments: "}" }], finishReason: "tool_calls" }),
      ...builder.finish(),
    ];
    const added = events.filter((event) => event.event === "response.output_item.added");
    // The router never named the first call, so the builder announces it last.
    expect(added.map((event) => [event.data.output_index, (event.data.item as { call_id: string }).call_id])).toEqual([
      [0, "b"],
      [1, "c"],
      [2, "a"],
    ]);
    expect(builder.result().output).toMatchObject([{ call_id: "b" }, { call_id: "c" }, { call_id: "a", name: "", arguments: "{}" }]);
  });

  it("passes a tool name the request did not define as a function call", () => {
    const builder = new ResponseBuilder("m", context());
    builder.push({ toolCalls: [{ index: 0, id: "c", name: "unknown_tool", arguments: "{}" }], finishReason: "tool_calls" });
    builder.finish();
    expect(builder.result().output).toMatchObject([{ type: "function_call", name: "unknown_tool", arguments: "{}" }]);
  });

  it("reports a failure as response.failed", () => {
    const [event] = new ResponseBuilder("m", context()).fail("cut");
    expect(event?.event).toBe("response.failed");
    expect(event?.data.response).toMatchObject({ status: "failed", error: { code: "server_error", message: "cut" } });
  });
});

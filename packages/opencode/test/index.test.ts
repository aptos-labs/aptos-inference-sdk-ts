import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

import { afterEach, beforeEach, expect, it, vi } from "vitest";

const created: unknown[] = [];
const secureFetch = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) =>
  Response.json({
    id: "chat-1",
    object: "chat.completion",
    created: 0,
    model: "glm-5.3",
    choices: [{ index: 0, message: { role: "assistant", content: "hello" }, finish_reason: "stop" }],
    usage: { prompt_tokens: 3, completion_tokens: 1, total_tokens: 4 },
  }),
);

vi.mock("@aptos-labs/inference-sdk", () => ({
  SecureClient: class {
    readonly baseURL = "https://router.test/v1";
    readonly fetch = secureFetch;
    constructor(options: unknown) {
      created.push(options);
    }
  },
}));

const plugin = await import("../src/index.js");
const prompt = [{ role: "user" as const, content: [{ type: "text" as const, text: "hi" }] }];

beforeEach(() => {
  created.length = 0;
  secureFetch.mockClear();
});

afterEach(() => {
  Reflect.deleteProperty(process.versions, "bun");
});

it("loads the built provider through the Node entrypoint resolver used by OpenCode", async () => {
  const require = createRequire(new URL("../package.json", import.meta.url));
  const entry = require.resolve("@aptos-labs/inference-opencode");
  const provider = await import(pathToFileURL(entry).href);
  expect(Object.keys(provider).filter((name) => name.startsWith("create"))).toEqual(["createAptosInference"]);
  expect(typeof provider.createAptosInference).toBe("function");
});

it("sends requests through SecureClient and never through the fetch that OpenCode passes", async () => {
  const foreign = vi.fn();
  const options = { name: "aptos", apiKey: "router-key", headers: { "x-extra": "1" }, fetch: foreign };
  const model = plugin.createAptosInference(options).languageModel("glm-5.3");
  expect(model.specificationVersion).toBe("v3");
  const result = await model.doGenerate({ prompt });

  expect(foreign).not.toHaveBeenCalled();
  expect(secureFetch).toHaveBeenCalledTimes(1);
  const [url, init] = secureFetch.mock.calls[0]!;
  expect(String(url)).toBe("https://router.test/v1/chat/completions");
  expect(JSON.parse(String(init?.body))).toMatchObject({ model: "glm-5.3", messages: [{ role: "user", content: "hi" }] });
  expect(new Headers(init?.headers).get("x-extra")).toBe("1");
  expect(result.content).toEqual([{ type: "text", text: "hello" }]);
  expect(created).toEqual([{ transport: "tls", apiKey: "router-key" }]);
});

it("passes the connection settings to SecureClient", () => {
  const digest = "a".repeat(64);
  plugin.createAptosInference({
    apiKey: "router-key",
    enclaveURL: "https://router.example",
    configRepo: "owner/repo@v1",
    releaseDigests: [digest],
    aptosTransport: "ehbp",
    relayURL: "https://relay.example",
  });
  expect(created).toEqual([
    {
      transport: "ehbp",
      apiKey: "router-key",
      enclaveURL: "https://router.example",
      configRepo: "owner/repo@v1",
      releaseDigests: [digest],
      relayURL: "https://relay.example",
    },
  ]);
});

it("accepts the old OpenCode 1.x transport option and gives aptosTransport precedence", () => {
  plugin.createAptosInference({ transport: "ehbp" });
  plugin.createAptosInference({ transport: "tls", aptosTransport: "ehbp" });
  expect(created).toEqual([{ transport: "ehbp" }, { transport: "ehbp" }]);
});

it("keeps OpenCode's connection transport independent of the Aptos transport", () => {
  plugin.createAptosInference({ transport: "http" });
  plugin.createAptosInference({ transport: "websocket", aptosTransport: "ehbp" });
  expect(created).toEqual([{ transport: "tls" }, { transport: "ehbp" }]);
});

it("uses ehbp under Bun and tls under Node.js", () => {
  plugin.createAptosInference();
  Object.defineProperty(process.versions, "bun", { value: "1.4.5", configurable: true });
  plugin.createAptosInference();
  expect(created).toEqual([{ transport: "tls" }, { transport: "ehbp" }]);
});

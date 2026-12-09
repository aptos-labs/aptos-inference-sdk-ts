import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, expect, it, vi } from "vitest";

const router = vi.hoisted(() => ({ respond: (_url: string): Response => new Response("{}"), servers: [] as Server[] }));

vi.mock("@aptos-labs/inference-sdk", () => ({
  SecureClient: class {
    baseURL = "https://router.example/v1";
    ready = async () => undefined;
    getVerificationDocument = () => ({ enclaveHost: "router.example", releaseTag: "v1", releaseDigest: "ee" });
    fetch = async (url: string) => (url.endsWith("/models") ? new Response(JSON.stringify({ data: [{ id: "glm-5.3" }] })) : router.respond(url));
    reset = () => undefined;
  },
}));

vi.mock("../src/server.js", async (original) => {
  const actual = await original<typeof import("../src/server.js")>();
  const createProxy: typeof actual.createProxy = (options) => {
    const server = actual.createProxy(options);
    router.servers.push(server);
    return server;
  };
  return { ...actual, createProxy };
});

let root: string;
let printed: string[];

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "proxy-cli-test-"));
  mkdirSync(join(root, "bin"));
  mkdirSync(join(root, "tmp"));
  vi.stubEnv("TMPDIR", join(root, "tmp"));
  // Only the stand-ins: a test must not start the real tool.
  vi.stubEnv("PATH", join(root, "bin"));
  vi.stubEnv("APTOS_INFERENCE_API_KEY", "router-key");
  printed = [];
  vi.spyOn(console, "error").mockImplementation((line: string) => void printed.push(line));
  vi.resetModules();
});

afterEach(() => {
  for (const server of router.servers.splice(0)) server.close().closeAllConnections();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  rmSync(root, { recursive: true, force: true });
});

/** Runs the command line and returns its exit code. `during` runs while the command does. */
async function cli(args: string[], during: () => Promise<void> = async () => undefined): Promise<number> {
  const { argv, exitCode } = process;
  process.argv = ["node", "aptos-inference-proxy", ...args];
  process.exitCode = undefined;
  try {
    await import("../src/cli.js");
    await during();
    return await vi.waitFor(() => {
      if (typeof process.exitCode !== "number") throw new Error(`the command did not end. It printed:\n${printed.join("\n")}`);
      return process.exitCode;
    }, 4000);
  } finally {
    process.argv = argv;
    process.exitCode = exitCode;
  }
}

/** Puts a stand-in for a coding tool on PATH. */
function tool(name: string, script: string): void {
  const path = join(root, "bin", name);
  writeFileSync(path, `#!${process.execPath}\n${script}`);
  chmodSync(path, 0o755);
}

/** Sends one model request through the proxy, as Claude Code does. */
const ASK = `
  const body = JSON.stringify({ model: process.env.ANTHROPIC_MODEL, max_tokens: 10, messages: [{ role: "user", content: "Hello" }] });
  const headers = { authorization: "Bearer " + process.env.ANTHROPIC_AUTH_TOKEN };
  fetch(process.env.ANTHROPIC_BASE_URL + "/v1/messages", { method: "POST", headers, body }).then((reply) => process.exit(reply.ok ? 0 : 7));
`;

/** Delivers a signal to the handlers that the command added, not to the ones of the test runner. */
function signal(name: NodeJS.Signals, before: NodeJS.SignalsListener[]): void {
  for (const listener of process.listeners(name)) if (!before.includes(listener)) listener(name, 0);
}

it("stops the proxy when launch cannot make its temporary directory", async () => {
  vi.stubEnv("TMPDIR", join(root, "missing"));
  expect(await cli(["launch", "claude"])).toBe(1);
  expect(printed.at(-1)).toContain("ENOENT");
  expect(router.servers.map((server) => server.listening)).toEqual([false]);
});

it.each(["SIGTERM", "SIGHUP"] as const)("stops the tool and removes the session files on %s", async (name) => {
  const ready = join(root, "ready");
  tool("claude", `require("node:fs").writeFileSync(${JSON.stringify(ready)}, ""); setTimeout(() => undefined, 10_000);`);
  const before = process.listeners(name);
  const code = await cli(["launch", "claude"], async () => {
    await vi.waitFor(() => expect(existsSync(ready)).toBe(true), 4000);
    expect(readdirSync(join(root, "tmp"))).toHaveLength(1);
    signal(name, before);
  });
  expect(code).toBe(128 + 15);
  expect(readdirSync(join(root, "tmp"))).toEqual([]);
  expect(router.servers.map((server) => server.listening)).toEqual([false]);
  expect(process.listeners(name)).toEqual(before);
});

it("prints a resume command for a session whose requests failed", async () => {
  router.respond = () => new Response(JSON.stringify({ error: { message: "busy" } }), { status: 503 });
  tool("claude", ASK);
  expect(await cli(["launch", "claude", "--", "--session-id", "11111111-2222-4333-8444-555555555555"])).toBe(7);
  expect(printed).toContain(
    "to resume this session through the proxy, run: aptos-inference-proxy launch claude --model glm-5.3 -- --resume 11111111-2222-4333-8444-555555555555",
  );
  expect(printed.at(-1)).toMatch(/^warning: 1 requests from claude failed\. The last error: 503: /);
});

it("prints the proxy resume command after the tool cancels its first streamed reply", async () => {
  let closeStream: (() => void) | undefined;
  vi.spyOn(router, "respond").mockImplementation(() => {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('data: {"choices":[{"delta":{"content":"Hi"}}]}\n\n'));
        closeStream = () => controller.close();
      },
    });
    return new Response(stream);
  });
  tool("claude", `
    const body = JSON.stringify({ model: process.env.ANTHROPIC_MODEL, messages: [{ role: "user", content: "Hello" }], stream: true });
    const headers = { authorization: "Bearer " + process.env.ANTHROPIC_AUTH_TOKEN };
    fetch(process.env.ANTHROPIC_BASE_URL + "/v1/messages", { method: "POST", headers, body }).then(async (reply) => {
      const reader = reply.body.pipeThrough(new TextDecoderStream()).getReader();
      let received = "";
      while (!received.includes("text_delta")) {
        const { value, done } = await reader.read();
        if (done) throw new Error("the stream ended before the text arrived");
        received += value;
      }
      await reader.cancel();
    });
  `);
  try {
    expect(await cli(["launch", "claude"])).toBe(0);
    expect(printed.some((line) => line.startsWith("to resume this session through the proxy"))).toBe(true);
    expect(printed.some((line) => line.startsWith("warning:"))).toBe(false);
  } finally {
    closeStream?.();
  }
});

it("prints no resume command for a session with no request", async () => {
  tool("claude", "");
  expect(await cli(["launch", "claude"])).toBe(0);
  expect(printed.filter((line) => line.includes("resume"))).toEqual([]);
});

it.each([[[]], [["--quiet"]]])("names the tools that serve does not send to the model, with options %j", async (options: string[]) => {
  const before = process.listeners("SIGTERM");
  const code = await cli(["serve", "--port", "0", ...options], async () => {
    const origin = await vi.waitFor(() => {
      const found = /^listening on (\S+)/.exec(printed.find((line) => line.startsWith("listening")) ?? "")?.[1];
      if (found === undefined) throw new Error("serve is not ready");
      return found;
    });
    const body = JSON.stringify({ model: "glm-5.3", input: "Hello", tools: [{ type: "web_search" }] });
    await (await fetch(`${origin}/v1/responses`, { method: "POST", headers: { authorization: "Bearer router-key" }, body })).text();
    signal("SIGTERM", before);
  });
  expect(code).toBe(0);
  expect(printed.filter((line) => line.includes("web_search"))).toHaveLength(1);
  expect(printed.filter((line) => line.startsWith("POST /v1/responses"))).toHaveLength(options.length === 0 ? 1 : 0);
});

it("does not print an API key that a header cannot carry", async () => {
  const file = join(root, "key.txt");
  writeFileSync(file, "first-secret\nsecond-secret\n");
  expect(await cli(["launch", "claude", "--api-key-file", file])).toBe(1);
  expect(printed.join("\n")).toContain("API key");
  expect(printed.join("\n")).not.toContain("secret");
});

import { once } from "node:events";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, globalAgent, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, expect, it, vi } from "vitest";

import { createProxy } from "../src/server.js";

const router = vi.hoisted(() => ({
  respond: (_url: string): Response => new Response("{}"),
  servers: [] as Server[],
  /** The credential of each request to the router. */
  credentials: [] as (string | null)[],
}));

vi.mock("@aptos-labs/inference-sdk", () => ({
  SecureClient: class {
    baseURL = "https://router.example/v1";
    ready = async () => undefined;
    getVerificationDocument = () => ({ enclaveHost: "router.example", releaseTag: "v1", releaseDigest: "ee" });
    fetch = async (url: string, init?: RequestInit) => {
      router.credentials.push(new Headers(init?.headers).get("authorization"));
      return url.endsWith("/models") ? new Response(JSON.stringify({ data: [{ id: "glm-5.3" }] })) : router.respond(url);
    };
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
let output: string[];
const platform = process.platform;

/** A reply of the router with one message. */
const COMPLETION = JSON.stringify({
  id: "chatcmpl-1",
  choices: [{ index: 0, message: { role: "assistant", content: "Hi" }, finish_reason: "stop" }],
  usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
});

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "proxy-cli-test-"));
  mkdirSync(join(root, "bin"));
  mkdirSync(join(root, "tmp"));
  vi.stubEnv("TMPDIR", join(root, "tmp"));
  // Only the stand-ins: a test must not start the real tool.
  vi.stubEnv("PATH", join(root, "bin"));
  vi.stubEnv("APTOS_INFERENCE_API_KEY", "router-key");
  vi.stubEnv("HOME", join(root, "home"));
  router.respond = () => new Response(COMPLETION);
  router.credentials = [];
  printed = [];
  output = [];
  vi.spyOn(console, "error").mockImplementation((line: string) => void printed.push(line));
  vi.spyOn(console, "log").mockImplementation((line: string) => void output.push(line));
  vi.resetModules();
});

afterEach(() => {
  for (const server of router.servers.splice(0)) server.close().closeAllConnections();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  Object.defineProperty(process, "platform", { value: platform });
  rmSync(root, { recursive: true, force: true });
});

/** Runs the command line and returns its exit code. `during` runs while the command does. */
async function cli(args: string[], during: () => Promise<void> = async () => undefined): Promise<number> {
  const { argv, exitCode } = process;
  process.argv = ["node", "aptos-inference-proxy", ...args];
  process.exitCode = undefined;
  // The command runs when the module loads.
  vi.resetModules();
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

/** The origin that serve printed when it started. */
async function listening(): Promise<string> {
  return vi.waitFor(() => {
    const found = /^listening on (\S+)/.exec(printed.find((line) => line.startsWith("listening")) ?? "")?.[1];
    if (found === undefined) throw new Error("serve is not ready");
    return found;
  });
}

it("prints only the requests that fail with --quiet", async () => {
  const before = process.listeners("SIGTERM");
  const code = await cli(["serve", "--port", "0", "--quiet"], async () => {
    const origin = await listening();
    const init = { method: "POST", headers: { authorization: "Bearer router-key" }, body: JSON.stringify({ model: "glm-5.3", input: "Hello" }) };
    await (await fetch(`${origin}/v1/responses`, init)).text();
    router.respond = () => new Response(JSON.stringify({ error: { message: "busy" } }), { status: 503 });
    await (await fetch(`${origin}/v1/responses`, init)).text();
    router.respond = () => new Response("data: [DONE]\n\n");
    const response = await fetch(`${origin}/v1/responses`, {
      ...init, body: JSON.stringify({ model: "glm-5.3", input: "private test content", stream: true }),
    });
    expect(response.status).toBe(200);
    expect(await response.text()).toContain("response.failed");
    signal("SIGTERM", before);
  });
  expect(code).toBe(0);
  expect(printed.filter((line) => line.startsWith("POST /v1/responses"))).toEqual([
    expect.stringMatching(/^POST \/v1\/responses 503 /),
    expect.stringMatching(/^POST \/v1\/responses 200 .* failed$/),
  ]);
  expect(printed.join("\n")).not.toContain("private test content");
});

it("holds the router API key and accepts only the token with --api-key-file and --token-file", async () => {
  const keyFile = join(root, "key.txt");
  writeFileSync(keyFile, "held-key\n");
  const tokenFile = join(root, "token");
  const before = process.listeners("SIGTERM");
  const statuses: number[] = [];
  const code = await cli(["serve", "--port", "0", "--api-key-file", keyFile, "--token-file", tokenFile], async () => {
    const origin = await listening();
    const token = readFileSync(tokenFile, "utf8").trim();
    for (const credential of [token, "held-key", "router-key"]) {
      statuses.push((await fetch(`${origin}/v1/models`, { headers: { authorization: `Bearer ${credential}` } })).status);
    }
    signal("SIGTERM", before);
  });
  expect(code).toBe(0);
  expect(statuses).toEqual([200, 401, 401]);
  expect(router.credentials.at(-1)).toBe("Bearer held-key");
  expect(statSync(tokenFile).mode & 0o777).toBe(0o600);
  expect(printed).toContain(`made a new token in ${tokenFile}`);
  expect(printed.join("\n")).not.toContain(readFileSync(tokenFile, "utf8").trim());
});

it.each(["--api-key-file", "--token-file"])("refuses %s without the other file", async (flag) => {
  expect(await cli(["serve", flag, join(root, "file")])).toBe(1);
  expect(printed.at(-1)).toBe("serve needs --api-key-file and --token-file together");
});

/** Puts a stand-in for launchctl, systemctl or loginctl on PATH. It records its arguments and prints `reply`. */
function serviceManager(name: string, reply = "", onCall = ""): void {
  const calls = JSON.stringify(join(root, "calls"));
  const loaded = JSON.stringify(join(root, "loaded"));
  const unit = JSON.stringify(join(process.env.XDG_CONFIG_HOME ?? join(root, "home", ".config"), "systemd", "user", "aptos-inference-proxy.service"));
  tool(name, `
    const fs = require("node:fs");
    const args = process.argv.slice(2);
    fs.appendFileSync(${calls}, [${JSON.stringify(name)}, ...args].join(" ") + "\\n");
    ${onCall}
    if (args[0] === "print" && !fs.existsSync(${loaded})) {
      console.error('Could not find service "com.aptoslabs.inference-proxy"');
      process.exit(113);
    }
    if (args.includes("bootstrap") || args.includes("start")) fs.writeFileSync(${loaded}, "");
    if (args.includes("bootout") || args.includes("stop")) fs.rmSync(${loaded}, {force: true});
    if (args.includes("--property=LoadState,ActiveState,UnitFileState,FragmentPath")) {
      console.log(fs.existsSync(${loaded}) ? "LoadState=loaded\\nActiveState=active\\nUnitFileState=disabled\\nFragmentPath=" + ${unit} : "LoadState=not-found");
      if (!fs.existsSync(${loaded})) process.exitCode = 4;
    } else process.stdout.write(${JSON.stringify(reply)});
  `);
}

function managerCalls(): string[] {
  return existsSync(join(root, "calls")) ? readFileSync(join(root, "calls"), "utf8").trim().split("\n") : [];
}

async function freePort(): Promise<number> {
  const server = createServer().listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address() as AddressInfo;
  await new Promise((resolve) => server.close(resolve));
  return port;
}

/** Stand in for the service manager's child using the real local proxy and a fixture router. */
function fakeService(port: number, tokenFile: string): Server {
  const proxy = createProxy({
    session: { token: readFileSync(tokenFile, "utf8").trim(), apiKey: "fixture-router-key" },
    upstream: {
      baseURL: "https://router.example/v1",
      fetch: async () => new Response(JSON.stringify({ data: [{ id: "glm-5.3" }] })),
    },
  });
  return proxy.listen(port, "127.0.0.1");
}

it("installs, reports and removes a launchd service", async () => {
  Object.defineProperty(process, "platform", { value: "darwin" });
  serviceManager("launchctl", "\tstate = running\n\tpid = 42\n");
  const port = await freePort();
  const home = join(root, "home");
  const directory = join(home, "Library", "Application Support", "aptos-inference-proxy");
  const plist = join(home, "Library", "LaunchAgents", "com.aptoslabs.inference-proxy.plist");
  const job = `gui/${userInfo().uid}/com.aptoslabs.inference-proxy`;
  const started = async (count: number): Promise<void> => {
    await vi.waitFor(() => expect(managerCalls().filter((call) => call.startsWith("launchctl bootstrap"))).toHaveLength(count), 4000);
    fakeService(port, join(directory, "token"));
  };

  expect(await cli(["service", "install", "--port", String(port)], () => started(1))).toBe(0);
  expect(readFileSync(join(directory, "api-key"), "utf8")).toBe("router-key\n");
  for (const file of ["api-key", "token", "service.json"]) expect(statSync(join(directory, file)).mode & 0o777).toBe(0o600);
  expect(statSync(directory).mode & 0o777).toBe(0o700);
  const definition = readFileSync(plist, "utf8");
  expect(definition).toContain(`<string>${join(directory, "api-key")}</string>`);
  expect(definition).not.toContain("router-key");
  expect(managerCalls()).toEqual([`launchctl print ${job}`, `launchctl bootstrap gui/${userInfo().uid} ${plist}`]);
  const token = readFileSync(join(directory, "token"), "utf8").trim();
  expect(printed.join("\n")).not.toContain(token);
  expect(printed).toContain("credential: the token that aptos-inference-proxy service token prints (a new token)");

  expect(await cli(["service", "token"])).toBe(0);
  expect(output).toEqual([token]);
  const globalFetch = vi.spyOn(globalThis, "fetch");
  const globalConnect = vi.spyOn(globalAgent, "createConnection");
  expect(await cli(["service", "status"])).toBe(0);
  expect(printed).toContain(`service: running (pid 42), port ${port}`);
  expect(printed).toContain("answers: the router serves glm-5.3");

  expect(globalFetch).not.toHaveBeenCalled();
  expect(globalConnect).not.toHaveBeenCalled();
  globalFetch.mockRestore();
  globalConnect.mockRestore();

  // A new install keeps the token, so that configured tools keep working.
  for (const server of router.servers.splice(0)) server.close().closeAllConnections();
  expect(await cli(["service", "install", "--port", String(port)], () => started(2))).toBe(0);
  expect(readFileSync(join(directory, "token"), "utf8").trim()).toBe(token);
  expect(printed).toContain("credential: the token that aptos-inference-proxy service token prints (the token of the earlier install)");

  expect(await cli(["service", "uninstall"])).toBe(0);
  expect(existsSync(plist)).toBe(false);
  expect(existsSync(directory)).toBe(false);
  expect(managerCalls().slice(-2)).toEqual([`launchctl bootout ${job}`, `launchctl print ${job}`]);
  expect(await cli(["service", "status"])).toBe(1);
  expect(printed.at(-1)).toBe("the service is not installed: run aptos-inference-proxy service install");
});

it("installs a systemd user service and verifies the registered directory before uninstall", async () => {
  Object.defineProperty(process, "platform", { value: "linux" });
  vi.stubEnv("XDG_CONFIG_HOME", join(root, "config"));
  serviceManager("systemctl");
  serviceManager("loginctl", "no\n");
  const port = await freePort();
  const directory = join(root, "config", "aptos-inference-proxy");
  const unit = join(root, "config", "systemd", "user", "aptos-inference-proxy.service");
  const code = await cli(["service", "install", "--port", String(port), "--release-digest", 'a"b%c$d'], async () => {
    await vi.waitFor(() => expect(managerCalls()).toContain("systemctl --user start aptos-inference-proxy.service"), 4000);
    fakeService(port, join(directory, "token"));
  });
  expect(code).toBe(0);
  expect(readFileSync(unit, "utf8")).toContain(`"--release-digest" "a\\"b%%c$$d"`);
  expect(managerCalls()).toEqual([
    "systemctl --user show aptos-inference-proxy.service --property=LoadState,ActiveState,UnitFileState,FragmentPath",
    "systemctl --user daemon-reload",
    "systemctl --user start aptos-inference-proxy.service",
    "systemctl --user enable aptos-inference-proxy.service",
    `loginctl show-user ${userInfo().username} --property=Linger --value`,
  ]);
  expect(printed).toContain("log: journalctl --user -u aptos-inference-proxy.service");
  expect(printed.at(-1)).toContain("sudo loginctl enable-linger $USER");

  vi.stubEnv("XDG_CONFIG_HOME", join(root, "other-config"));
  const priorCalls = managerCalls().length;
  expect(await cli(["service", "uninstall"])).toBe(1);
  expect(printed.at(-1)).toContain(`registered at ${unit}`);
  expect(managerCalls().slice(priorCalls)).toEqual(["systemctl --user show aptos-inference-proxy.service --property=LoadState,ActiveState,UnitFileState,FragmentPath"]);
  expect(existsSync(join(root, "loaded"))).toBe(true);
  expect(readFileSync(join(directory, "api-key"), "utf8")).toBe("router-key\n");
  expect(existsSync(unit)).toBe(true);

  vi.stubEnv("XDG_CONFIG_HOME", join(root, "config"));
  expect(await cli(["service", "uninstall"])).toBe(0);
  expect(existsSync(join(root, "loaded"))).toBe(false);
  expect(existsSync(directory)).toBe(false);
  expect(existsSync(unit)).toBe(false);
});

it.each([
  { linked: "the configuration root", sameInstall: true },
  { linked: "only the unit file", sameInstall: false },
])("identifies the registered systemd installation when a second path links to $linked", async ({ sameInstall }) => {
  Object.defineProperty(process, "platform", { value: "linux" });
  const config = join(root, "original");
  const other = join(root, "other");
  const unitPath = join("systemd", "user", "aptos-inference-proxy.service");
  const keyPath = join("aptos-inference-proxy", "api-key");
  mkdirSync(join(config, "systemd", "user"), { recursive: true });
  mkdirSync(join(config, "aptos-inference-proxy"));
  writeFileSync(join(config, unitPath), "registered unit");
  writeFileSync(join(config, keyPath), "original credential");
  writeFileSync(join(root, "loaded"), "");
  vi.stubEnv("XDG_CONFIG_HOME", config);
  serviceManager("systemctl");

  if (sameInstall) {
    symlinkSync(config, other, "dir");
  } else {
    mkdirSync(join(other, "systemd", "user"), { recursive: true });
    symlinkSync(join(config, unitPath), join(other, unitPath), "file");
    mkdirSync(join(other, "aptos-inference-proxy"));
    writeFileSync(join(other, keyPath), "other credential");
  }
  vi.stubEnv("XDG_CONFIG_HOME", other);
  expect(await cli(["service", "uninstall"])).toBe(sameInstall ? 0 : 1);
  expect(existsSync(join(root, "loaded"))).toBe(!sameInstall);
  expect(existsSync(join(config, unitPath))).toBe(!sameInstall);
  expect(existsSync(join(config, keyPath))).toBe(!sameInstall);
  if (!sameInstall) {
    expect(managerCalls()).toEqual(["systemctl --user show aptos-inference-proxy.service --property=LoadState,ActiveState,UnitFileState,FragmentPath"]);
    expect(readFileSync(join(config, keyPath), "utf8")).toBe("original credential");
    expect(readFileSync(join(other, keyPath), "utf8")).toBe("other credential");
  }
});

it("refuses an occupied port without starting a previously unloaded service", async () => {
  Object.defineProperty(process, "platform", { value: "darwin" });
  serviceManager("launchctl");
  const agents = join(root, "home", "Library", "LaunchAgents");
  const plist = join(agents, "com.aptoslabs.inference-proxy.plist");
  mkdirSync(agents, { recursive: true });
  writeFileSync(plist, "earlier install");
  const port = await freePort();
  const occupied = createServer().listen(port, "127.0.0.1");
  router.servers.push(occupied);
  expect(await cli(["service", "install", "--port", String(port)])).toBe(1);
  expect(printed.at(-1)).toBe(`port ${port} is in use: pass --port with a free port`);
  expect(readFileSync(plist, "utf8")).toBe("earlier install");
  expect(existsSync(join(root, "home", "Library", "Application Support", "aptos-inference-proxy"))).toBe(false);
  const job = `gui/${userInfo().uid}/com.aptoslabs.inference-proxy`;
  expect(managerCalls()).toEqual([`launchctl print ${job}`]);
});

it("refuses to install a service on Windows", async () => {
  Object.defineProperty(process, "platform", { value: "win32" });
  expect(await cli(["service", "install"])).toBe(1);
  expect(printed.at(-1)).toMatch(/^service supports macOS and Linux, not win32/);
});

it("checks manager state and listener identity before reporting a healthy service", async () => {
  Object.defineProperty(process, "platform", { value: "darwin" });
  const home = join(root, "home", "Library");
  const directory = join(home, "Application Support", "aptos-inference-proxy");
  mkdirSync(directory, { recursive: true });
  mkdirSync(join(home, "LaunchAgents"), { recursive: true });
  writeFileSync(join(home, "LaunchAgents", "com.aptoslabs.inference-proxy.plist"), "fixture");
  writeFileSync(join(directory, "token"), "fixture-local-token");
  const requests: unknown[] = [];
  const listener = createServer((req, res) => {
    requests.push(req.headers);
    res.end(JSON.stringify({ data: [] }));
  }).listen(0, "127.0.0.1");
  router.servers.push(listener);
  await once(listener, "listening");
  writeFileSync(join(directory, "service.json"), JSON.stringify({ port: (listener.address() as AddressInfo).port }));

  writeFileSync(join(root, "loaded"), "");
  serviceManager("launchctl", "state = not running");
  expect(await cli(["service", "status"])).toBe(1);
  expect(requests).toHaveLength(0);

  serviceManager("launchctl", "state = running");
  expect(await cli(["service", "status"])).toBe(1);
  expect(printed.join("\n")).toContain("did not authenticate");
  expect(requests).toHaveLength(1);
  expect(JSON.stringify(requests)).not.toContain("fixture-local-token");
});

it.each(["install", "uninstall"])("preserves the running service when the manager rejects the stop during %s", async (action) => {
  Object.defineProperty(process, "platform", { value: "darwin" });
  const home = join(root, "home", "Library");
  const directory = join(home, "Application Support", "aptos-inference-proxy");
  const agents = join(home, "LaunchAgents");
  const plist = join(agents, "com.aptoslabs.inference-proxy.plist");
  mkdirSync(directory, { recursive: true });
  mkdirSync(agents, { recursive: true });
  writeFileSync(plist, "existing definition");
  writeFileSync(join(directory, "api-key"), "existing-key");
  writeFileSync(join(root, "loaded"), "");
  serviceManager("launchctl", "", 'if (args.includes("bootout")) { console.error("Operation not permitted"); process.exit(1); }');

  expect(await cli(["service", action])).toBe(1);
  expect(printed.at(-1)).toContain("Operation not permitted");
  expect(existsSync(join(root, "loaded"))).toBe(true);
  expect(managerCalls().some((call) => call.includes(" bootstrap "))).toBe(false);
  expect(readFileSync(plist, "utf8")).toBe("existing definition");
  expect(readFileSync(join(directory, "api-key"), "utf8")).toBe("existing-key");
});

it.each([
  { started: true, signedProbe: true },
  { started: true, signedProbe: false },
  { started: false, signedProbe: false },
])("restores a failed update (previously started: $started, signed readiness: $signedProbe)", async ({ started, signedProbe }) => {
  Object.defineProperty(process, "platform", { value: "linux" });
  const config = join(root, "config");
  vi.stubEnv("XDG_CONFIG_HOME", config);
  const directory = join(config, "aptos-inference-proxy");
  const units = join(config, "systemd", "user");
  const unit = join(units, "aptos-inference-proxy.service");
  mkdirSync(directory, { recursive: true });
  mkdirSync(units, { recursive: true });
  const oldPort = await freePort();
  const settings = JSON.stringify(signedProbe ? { port: oldPort, signedProbe: true } : { port: oldPort });
  writeFileSync(unit, "previous unit");
  writeFileSync(join(directory, "api-key"), "previous-key");
  writeFileSync(join(directory, "token"), "previous-token");
  writeFileSync(join(directory, "service.json"), settings);
  if (started) writeFileSync(join(root, "loaded"), "");
  serviceManager("systemctl");
  let port = await freePort();
  while (port === oldPort) port = await freePort();
  const restoredReplies: number[] = [];
  const start = "systemctl --user start aptos-inference-proxy.service";
  const now = Date.now.bind(Date);
  const code = await cli(["service", "install", "--port", String(port)], async () => {
    await vi.waitFor(() => expect(managerCalls()).toContain(start));
    // Advance past the retry deadline only after the service receives its first readiness probe.
    await new Promise<void>((resolve) => {
      const server = createServer((_req, res) => {
        vi.spyOn(Date, "now").mockImplementation(() => now() + 61_000);
        res.writeHead(503).end();
        resolve();
      }).listen(port, "127.0.0.1");
      router.servers.push(server);
    });
    if (signedProbe) {
      await vi.waitFor(() => expect(managerCalls().filter((call) => call === start)).toHaveLength(2), 4000);
      const restored = fakeService(oldPort, join(directory, "token"));
      restored.on("request", (req, res) => {
        res.once("finish", () => {
          if (req.url === "/v1/models" && req.headers["x-aptos-service-probe"] && res.getHeader("x-aptos-service-probe")) {
            restoredReplies.push(res.statusCode);
          }
        });
      });
    }
  });

  expect(code).toBe(1);
  expect(restoredReplies).toEqual(signedProbe ? [200] : []);
  expect(readFileSync(unit, "utf8")).toBe("previous unit");
  expect(readFileSync(join(directory, "api-key"), "utf8")).toBe("previous-key");
  expect(readFileSync(join(directory, "token"), "utf8")).toBe("previous-token");
  expect(readFileSync(join(directory, "service.json"), "utf8")).toBe(settings);
  expect(readdirSync(directory).sort()).toEqual(["api-key", "service.json", "token"]);
  expect(managerCalls().filter((call) => call === start)).toHaveLength(started ? 2 : 1);
  expect(existsSync(join(root, "loaded"))).toBe(started);
  expect(managerCalls().some((call) => /systemctl --user (enable|disable) /.test(call))).toBe(false);
});

it.each(["SIGINT", "SIGTERM"] as const)("rolls back an update interrupted by %s during readiness", async (name) => {
  Object.defineProperty(process, "platform", { value: "linux" });
  const config = join(root, "config");
  vi.stubEnv("XDG_CONFIG_HOME", config);
  const directory = join(config, "aptos-inference-proxy");
  const units = join(config, "systemd", "user");
  const unit = join(units, "aptos-inference-proxy.service");
  mkdirSync(directory, { recursive: true });
  mkdirSync(units, { recursive: true });
  const oldPort = await freePort();
  let port = await freePort();
  while (port === oldPort) port = await freePort();
  const settings = JSON.stringify({ port: oldPort, signedProbe: true });
  writeFileSync(unit, "previous unit");
  writeFileSync(join(directory, "api-key"), "previous-key");
  writeFileSync(join(directory, "token"), "previous-token");
  writeFileSync(join(directory, "service.json"), settings);
  writeFileSync(join(root, "loaded"), "");
  serviceManager("systemctl");
  const start = "systemctl --user start aptos-inference-proxy.service";
  const before = process.listeners(name);
  let restoredReplies = 0;
  const code = await cli(["service", "install", "--port", String(port)], async () => {
    await vi.waitFor(() => expect(managerCalls()).toContain(start), 4000);
    // Interrupt the real readiness probe while a replacement listener holds its reply open.
    const waiting = createServer().listen(port, "127.0.0.1");
    router.servers.push(waiting);
    await once(waiting, "request");
    expect(readFileSync(join(directory, "api-key"), "utf8")).toBe("router-key\n");
    signal(name, before);
    await vi.waitFor(() => expect(managerCalls().filter((call) => call === start)).toHaveLength(2), 4000);
    // A repeated interrupt during rollback must leave the old service's readiness check running.
    signal(name, before);
    const restored = fakeService(oldPort, join(directory, "token"));
    restored.on("request", (_req, res) => res.once("finish", () => { restoredReplies++; }));
  });
  expect(code).toBe(1);
  expect(printed.at(-1)).toContain(`interrupted by ${name}`);
  expect(printed.at(-1)).toContain("previous service was restored");
  expect(restoredReplies).toBe(1);
  expect(existsSync(join(root, "loaded"))).toBe(true);
  expect(readFileSync(unit, "utf8")).toBe("previous unit");
  expect(readFileSync(join(directory, "api-key"), "utf8")).toBe("previous-key");
  expect(readFileSync(join(directory, "token"), "utf8")).toBe("previous-token");
  expect(readFileSync(join(directory, "service.json"), "utf8")).toBe(settings);
  expect(readdirSync(directory).sort()).toEqual(["api-key", "service.json", "token"]);
  expect(process.listeners(name)).toEqual(before);
});

it("rejects invalid unit arguments before stopping an existing service", async () => {
  Object.defineProperty(process, "platform", { value: "linux" });
  vi.stubEnv("XDG_CONFIG_HOME", join(root, "config"));
  serviceManager("systemctl");
  writeFileSync(join(root, "loaded"), "");
  expect(await cli(["service", "install", "--default-model", "two\nlines"])).toBe(1);
  expect(printed.at(-1)).toContain("control character");
  expect(managerCalls()).toEqual([]);
  expect(existsSync(join(root, "loaded"))).toBe(true);
});

it.each(["missing", "malformed"])("repairs %s settings on the running service's port and keeps its token", async (condition) => {
  Object.defineProperty(process, "platform", { value: "linux" });
  const config = join(root, "config");
  vi.stubEnv("XDG_CONFIG_HOME", config);
  const directory = join(config, "aptos-inference-proxy");
  const units = join(config, "systemd", "user");
  mkdirSync(directory, { recursive: true });
  mkdirSync(units, { recursive: true });
  writeFileSync(join(units, "aptos-inference-proxy.service"), "existing unit");
  const settings = join(directory, "service.json");
  if (condition === "malformed") writeFileSync(settings, "{");
  const token = join(directory, "token");
  writeFileSync(token, "existing-token\n");
  writeFileSync(join(directory, "api-key"), "existing-key");
  writeFileSync(join(root, "loaded"), "");
  serviceManager("systemctl");
  serviceManager("loginctl", "yes");

  const running = fakeService(0, token);
  await once(running, "listening");
  const { port } = running.address() as AddressInfo;
  vi.doMock("../src/service.js", async (original) => {
    const actual = await original<typeof import("../src/service.js")>();
    return {
      ...actual,
      stop(...args: Parameters<typeof actual.stop>) {
        actual.stop(...args);
        running.close();
      },
      load(...args: Parameters<typeof actual.load>) {
        actual.load(...args);
        fakeService(port, token);
      },
    };
  });
  try {
    expect(await cli(["service", "install", "--port", String(port)])).toBe(0);
    expect(JSON.parse(readFileSync(settings, "utf8"))).toEqual({ port, signedProbe: true });
    expect(readFileSync(token, "utf8")).toBe("existing-token\n");
    const reply = await fetch(`http://127.0.0.1:${port}/v1/models`, { headers: { authorization: "Bearer existing-token" } });
    expect(reply.status).toBe(200);
    expect(await reply.json()).toEqual({ data: [{ id: "glm-5.3" }] });
  } finally {
    vi.doUnmock("../src/service.js");
  }
});

it.each([true, false])("recovers an accepted bootout after the first removal deadline (eventual removal: %s)", async (removed) => {
  Object.defineProperty(process, "platform", { value: "darwin" });
  const home = join(root, "home", "Library");
  const directory = join(home, "Application Support", "aptos-inference-proxy");
  const agents = join(home, "LaunchAgents");
  const plist = join(agents, "com.aptoslabs.inference-proxy.plist");
  mkdirSync(directory, { recursive: true });
  mkdirSync(agents, { recursive: true });
  const loaded = join(root, "loaded");
  const token = join(directory, "token");
  const key = join(directory, "api-key");
  writeFileSync(loaded, "");
  writeFileSync(plist, "original definition");
  writeFileSync(key, "original-key");
  writeFileSync(token, "original-token");
  const original = fakeService(0, token);
  await once(original, "listening");
  const { port } = original.address() as AddressInfo;
  writeFileSync(join(directory, "service.json"), JSON.stringify({ port, signedProbe: true }));

  // bootout succeeds, but launchd continues to report the old job while it terminates.
  serviceManager("launchctl", "state = running", 'if (args[0] === "bootout") process.exit(0);');
  let waits = 0;
  const restoredReplies: number[] = [];
  vi.doMock("../src/service.js", async (importOriginal) => {
    const actual = await importOriginal<typeof import("../src/service.js")>();
    const wait = (run = actual.runCommand) => {
      waits++;
      let clock = 0;
      actual.waitForLaunchdRemoval(run, () => {
        clock += removed && waits === 2 ? 250 : actual.LAUNCHD_REMOVAL_TIMEOUT_MS;
        if (removed && waits === 2) {
          rmSync(loaded);
          original.close();
        }
      }, () => clock);
    };
    return {
      ...actual,
      waitForLaunchdRemoval: wait,
      stop: (kind: "launchd") => actual.stop(kind, actual.runCommand, wait),
      load(...args: Parameters<typeof actual.load>) {
        actual.load(...args);
        expect(readFileSync(plist, "utf8")).toBe("original definition");
        expect(readFileSync(key, "utf8")).toBe("original-key");
        const restored = fakeService(port, token);
        restored.on("request", (_req, res) => res.once("finish", () => restoredReplies.push(res.statusCode)));
      },
    };
  });
  try {
    expect(await cli(["service", "install", "--port", String(port)])).toBe(1);
    expect(waits).toBe(2);
    expect(managerCalls().filter((call) => call.includes(" bootout "))).toHaveLength(1);
    expect(managerCalls().filter((call) => call.includes(" bootstrap "))).toHaveLength(removed ? 1 : 0);
    expect(printed.at(-1)).toContain("accepted bootout");
    expect(restoredReplies).toEqual(removed ? [200] : []);
    const staged = readdirSync(directory).filter((name) => name.startsWith(".aptos-proxy-stage-"));
    if (removed) {
      expect(staged).toEqual([]);
      expect(printed.at(-1)).toContain("previous service was restored");
    } else {
      expect(printed.at(-1)).toContain("restoring the previous service also failed");
      expect(staged.some((name) => readFileSync(join(directory, name, "previous"), "utf8") === "original-key")).toBe(true);
    }
    expect(readFileSync(plist, "utf8")).toBe("original definition");
    expect(readFileSync(key, "utf8")).toBe("original-key");
  } finally {
    vi.doUnmock("../src/service.js");
  }
});

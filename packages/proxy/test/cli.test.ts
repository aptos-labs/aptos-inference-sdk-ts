import { once } from "node:events";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, expect, it, vi } from "vitest";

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
    signal("SIGTERM", before);
  });
  expect(code).toBe(0);
  expect(printed.filter((line) => line.startsWith("POST /v1/responses"))).toEqual([expect.stringMatching(/^POST \/v1\/responses 503 /)]);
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
function serviceManager(name: string, reply = ""): void {
  const calls = JSON.stringify(join(root, "calls"));
  tool(name, `require("node:fs").appendFileSync(${calls}, [${JSON.stringify(name)}, ...process.argv.slice(2)].join(" ") + "\\n"); process.stdout.write(${JSON.stringify(reply)});`);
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

/** Answers the model list for the token in the token file, as the installed service does. */
function fakeService(port: number, tokenFile: string): void {
  const server = createServer((req, res) => {
    const ok = req.headers.authorization === `Bearer ${readFileSync(tokenFile, "utf8").trim()}`;
    res.writeHead(ok ? 200 : 401, { "content-type": "application/json" });
    res.end(JSON.stringify(ok ? { data: [{ id: "glm-5.3" }] } : { error: { message: "wrong token" } }));
  });
  server.listen(port, "127.0.0.1");
  router.servers.push(server);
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
  expect(managerCalls()).toEqual([`launchctl bootout ${job}`, `launchctl bootout ${job}`, `launchctl bootstrap gui/${userInfo().uid} ${plist}`]);
  const token = readFileSync(join(directory, "token"), "utf8").trim();
  expect(printed.join("\n")).not.toContain(token);
  expect(printed).toContain("credential: the token that aptos-inference-proxy service token prints (a new token)");

  expect(await cli(["service", "token"])).toBe(0);
  expect(output).toEqual([token]);
  expect(await cli(["service", "status"])).toBe(0);
  expect(printed).toContain(`service: running (pid 42), port ${port}`);
  expect(printed).toContain("answers: the router serves glm-5.3");

  // A new install keeps the token, so that configured tools keep working.
  for (const server of router.servers.splice(0)) server.close().closeAllConnections();
  expect(await cli(["service", "install", "--port", String(port)], () => started(2))).toBe(0);
  expect(readFileSync(join(directory, "token"), "utf8").trim()).toBe(token);
  expect(printed).toContain("credential: the token that aptos-inference-proxy service token prints (the token of the earlier install)");

  expect(await cli(["service", "uninstall"])).toBe(0);
  expect(existsSync(plist)).toBe(false);
  expect(existsSync(directory)).toBe(false);
  expect(managerCalls().at(-1)).toBe(`launchctl bootout ${job}`);
  expect(await cli(["service", "status"])).toBe(1);
  expect(printed.at(-1)).toBe("the service is not installed: run aptos-inference-proxy service install");
});

it("installs a systemd user service and warns that it stops at logout", async () => {
  Object.defineProperty(process, "platform", { value: "linux" });
  vi.stubEnv("XDG_CONFIG_HOME", join(root, "config"));
  serviceManager("systemctl");
  serviceManager("loginctl", "no\n");
  const port = await freePort();
  const directory = join(root, "config", "aptos-inference-proxy");
  const unit = join(root, "config", "systemd", "user", "aptos-inference-proxy.service");
  const code = await cli(["service", "install", "--port", String(port), "--release-digest", 'a"b%c$d'], async () => {
    await vi.waitFor(() => expect(managerCalls()).toContain("systemctl --user restart aptos-inference-proxy.service"), 4000);
    fakeService(port, join(directory, "token"));
  });
  expect(code).toBe(0);
  expect(readFileSync(unit, "utf8")).toContain(`"--release-digest" "a\\"b%%c$$d"`);
  expect(managerCalls()).toEqual([
    "systemctl --user disable --now aptos-inference-proxy.service",
    "systemctl --user daemon-reload",
    "systemctl --user enable aptos-inference-proxy.service",
    "systemctl --user restart aptos-inference-proxy.service",
    `loginctl show-user ${userInfo().username} --property=Linger --value`,
  ]);
  expect(printed).toContain("log: journalctl --user -u aptos-inference-proxy.service");
  expect(printed.at(-1)).toContain("sudo loginctl enable-linger $USER");
});

it("refuses a port that another program holds and starts the earlier service again", async () => {
  Object.defineProperty(process, "platform", { value: "darwin" });
  serviceManager("launchctl");
  const agents = join(root, "home", "Library", "LaunchAgents");
  const plist = join(agents, "com.aptoslabs.inference-proxy.plist");
  mkdirSync(agents, { recursive: true });
  writeFileSync(plist, "earlier install");
  const port = await freePort();
  fakeService(port, join(root, "token"));
  expect(await cli(["service", "install", "--port", String(port)])).toBe(1);
  expect(printed.at(-1)).toBe(`port ${port} is in use: pass --port with a free port`);
  expect(readFileSync(plist, "utf8")).toBe("earlier install");
  expect(existsSync(join(root, "home", "Library", "Application Support"))).toBe(false);
  const job = `gui/${userInfo().uid}/com.aptoslabs.inference-proxy`;
  expect(managerCalls()).toEqual([`launchctl bootout ${job}`, `launchctl bootout ${job}`, `launchctl bootstrap gui/${userInfo().uid} ${plist}`]);
});

it("refuses to install a service on Windows", async () => {
  Object.defineProperty(process, "platform", { value: "win32" });
  expect(await cli(["service", "install"])).toBe(1);
  expect(printed.at(-1)).toMatch(/^service supports macOS and Linux, not win32/);
});

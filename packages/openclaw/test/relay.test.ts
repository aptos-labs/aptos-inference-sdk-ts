import { request } from "node:http";

import { afterEach, describe, expect, it, vi } from "vitest";

interface Call {
  url: string;
  init: RequestInit;
}

const state = {
  ready: async (): Promise<void> => undefined,
  calls: [] as Call[],
  resets: 0,
  created: [] as unknown[],
};

vi.mock("@aptos-labs/inference-sdk", () => ({
  SecureClient: class {
    readonly baseURL = "https://router.test/v1";
    constructor(options: unknown) {
      state.created.push(options);
    }
    ready(): Promise<void> {
      return state.ready();
    }
    reset(): void {
      state.resets += 1;
    }
    readonly fetch = async (url: string, init: RequestInit): Promise<Response> => {
      state.calls.push({ url, init });
      const encoder = new TextEncoder();
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(encoder.encode('data: {"choices":[{"delta":{"content":"he"}}]}\n\n'));
          controller.enqueue(encoder.encode('data: {"choices":[{"delta":{"content":"llo"}}]}\n\ndata: [DONE]\n\n'));
          controller.close();
        },
      });
      return new Response(body, { status: 200, headers: { "content-type": "text/event-stream" } });
    };
  },
}));

const { RelayPool, startRelay } = await import("../src/relay.js");
type Relay = Awaited<ReturnType<typeof startRelay>>;

const open: Relay[] = [];
afterEach(() => {
  for (const relay of open.splice(0)) relay.close();
  state.ready = async () => undefined;
  state.calls = [];
  state.resets = 0;
  state.created = [];
});

async function start(apiKey = "router-key"): Promise<Relay> {
  const relay = await startRelay(apiKey, { transport: "tls" }, () => undefined);
  open.push(relay);
  return relay;
}

interface Reply {
  status: number;
  body: string;
}

function send(relay: Relay, options: { token?: string; host?: string; origin?: string; body?: string; path?: string }): Promise<Reply> {
  const url = new URL(relay.baseUrl);
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (options.token !== undefined) headers.authorization = `Bearer ${options.token}`;
  if (options.host !== undefined) headers.host = options.host;
  if (options.origin !== undefined) headers.origin = options.origin;
  return new Promise((resolve, reject) => {
    const req = request({ host: url.hostname, port: url.port, path: options.path ?? "/v1/chat/completions", method: "POST", headers }, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (chunk: string) => (body += chunk));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
    });
    req.on("error", reject);
    req.end(options.body ?? JSON.stringify({ model: "glm-5.3", stream: true, messages: [{ role: "user", content: "hi" }] }));
  });
}

describe("startRelay", () => {
  it("verifies the router before it listens, on a loopback address", async () => {
    const order: string[] = [];
    state.ready = async () => {
      order.push("ready");
    };
    const relay = await start();
    order.push("listening");
    expect(order).toEqual(["ready", "listening"]);
    expect(relay.baseUrl).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/v1$/);
    expect(relay.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(state.created).toEqual([{ transport: "tls", apiKey: "router-key" }]);
  });

  it("sends a request with the token to the router with the router key, and streams the reply back unchanged", async () => {
    const relay = await start();
    const body = JSON.stringify({ model: "glm-5.3", stream: true, messages: [{ role: "user", content: "hi" }], tools: [{ type: "function", function: { name: "read", parameters: {} } }] });
    const reply = await send(relay, { token: relay.token, body });
    expect(reply.status).toBe(200);
    expect(reply.body).toBe('data: {"choices":[{"delta":{"content":"he"}}]}\n\ndata: {"choices":[{"delta":{"content":"llo"}}]}\n\ndata: [DONE]\n\n');
    expect(state.calls).toHaveLength(1);
    expect(state.calls[0]?.url).toBe("https://router.test/v1/chat/completions");
    expect(state.calls[0]?.init.body).toBe(body);
    expect(new Headers(state.calls[0]?.init.headers).get("authorization")).toBe("Bearer router-key");
  });

  it("refuses a request without the token and sends nothing to the router", async () => {
    const relay = await start();
    expect((await send(relay, { token: "router-key" })).status).toBe(401);
    expect((await send(relay, {})).status).toBe(401);
    expect(state.calls).toEqual([]);
  });

  it("refuses a request for another host name or from a web page", async () => {
    const relay = await start();
    expect((await send(relay, { token: relay.token, host: "attacker.example" })).status).toBe(403);
    expect((await send(relay, { token: relay.token, origin: "https://attacker.example" })).status).toBe(403);
    expect(state.calls).toEqual([]);
  });

  it("does not listen when the router check fails", async () => {
    state.ready = async () => {
      throw new Error("attestation failed");
    };
    await expect(startRelay("router-key", { transport: "tls" }, () => undefined)).rejects.toThrow("attestation failed");
    expect(state.resets).toBe(1);
  });

  it("stops listening and closes the router connection on close", async () => {
    const relay = await start();
    relay.close();
    open.length = 0;
    expect(state.resets).toBe(1);
    await expect(send(relay, { token: relay.token })).rejects.toThrow(/ECONNREFUSED/);
  });

  it("reports failed requests to the log, without their content", async () => {
    const lines: string[] = [];
    const relay = await startRelay("router-key", { transport: "tls" }, (line) => lines.push(line));
    open.push(relay);
    await send(relay, { token: "wrong" });
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain("401");
    expect(lines[0]).not.toContain("hi");
  });
});

describe("RelayPool", () => {
  it("closes ready relays immediately and closes a pending relay when it starts", async () => {
    const pending = Promise.withResolvers<Relay>();
    const ready = { baseUrl: "http://127.0.0.1:40001/v1", token: "ready", close: vi.fn() };
    const late = { baseUrl: "http://127.0.0.1:40002/v1", token: "late", close: vi.fn() };
    const pool = new RelayPool({}, () => undefined, (key) => key === "first" ? pending.promise : Promise.resolve(ready));
    void pool.acquire("first");
    await pool.acquire("second");

    const closing = pool.close();
    await new Promise<void>((resolve) => setImmediate(resolve));
    expect(ready.close).toHaveBeenCalledOnce();
    pending.resolve(late);
    await closing;
    expect(late.close).toHaveBeenCalledOnce();
  });

  it("closes the relays it started, and a later acquire starts a new one", async () => {
    const pool = new RelayPool({ transport: "tls" }, () => undefined);
    const first = await pool.acquire("router-key");
    await pool.close();
    await expect(send(first, { token: first.token })).rejects.toThrow(/ECONNREFUSED/);
    const second = await pool.acquire("router-key");
    open.push(second);
    expect(second.baseUrl).not.toBe(first.baseUrl);
  });
});

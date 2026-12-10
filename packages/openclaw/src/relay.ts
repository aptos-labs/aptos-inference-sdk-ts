/** The relays that OpenClaw's transport sends model requests to. Each one runs in the OpenClaw process. */

import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import type { AddressInfo } from "node:net";

import { createProxy } from "@aptos-labs/inference-proxy";
import { SecureClient, type SecureClientOptions } from "@aptos-labs/inference-sdk";

export interface Relay {
  /** `http://127.0.0.1:<port>/v1`. */
  readonly baseUrl: string;
  /** The credential that OpenClaw sends to the relay in place of the router API key. */
  readonly token: string;
  close(): void;
}

export type StartRelay = (apiKey: string, options: SecureClientOptions, log: (line: string) => void) => Promise<Relay>;

/** Verifies the router, then listens on a random loopback port. The relay holds `apiKey`. */
export const startRelay: StartRelay = async (apiKey, options, log) => {
  const client = new SecureClient({ ...options, apiKey });
  try {
    await client.ready();
  } catch (error) {
    client.reset();
    throw error;
  }
  const token = randomBytes(32).toString("base64url");
  const server = createProxy({
    upstream: client,
    session: { token, apiKey },
    log: (line, _status, failed) => {
      if (failed) log(line);
    },
  });
  // A one-shot command such as `openclaw agent exec` must exit when its turn ends.
  server.on("connection", (socket) => socket.unref());
  server.listen(0, "127.0.0.1");
  try {
    await once(server, "listening");
  } catch (error) {
    client.reset();
    throw error;
  }
  server.unref();
  const { port } = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${port}/v1`,
    token,
    close() {
      server.close();
      server.closeAllConnections();
      client.reset();
    },
  };
};

/** One relay per router API key, so a changed key gets its own relay. */
export class RelayPool {
  readonly #relays = new Map<string, Promise<Relay>>();

  constructor(
    private readonly options: SecureClientOptions,
    private readonly log: (line: string) => void,
    private readonly start: StartRelay = startRelay,
  ) {}

  acquire(apiKey: string): Promise<Relay> {
    const id = createHash("sha256").update(apiKey).digest("hex");
    const existing = this.#relays.get(id);
    if (existing !== undefined) return existing;
    const relay = this.start(apiKey, this.options, this.log);
    this.#relays.set(id, relay);
    // A failed start is not kept: the next request verifies again.
    relay.catch(() => {
      if (this.#relays.get(id) === relay) this.#relays.delete(id);
    });
    return relay;
  }

  async close(): Promise<void> {
    const relays = [...this.#relays.values()];
    this.#relays.clear();
    await Promise.all(relays.map((relay) => relay.then((started) => started.close(), () => undefined)));
  }
}

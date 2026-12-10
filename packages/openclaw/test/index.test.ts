import { readFileSync } from "node:fs";

import { beforeEach, describe, expect, it, vi } from "vitest";

import type { Relay, StartRelay } from "../src/relay.js";

const entries: unknown[] = [];
vi.mock("openclaw/plugin-sdk/provider-entry", () => ({
  defineSingleProviderPluginEntry: (options: unknown) => {
    entries.push(options);
    return { entry: options };
  },
}));

const plugin = await import("../src/index.js");
const manifest = JSON.parse(readFileSync(new URL("../openclaw.plugin.json", import.meta.url), "utf8")) as Record<string, any>;
const packageJson = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as Record<string, any>;

interface Harness {
  provider: ReturnType<typeof plugin.createProvider>;
  started: string[];
  closed: string[];
  disposers: (() => void | Promise<void>)[];
  warnings: string[];
}

function harness(start?: StartRelay, pluginConfig?: Record<string, unknown>): Harness {
  const started: string[] = [];
  const closed: string[] = [];
  const disposers: (() => void | Promise<void>)[] = [];
  const warnings: string[] = [];
  const fake: StartRelay = async (apiKey) => {
    started.push(apiKey);
    const relay: Relay = { baseUrl: `http://127.0.0.1:${40000 + started.length}/v1`, token: `token-${started.length}`, close: () => closed.push(apiKey) };
    return relay;
  };
  const api = {
    ...(pluginConfig === undefined ? {} : { pluginConfig }),
    logger: { info: () => undefined, warn: (line: string) => warnings.push(line), error: () => undefined },
    lifecycle: {
      onDispose: (dispose: () => void | Promise<void>) => {
        disposers.push(dispose);
        return () => undefined;
      },
      registerRuntimeLifecycle: (lifecycle: { dispose?: () => void | Promise<void> }) => {
        if (lifecycle.dispose !== undefined) disposers.push(lifecycle.dispose);
      },
    },
  };
  return { provider: plugin.createProvider(api, start ?? fake), started, closed, disposers, warnings };
}

const context = (apiKey: string, env: NodeJS.ProcessEnv = {}, config: unknown = {}) =>
  ({ env, apiKey, provider: "aptos", config, modelId: "glm-5.3", capability: "chat" }) as const;

beforeEach(() => {
  vi.unstubAllEnvs();
});

describe("plugin entry", () => {
  it("registers one provider with the manifest as the source of its models", () => {
    expect(entries).toHaveLength(1);
    expect(entries[0]).toMatchObject({ id: plugin.PLUGIN_ID, manifest });
  });

  it("keeps the manifest and package.json in step", () => {
    expect(manifest.id).toBe(plugin.PLUGIN_ID);
    expect(manifest.providers).toEqual([plugin.PROVIDER_ID]);
    expect(packageJson.openclaw.providers).toEqual([plugin.PROVIDER_ID]);
    expect(packageJson.files).toContain("openclaw.plugin.json");
    expect(packageJson.openclaw.runtimeExtensions).toEqual(["./dist/index.js"]);
  });

  it("gives the catalog a base URL that cannot carry a request", () => {
    // A request that skips prepareRuntimeAuthV2 goes to this URL with the router key. It must fail before it sends anything.
    const catalog = manifest.modelCatalog.providers[plugin.PROVIDER_ID];
    expect(new URL(catalog.baseUrl).protocol).toBe("https:");
    expect(new URL(catalog.baseUrl).hostname.endsWith(".invalid")).toBe(true);
    expect(catalog.api).toBe("openai-completions");
  });

  it("declares no endpoint class and no live discovery, which would turn off loopback trust or bypass the relay", () => {
    expect(manifest.providerEndpoints).toBeUndefined();
    expect(manifest.modelCatalog.discovery).toBeUndefined();
    expect(harness().provider.catalog).toEqual({});
  });
});

describe("prepareRuntimeAuthV2", () => {
  it("gives OpenClaw the relay URL and a local token, never the router key", async () => {
    const h = harness();
    const prepared = await h.provider.prepareRuntimeAuthV2(context("router-key"));
    expect(prepared).toEqual({ apiKey: "token-1", baseUrl: "http://127.0.0.1:40001/v1" });
    expect(JSON.stringify(prepared)).not.toContain("router-key");
    expect(h.started).toEqual(["router-key"]);
  });

  it("reuses the relay of a key and starts another one for a new key", async () => {
    const h = harness();
    await h.provider.prepareRuntimeAuthV2(context("key-a"));
    await h.provider.prepareRuntimeAuthV2(context(" key-a "));
    const other = await h.provider.prepareRuntimeAuthV2(context("key-b"));
    expect(h.started).toEqual(["key-a", "key-b"]);
    expect(other.apiKey).toBe("token-2");
  });

  it("starts one relay for concurrent requests with the same key", async () => {
    const h = harness();
    await Promise.all([h.provider.prepareRuntimeAuthV2(context("key")), h.provider.prepareRuntimeAuthV2(context("key"))]);
    expect(h.started).toEqual(["key"]);
  });

  it.each(["", "   "])("throws for an empty key %j and starts nothing", async (apiKey) => {
    const h = harness();
    await expect(h.provider.prepareRuntimeAuthV2(context(apiKey))).rejects.toThrow("no router API key");
    expect(h.started).toEqual([]);
  });

  it("throws before it starts a relay when a proxy would carry the relay request", async () => {
    const h = harness();
    await expect(h.provider.prepareRuntimeAuthV2(context("key", { HTTP_PROXY: "http://proxy.example:3128" }))).rejects.toThrow(plugin.ProxySetupError);
    await expect(h.provider.prepareRuntimeAuthV2(context("key", {}, { proxy: { proxyUrl: "http://proxy.example:3128" } }))).rejects.toThrow(plugin.ProxySetupError);
    expect(h.started).toEqual([]);
  });

  it("throws when the router check fails, and checks again on the next request", async () => {
    let calls = 0;
    const flaky: StartRelay = async () => {
      calls += 1;
      if (calls === 1) throw new Error("attestation failed");
      return { baseUrl: "http://127.0.0.1:40009/v1", token: "token", close: () => undefined };
    };
    const h = harness(flaky);
    await expect(h.provider.prepareRuntimeAuthV2(context("key"))).rejects.toThrow("attestation failed");
    await expect(h.provider.prepareRuntimeAuthV2(context("key"))).resolves.toEqual({ apiKey: "token", baseUrl: "http://127.0.0.1:40009/v1" });
    expect(calls).toBe(2);
  });
});

describe("lifecycle", () => {
  it("closes every relay when OpenClaw disposes the plugin", async () => {
    const h = harness();
    await h.provider.prepareRuntimeAuthV2(context("key-a"));
    await h.provider.prepareRuntimeAuthV2(context("key-b"));
    expect(h.disposers.length).toBeGreaterThanOrEqual(1);
    for (const dispose of h.disposers) await dispose();
    expect(h.closed.sort()).toEqual(["key-a", "key-b"]);
    // After a dispose, the next request starts a new relay.
    await h.provider.prepareRuntimeAuthV2(context("key-a"));
    expect(h.started).toEqual(["key-a", "key-b", "key-a"]);
  });
});

describe("plugin config", () => {
  it("passes the router settings to the client and always uses the pinned tls transport", () => {
    const digest = "a".repeat(64);
    expect(plugin.clientOptions({ enclaveURL: "https://router.example", configRepo: "owner/repo@v1", releaseDigests: [digest] })).toEqual({
      transport: "tls",
      enclaveURL: "https://router.example",
      configRepo: "owner/repo@v1",
      releaseDigests: [digest],
    });
    expect(plugin.clientOptions({})).toEqual({ transport: "tls" });
  });

  it("matches the config schema of the manifest", () => {
    expect(Object.keys(manifest.configSchema.properties).sort()).toEqual(["configRepo", "enclaveURL", "releaseDigests"]);
    expect(manifest.configSchema.additionalProperties).toBe(false);
  });
});

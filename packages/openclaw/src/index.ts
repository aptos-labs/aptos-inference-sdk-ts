/**
 * OpenClaw plugin for the Aptos confidential inference router.
 *
 * OpenClaw's own OpenAI transport sends each model request to a relay in the OpenClaw process. The
 * relay verifies the router first and sends the request on a connection pinned to the attested key.
 */

import { readFileSync } from "node:fs";

import type { SecureClientOptions } from "@aptos-labs/inference-sdk";
import {
  defineSingleProviderPluginEntry,
  type OpenClawPluginApi,
  type PrepareRuntimeAuthContext,
  type PreparedRuntimeAuth,
  type ProviderDefinition,
} from "openclaw/plugin-sdk/provider-entry";

import { assertDirectLoopback } from "./guard.js";
import { RelayPool, type StartRelay } from "./relay.js";

export { ProxySetupError } from "./guard.js";

export const PLUGIN_ID = "aptos-inference";
export const PROVIDER_ID = "aptos";

const manifest: unknown = JSON.parse(readFileSync(new URL("../openclaw.plugin.json", import.meta.url), "utf8"));

/**
 * Builds the provider. `prepareRuntimeAuthV2` runs before OpenClaw sends a model request: it starts the
 * relay with the router key supplied by OpenClaw, then returns the local token and URL for its model HTTP client.
 */
export function createProvider(api: OpenClawPluginApi, start?: StartRelay): ProviderDefinition {
  const relays = new RelayPool(clientOptions(api.pluginConfig ?? {}), (line) => api.logger.warn(`aptos-inference: ${line}`), start);
  const close = (): Promise<void> => relays.close();
  api.lifecycle.onDispose?.(close);
  api.lifecycle.registerRuntimeLifecycle({ id: "aptos-inference-relay", description: "Closes the local relays", dispose: close });
  return {
    id: PROVIDER_ID,
    label: "Aptos confidential inference",
    docsPath: "https://github.com/aptos-labs/aptos-inference-sdk-ts/tree/main/packages/openclaw#readme",
    // The models come from the manifest. Live discovery would call the router through OpenClaw's own transport.
    catalog: {},
    async prepareRuntimeAuthV2(ctx: PrepareRuntimeAuthContext): Promise<PreparedRuntimeAuth> {
      // Returning nothing would make OpenClaw send the router key to the catalog URL, so every path returns or throws.
      if (typeof ctx.apiKey !== "string" || ctx.apiKey.trim() === "") {
        throw new Error("aptos-inference: no router API key. Set APTOS_INFERENCE_API_KEY or add an aptos auth profile");
      }
      assertDirectLoopback(ctx.env, ctx.config, PROVIDER_ID);
      const relay = await relays.acquire(ctx.apiKey.trim());
      return { apiKey: relay.token, baseUrl: relay.baseUrl };
    },
  };
}

/** Reads the plugin config (`plugins.entries.aptos-inference.config`). The schema in the manifest checks it first. */
export function clientOptions(config: Record<string, unknown>): SecureClientOptions {
  // Bun cannot check a tls pin, but OpenClaw requires Node.js.
  const options: SecureClientOptions = { transport: "tls" };
  if (typeof config.enclaveURL === "string") options.enclaveURL = config.enclaveURL;
  if (typeof config.configRepo === "string") options.configRepo = config.configRepo;
  if (Array.isArray(config.releaseDigests)) options.releaseDigests = config.releaseDigests.filter((digest): digest is string => typeof digest === "string");
  return options;
}

export default defineSingleProviderPluginEntry({
  id: PLUGIN_ID,
  name: "Aptos confidential inference",
  description: "Models of the Aptos confidential inference router, verified inside OpenClaw",
  manifest,
  provider: (api) => createProvider(api),
});

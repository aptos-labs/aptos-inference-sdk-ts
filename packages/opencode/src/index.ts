/** An AI SDK v6 provider for OpenCode and its forks. Each request goes through `SecureClient`. */

import { createOpenAICompatible, type OpenAICompatibleProvider } from "@ai-sdk/openai-compatible";
import { SecureClient, type SecureClientOptions, type Transport } from "@aptos-labs/inference-sdk";

export interface AptosInferenceSettings {
  /** Router API key. Defaults to `APTOS_INFERENCE_API_KEY`. */
  apiKey?: string;
  /** Router origin. Default: the Aptos inference router. */
  enclaveURL?: string;
  /** Repository whose signed releases the provider trusts, as `owner/repo` or `owner/repo@tag`. */
  configRepo?: string;
  /** Accept only these release digests. */
  releaseDigests?: string | readonly string[];
  /** `tls` under Node.js and `ehbp` under Bun by default. Bun cannot check a `tls` pin. */
  aptosTransport?: Transport;
  /** OpenCode's own transport. The Aptos values are accepted for compatibility with 1.x configurations. */
  transport?: "http" | "websocket" | Transport;
  /** Origin that receives `ehbp` requests. */
  relayURL?: string;
  /** Provider name. OpenCode passes the provider ID from its configuration. */
  name?: string;
  /** Headers added to each request. */
  headers?: Record<string, string>;
}

/**
 * OpenCode calls the first export whose name starts with `create`, with the provider options of its configuration.
 * It also passes a `fetch` that sends through the plain `fetch` of the runtime, so this provider never uses it.
 */
export function createAptosInference(settings: AptosInferenceSettings = {}): OpenAICompatibleProvider {
  const client = new SecureClient(clientOptions(settings));
  return createOpenAICompatible({
    name: settings.name ?? "aptos",
    baseURL: client.baseURL,
    ...(settings.headers === undefined ? {} : { headers: settings.headers }),
    includeUsage: true,
    fetch: client.fetch as typeof fetch,
  });
}

function clientOptions(settings: AptosInferenceSettings): SecureClientOptions {
  const legacyTransport = settings.transport === "tls" || settings.transport === "ehbp" ? settings.transport : undefined;
  const transport = settings.aptosTransport ?? legacyTransport ?? (typeof process.versions.bun === "string" ? "ehbp" : "tls");
  const options: SecureClientOptions = { transport };
  if (settings.apiKey !== undefined) options.apiKey = settings.apiKey;
  if (settings.enclaveURL !== undefined) options.enclaveURL = settings.enclaveURL;
  if (settings.configRepo !== undefined) options.configRepo = settings.configRepo;
  if (settings.releaseDigests !== undefined) options.releaseDigests = settings.releaseDigests;
  if (settings.relayURL !== undefined) options.relayURL = settings.relayURL;
  return options;
}

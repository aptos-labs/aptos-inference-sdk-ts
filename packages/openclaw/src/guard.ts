/**
 * Refuses setups in which OpenClaw would send the request to the relay through a proxy.
 * That request carries the prompt in clear text on the loopback interface.
 */

export class ProxySetupError extends Error {
  override readonly name = "ProxySetupError";
}

/** The NO_PROXY entries that make OpenClaw connect to 127.0.0.1 directly on any port. */
const LOOPBACK_BYPASS = new Set(["127.0.0.1", "127.0.0.0/8", "127.*"]);

/**
 * Throws a `ProxySetupError` when an environment proxy, OpenClaw's managed proxy, or a proxy in the
 * provider's request settings would carry the relay request.
 */
export function assertDirectLoopback(env: NodeJS.ProcessEnv, config: unknown, provider: string): void {
  // OpenClaw sends a loopback request through an HTTP proxy from the environment unless NO_PROXY matches it.
  const proxyName = proxyVariableName(env, "http_proxy") ?? proxyVariableName(env, "all_proxy");
  if (proxyName !== undefined && !bypassesLoopback(env)) {
    throw new ProxySetupError(
      `${proxyName} is set. Add 127.0.0.1 to NO_PROXY, or OpenClaw sends each prompt to the proxy in clear text`,
    );
  }
  const managed = record(record(config).proxy);
  const managedURL = string(env.OPENCLAW_PROXY_URL) ?? string(managed.proxyUrl);
  // Not supported: the managed proxy replaces HTTP agents in the process, and it is not known whether the TLS pin then runs.
  if (managedURL !== undefined && managed.enabled !== false) {
    throw new ProxySetupError("OpenClaw's managed proxy (proxy.proxyUrl or OPENCLAW_PROXY_URL) is not supported. Turn it off for this provider's process");
  }
  const request = record(record(record(record(config).models).providers)[provider]).request;
  if (record(request).proxy !== undefined) {
    throw new ProxySetupError(`models.providers.${provider}.request.proxy is set. Remove it: the request to the relay must not go through a proxy`);
  }
}

/** Reads a proxy variable as OpenClaw does: a lower-case variable, even an empty one, hides the upper-case one. */
function proxyVariableName(env: NodeJS.ProcessEnv, name: "http_proxy" | "all_proxy"): string | undefined {
  const variable = typeof env[name] === "string" ? name : name.toUpperCase();
  return string(env[variable]) === undefined ? undefined : variable;
}

function bypassesLoopback(env: NodeJS.ProcessEnv): boolean {
  const raw = env.no_proxy ?? env.NO_PROXY ?? "";
  // OpenClaw recognizes the wildcard only when it is the entire, untrimmed value.
  if (raw === "*") return true;
  return raw.split(/[,\s]/).some((entry) => LOOPBACK_BYPASS.has(entry.trim().toLowerCase()));
}

function string(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() !== "" ? value.trim() : undefined;
}

function record(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : {};
}

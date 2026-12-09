/** How to start a coding tool so that its model requests go to the local proxy. */

import { randomUUID } from "node:crypto";

export const TOOLS = ["claude", "codex"] as const;
export type Tool = (typeof TOOLS)[number];

export interface LaunchOptions {
  /** Origin of the local proxy, such as `http://127.0.0.1:49152`. */
  origin: string;
  /** The session token of the proxy. The tool gets this in place of the router API key. */
  token: string;
  model: string;
  /** Arguments for the tool itself. */
  args: readonly string[];
  /** The environment to start from, normally `process.env`. */
  env: NodeJS.ProcessEnv;
  /** A directory that only the user can read. The caller creates it and removes it after the tool exits. */
  directory: string;
}

export interface LaunchPlan {
  command: string;
  args: string[];
  env: NodeJS.ProcessEnv;
  /** Files to write before the tool starts. They hold the session token: write them with mode 0600. */
  files: { path: string; content: string }[];
  /**
   * Tool arguments that resume this session through `launch`, or undefined when the tool does not
   * save the session. The tool's own resume command does not use the proxy.
   */
  resume: string[] | undefined;
}

/** The arguments for the tool cannot be used with `launch`. The message is the whole report. */
export class LaunchError extends Error {}

/** The variable that carries the session token to Codex. */
export const TOKEN_VARIABLE = "APTOS_INFERENCE_PROXY_TOKEN";

/**
 * The switches that make Claude Code send model requests to a provider in place of
 * `ANTHROPIC_BASE_URL`, as Claude Code 2.1.331 reads them. One that is on bypasses the proxy.
 */
export const PROVIDER_SWITCHES = [
  "CLAUDE_CODE_USE_BEDROCK",
  "CLAUDE_CODE_USE_VERTEX",
  "CLAUDE_CODE_USE_FOUNDRY",
  "CLAUDE_CODE_USE_ANTHROPIC_AWS",
  "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD",
  "CLAUDE_CODE_USE_MANTLE",
  "CLAUDE_CODE_USE_GATEWAY",
] as const;

/**
 * Variables the tool must not inherit. The first three are the router API key and other keys for
 * the same API. A Claude host, such as the Claude desktop app, sets the last two for the sessions
 * it starts. With them, Claude Code 2.1.331 sends the host's credential in place of the session token.
 */
const NOT_INHERITED = new Set<string>([
  "APTOS_INFERENCE_API_KEY",
  "ANTHROPIC_API_KEY",
  "ANTHROPIC_AUTH_TOKEN",
  "CLAUDE_CODE_ENTRYPOINT",
  "CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH",
]);

/** The user's `NO_PROXY` entries and the loopback host: an HTTP proxy must not get the tool's requests to this proxy. */
function noProxy(env: NodeJS.ProcessEnv): { NO_PROXY: string; no_proxy: string } {
  const entries = [env.NO_PROXY, env.no_proxy].flatMap((value) => (value ?? "").split(/[\s,]+/)).filter((entry) => entry !== "");
  // "*" is for every host, but only when it is the whole value.
  const value = entries.includes("*") ? "*" : [...new Set([...entries, "127.0.0.1", "localhost"])].join(",");
  return { NO_PROXY: value, no_proxy: value };
}

function inherited(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = { ...env, ...noProxy(env) };
  for (const name of Object.keys(out)) {
    // Windows preserves the spelling of environment keys but looks them up case-insensitively.
    if (NOT_INHERITED.has(process.platform === "win32" ? name.toUpperCase() : name)) delete out[name];
  }
  return out;
}

/** The value of a flag: `--flag value` or `--flag=value`. `""` for a flag with no value, undefined for no flag. */
function flagValue(args: readonly string[], name: string, short?: string): string | undefined {
  for (const [index, arg] of args.entries()) {
    if (arg.startsWith(`${name}=`)) return arg.slice(name.length + 1);
    if (arg === name || arg === short) {
      const next = args[index + 1];
      return next === undefined || next.startsWith("-") ? "" : next;
    }
  }
  return undefined;
}

/** The model that the caller selects with the tool's own flag, as arguments for a resume. */
function modelArguments(args: readonly string[], short?: string): string[] {
  const model = flagValue(args, "--model", short);
  return model ? ["--model", model] : [];
}

/**
 * The session of a Claude Code run: arguments to add, and the arguments that resume it.
 * A new session gets an id here, so that `launch` can name it when Claude Code exits.
 */
function claudeSession(args: readonly string[]): { add: string[]; resume: string[] | undefined } {
  if (args.includes("--no-session-persistence")) return { add: [], resume: undefined };
  const chosen = flagValue(args, "--session-id");
  if (chosen) return { add: [], resume: ["--resume", chosen] };
  const resumed = flagValue(args, "--resume", "-r");
  const forked = args.includes("--fork-session");
  if (resumed && !forked) return { add: [], resume: ["--resume", resumed] };
  // Claude Code picks the session or its id: the bare flag lists the sessions to choose from.
  if (resumed !== undefined || forked || args.includes("--continue") || args.includes("-c")) return { add: [], resume: ["--resume"] };
  const id = randomUUID();
  return { add: ["--session-id", id], resume: ["--resume", id] };
}

function claude(options: LaunchOptions): LaunchPlan {
  const { model } = options;
  if (options.args.some((arg) => arg === "--settings" || arg.startsWith("--settings="))) {
    throw new LaunchError("launch passes its own --settings to claude: move your settings to a settings file of Claude Code");
  }
  if (options.args.some((arg) => arg === "--bg" || arg === "--background")) {
    throw new LaunchError("launch stops the proxy when claude exits, so it cannot serve a background session: start claude without --bg");
  }
  const variables = {
    ANTHROPIC_BASE_URL: options.origin,
    ANTHROPIC_AUTH_TOKEN: options.token,
    ANTHROPIC_MODEL: model,
    ANTHROPIC_DEFAULT_FABLE_MODEL: model,
    ANTHROPIC_DEFAULT_OPUS_MODEL: model,
    ANTHROPIC_DEFAULT_SONNET_MODEL: model,
    ANTHROPIC_DEFAULT_HAIKU_MODEL: model,
    CLAUDE_CODE_SUBAGENT_MODEL: model,
    // The user's environment or settings files can select a provider. That selection would bypass the proxy.
    ...Object.fromEntries(PROVIDER_SWITCHES.map((name) => [name, "0"])),
    // No telemetry, error reports or update checks to Anthropic from a confidential session.
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
    // The router's models do not take Anthropic's pre-release request fields or its attribution block.
    CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS: "1",
    CLAUDE_CODE_ATTRIBUTION_HEADER: "0",
    ...noProxy(options.env),
  };
  // The user's and the project's settings files can set these variables too, and a settings file
  // wins over the process environment. The --settings flag wins over those files. The token is
  // one of the variables, so the flag names a file: arguments show in the process list.
  const settings = `${options.directory}/settings.json`;
  const selectsModel = options.args.some((arg) => arg === "--model" || arg.startsWith("--model="));
  const session = claudeSession(options.args);
  return {
    command: "claude",
    args: ["--settings", settings, ...(selectsModel ? [] : ["--model", model]), ...session.add, ...options.args],
    env: { ...inherited(options.env), ...variables },
    files: [{ path: settings, content: JSON.stringify({ env: variables }) }],
    resume: session.resume && [...modelArguments(options.args), ...session.resume],
  };
}

function codexResume(args: readonly string[]): string[] | undefined {
  if (args.includes("--ephemeral")) return undefined;
  // Codex chooses the session id. With no id, `codex resume` lists the sessions to choose from.
  // The list leaves out `codex exec` sessions unless it is asked to include them.
  const exec = args[0] === "e" || args.includes("exec");
  return [...modelArguments(args, "-m"), "resume", ...(exec ? ["--include-non-interactive"] : [])];
}

function codex(options: LaunchOptions): LaunchPlan {
  const provider =
    `{ name = "Aptos confidential inference", base_url = ${JSON.stringify(`${options.origin}/v1`)}, ` +
    `env_key = "${TOKEN_VARIABLE}", wire_api = "responses" }`;
  return {
    command: "codex",
    args: ["-c", 'model_provider="aptos"', "-c", `model_providers.aptos=${provider}`, "-c", `model=${JSON.stringify(options.model)}`, ...options.args],
    env: { ...inherited(options.env), [TOKEN_VARIABLE]: options.token },
    files: [],
    resume: codexResume(options.args),
  };
}

export function planLaunch(tool: Tool, options: LaunchOptions): LaunchPlan {
  return tool === "claude" ? claude(options) : codex(options);
}

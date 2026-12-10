#!/usr/bin/env node
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type AddressInfo } from "node:net";
import { constants, tmpdir } from "node:os";
import { dirname, join, sep } from "node:path";
import { setImmediate as nextTurn, setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

import { SecureClient, type SecureClientOptions, type Transport, type VerificationDocument } from "@aptos-labs/inference-sdk";

import { isObject } from "./chat.js";
import { LaunchError, planLaunch, TOOLS, type LaunchPlan, type Tool } from "./launch.js";
import { createProxy, type ProxyOptions } from "./server.js";
import { acquireServiceLock } from "./service-lock.js";
import { probeModels } from "./service-probe.js";
import {
  DEFAULT_PORT,
  enable,
  forget,
  launchdPlist,
  LaunchdRemovalPending,
  lingers,
  load,
  makePrivateDirectory,
  manager,
  managerState,
  newToken,
  readSettings,
  registration,
  removeFiles,
  ServiceError,
  servicePaths,
  StagedServiceFiles,
  stop,
  systemdUnit,
  UNIT,
  unload,
  waitForLaunchdRemoval,
  writePrivate,
  type Manager,
  type ServicePaths,
  type ServiceSettings,
} from "./service.js";
import { UsageTally } from "./usage.js";

const HELP = `Usage:
  aptos-inference-proxy launch <claude|codex> [options] [-- <tool arguments>]
  aptos-inference-proxy serve [options]
  aptos-inference-proxy service <install|uninstall|status|token> [options]
  aptos-inference-proxy verify [options]

launch   Verify the router, start a private local proxy, and start the tool on it.
         The router API key comes from APTOS_INFERENCE_API_KEY or --api-key-file.
         The tool gets a token for this session only, not the API key.
serve    Verify the router and serve a local endpoint for any tool:
         OpenAI format at /v1, Anthropic format at /v1/messages.
         Each request must carry the router API key as its credential,
         or, with --api-key-file and --token-file, the token in the token file.
service  Keep serve running as a login service (launchd on macOS, systemd on Linux).
         install    Store the router API key and a new local token, and start the service.
                    The key comes from APTOS_INFERENCE_API_KEY or --api-key-file.
         uninstall  Stop the service and remove it, the stored key and the token.
         status     Show whether the service runs and answers.
         token      Print the local token that tools send to the service.
verify   Verify the router and print the verification document.

Options for launch:
  --model <id>            Model to use. Optional when the router serves one model.
  --api-key-file <path>   File that holds the router API key.

Options for serve:
  --port <number>         Local port. Default 3301.
  --default-model <id>    Model for requests that name a Claude model.
  --quiet                 Print a line only for a request that fails.
  --api-key-file <path>   Hold the router API key from this file. Needs --token-file.
  --token-file <path>     The local token that requests must carry. serve makes the file if it is missing.

Options for service install:
  --port, --default-model, --api-key-file and the connection options. The service
  uses them each time it starts.

Connection options:
  --enclave-url <url>         Router origin. Default: the Aptos inference router.
  --config-repo <repo[@tag]>  Repository whose signed releases the proxy trusts.
  --release-digest <sha256>   Accept only this release digest. Repeat it for several.
  --transport <tls|ehbp>      tls pins the attested certificate. ehbp encrypts request bodies.
  --relay-url <url>           Origin that receives ehbp requests.
`;

const OPTIONS = {
  help: { type: "boolean", short: "h" },
  model: { type: "string" },
  "api-key-file": { type: "string" },
  "token-file": { type: "string" },
  port: { type: "string" },
  "default-model": { type: "string" },
  quiet: { type: "boolean" },
  "enclave-url": { type: "string" },
  "config-repo": { type: "string" },
  "release-digest": { type: "string", multiple: true },
  transport: { type: "string" },
  "relay-url": { type: "string" },
} as const;

type Values = ReturnType<typeof parseArgs<{ options: typeof OPTIONS }>>["values"];

/** A mistake in how the command was called. The message is the whole report. */
class CliError extends Error {}

function clientOptions(values: Values): SecureClientOptions {
  const options: SecureClientOptions = {};
  if (values["enclave-url"] !== undefined) options.enclaveURL = values["enclave-url"];
  if (values["config-repo"] !== undefined) options.configRepo = values["config-repo"];
  if (values["release-digest"] !== undefined) options.releaseDigests = values["release-digest"];
  // The client refuses a value that is not a transport.
  if (values.transport !== undefined) options.transport = values.transport as Transport;
  if (values["relay-url"] !== undefined) options.relayURL = values["relay-url"];
  return options;
}

async function connect(options: SecureClientOptions): Promise<{ client: SecureClient; document: VerificationDocument }> {
  const client = new SecureClient(options);
  await client.ready();
  const document = client.getVerificationDocument();
  console.error(`verified ${document.enclaveHost}: release ${document.releaseTag ?? "(no tag)"}, digest ${document.releaseDigest}`);
  return { client, document };
}

async function listen(options: ProxyOptions, port: number): Promise<{ origin: string; close: () => void }> {
  const server = createProxy(options);
  // Loopback only: the proxy is for tools on this machine.
  server.listen(port, "127.0.0.1");
  await once(server, "listening");
  const address = server.address() as AddressInfo;
  return {
    origin: `http://127.0.0.1:${address.port}`,
    close: () => {
      server.close();
      server.closeAllConnections();
    },
  };
}

async function verify(values: Values): Promise<number> {
  const { client, document } = await connect(clientOptions(values));
  console.log(JSON.stringify(document, null, 2));
  client.reset();
  return 0;
}

function parsePort(values: Values): number {
  const port = Number(values.port ?? String(DEFAULT_PORT));
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new CliError("--port must be a number from 0 to 65535");
  return port;
}

/** Prints every request, or with --quiet only the requests that fail. */
function requestLog(values: Values): NonNullable<ProxyOptions["log"]> {
  return (line, _status, failed) => {
    if (!values.quiet || failed) console.error(line);
  };
}

/** Reads the token file, or makes it with a new token. */
function readToken(path: string): string {
  if (!existsSync(path)) {
    writePrivate(path, `${newToken()}\n`);
    console.error(`made a new token in ${path}`);
  }
  const token = readFileSync(path, "utf8").trim();
  if (!/^[\x21-\x7e]+$/.test(token)) throw new CliError(`${path} does not hold a token: it is empty or has a space or a line break inside`);
  return token;
}

async function serve(values: Values): Promise<number> {
  const port = parsePort(values);
  const keyFile = values["api-key-file"];
  const tokenFile = values["token-file"];
  if ((keyFile === undefined) !== (tokenFile === undefined)) throw new CliError("serve needs --api-key-file and --token-file together");
  const session = keyFile === undefined || tokenFile === undefined ? undefined : { apiKey: readApiKey(values), token: readToken(tokenFile) };
  const { client } = await connect({ ...clientOptions(values), ...(session === undefined ? {} : { apiKey: session.apiKey }) });
  // A wrong key would make every request fail later. Find it now.
  if (session !== undefined) await listModels(client);
  const options: ProxyOptions = { upstream: client, warn: (line) => console.error(line), log: requestLog(values) };
  if (session !== undefined) options.session = session;
  if (values["default-model"] !== undefined) options.defaultModel = values["default-model"];
  const proxy = await listen(options, port);
  console.error(`listening on ${proxy.origin} (OpenAI format at /v1, Anthropic format at /v1/messages)`);
  console.error(
    tokenFile === undefined ? "each request must carry the router API key as its credential" : `each request must carry the token in ${tokenFile} as its credential`,
  );
  await new Promise<void>((resolve) => {
    process.once("SIGINT", resolve);
    process.once("SIGTERM", resolve);
  });
  proxy.close();
  client.reset();
  return 0;
}

function readApiKey(values: Values): string {
  const path = values["api-key-file"];
  const key = (path === undefined ? (process.env.APTOS_INFERENCE_API_KEY ?? "") : readFileSync(path, "utf8")).trim();
  if (key === "") throw new CliError("no router API key: set APTOS_INFERENCE_API_KEY or pass --api-key-file");
  // fetch refuses such a key with an error that prints it.
  if (!/^[\x21-\x7e]+$/.test(key)) throw new CliError("the router API key has a character that a key cannot have, such as a space or a line break");
  return key;
}

/** The models that the router serves. The request also checks the API key of the client. */
async function listModels(client: SecureClient): Promise<string[]> {
  const response = await client.fetch(`${client.baseURL}/models`);
  if (!response.ok) throw new CliError(`the router refused the model list request with status ${response.status}: check the API key`);
  return modelIds(await response.json());
}

function modelIds(body: unknown): string[] {
  const entries = isObject(body) && Array.isArray(body.data) ? body.data : [];
  return entries.flatMap((entry) => (isObject(entry) && typeof entry.id === "string" ? [entry.id] : []));
}

async function chooseModel(client: SecureClient, requested: string | undefined): Promise<string> {
  const models = await listModels(client);
  if (requested !== undefined) {
    if (models.includes(requested)) return requested;
    throw new CliError(`the router does not serve ${requested}. It serves: ${models.join(", ")}`);
  }
  const [only] = models;
  if (only !== undefined && models.length === 1) return only;
  throw new CliError(`choose a model with --model. The router serves: ${models.join(", ")}`);
}

function run(plan: LaunchPlan): Promise<number> {
  return new Promise((resolve, reject) => {
    const child = spawn(plan.command, plan.args, { stdio: "inherit", env: plan.env });
    // The terminal sends Ctrl-C to the tool as well. The tool decides what it means.
    const ignore = (): void => undefined;
    const stop = (): void => void child.kill("SIGTERM");
    process.on("SIGINT", ignore);
    process.on("SIGTERM", stop);
    process.on("SIGHUP", stop);
    const settle = (): void => {
      process.off("SIGINT", ignore);
      process.off("SIGTERM", stop);
      process.off("SIGHUP", stop);
    };
    child.once("error", (error: NodeJS.ErrnoException) => {
      settle();
      reject(error.code === "ENOENT" ? new CliError(`${plan.command} is not installed, or it is not on PATH`) : error);
    });
    child.once("exit", (code, signal) => {
      settle();
      resolve(code ?? 128 + (signal === null ? 0 : (constants.signals[signal] ?? 0)));
    });
  });
}

function shellWord(word: string): string {
  return /^[\w@%+=:,./-]+$/.test(word) ? word : `'${word.replaceAll("'", `'\\''`)}'`;
}

/** The launch command that resumes a session with the same model and the same router checks. */
function resumeCommand(values: Values, tool: Tool, model: string, resume: string[]): string {
  const words = ["aptos-inference-proxy", "launch", tool, "--model", model];
  for (const name of ["api-key-file", "enclave-url", "config-repo", "transport", "relay-url"] as const) {
    const value = values[name];
    if (value !== undefined) words.push(`--${name}`, value);
  }
  for (const digest of values["release-digest"] ?? []) words.push("--release-digest", digest);
  return [...words, "--", ...resume].map(shellWord).join(" ");
}

async function launch(values: Values, tool: string | undefined, args: string[]): Promise<number> {
  if (!TOOLS.includes(tool as Tool)) throw new CliError(`launch needs a tool: ${TOOLS.join(" or ")}`);
  const apiKey = readApiKey(values);
  const { client } = await connect({ ...clientOptions(values), apiKey });
  const model = await chooseModel(client, values.model);
  const token = randomBytes(32).toString("base64url");
  const usage = new UsageTally();
  const proxy = await listen({ upstream: client, session: { token, apiKey }, defaultModel: model, usage }, 0);
  let directory: string | undefined;
  let plan: LaunchPlan;
  let code: number;
  try {
    // mkdtemp makes the directory with mode 0700: the files in it hold the session token.
    directory = mkdtempSync(join(tmpdir(), "aptos-inference-proxy-"));
    plan = planLaunch(tool as Tool, { origin: proxy.origin, token, model, args, env: process.env, directory });
    for (const file of plan.files) writeFileSync(file.path, file.content, { mode: 0o600 });
    console.error(`starting ${plan.command} on ${model} through ${proxy.origin}`);
    code = await run(plan);
  } finally {
    proxy.close();
    client.reset();
    if (directory !== undefined) rmSync(directory, { recursive: true, force: true });
  }
  const { command } = plan;
  for (const line of usage.summary()) console.error(line);
  const sawModelRequest = usage.dispatched > 0 || usage.failed > 0;
  if (plan.resume !== undefined && sawModelRequest) {
    // The tool prints its own resume command. That command does not use the proxy.
    console.error(`to resume this session through the proxy, run: ${resumeCommand(values, tool as Tool, model, plan.resume)}`);
    console.error(`do not resume it with ${command} alone: ${command} then uses your own ${command} configuration, which can send the conversation to another provider`);
  }
  if (usage.refused > 0) {
    console.error(
      `warning: the proxy refused ${usage.refused} requests from ${command} because they did not carry the token of this session. ` +
        `A settings file of ${command} can set a different credential.`,
    );
  }
  if (usage.failed > 0) {
    console.error(`warning: ${usage.failed} requests from ${command} failed. The last error: ${usage.lastFailure ?? "(none)"}`);
  }
  if (!sawModelRequest && usage.refused === 0) {
    console.error(
      `warning: ${command} sent no model request through the proxy. ` +
        "If it answered you, its requests went to another endpoint: check its settings files for a base URL or provider.",
    );
  }
  return code;
}

/** The path of this program. The service starts this copy. */
function programPath(): string {
  const path = fileURLToPath(import.meta.url);
  if (path.includes(`${sep}_npx${sep}`)) {
    throw new CliError("install the package with npm install -g before you install the service: npx can remove its copy of the package");
  }
  return path;
}

/** The serve command that the service runs. It names files, not secrets: the command line shows in the process list. */
function serviceCommand(values: Values, paths: ServicePaths, port: number): string[] {
  const words = [process.execPath, programPath(), "serve", "--port", String(port), "--api-key-file", paths.apiKey, "--token-file", paths.token, "--quiet"];
  for (const name of ["default-model", "enclave-url", "config-repo", "transport", "relay-url"] as const) {
    const value = values[name];
    if (value !== undefined) words.push(`--${name}`, value);
  }
  for (const digest of values["release-digest"] ?? []) words.push("--release-digest", digest);
  return words;
}

function definition(kind: Manager, command: string[], paths: ServicePaths): string {
  return kind === "launchd" && paths.log !== undefined ? launchdPlist(command, paths.log) : systemdUnit(command);
}

function logHint(kind: Manager, paths: ServicePaths): string {
  return kind === "launchd" ? `log: ${paths.log ?? "(none)"}` : `log: journalctl --user -u ${UNIT}`;
}

async function portIsFree(port: number): Promise<boolean> {
  const server = createServer();
  try {
    server.listen(port, "127.0.0.1");
    await once(server, "listening");
    return true;
  } catch {
    return false;
  } finally {
    server.close();
  }
}

function storedToken(paths: ServicePaths): string {
  if (readSettings(paths) === undefined) throw new CliError("the service is not installed: run aptos-inference-proxy service install");
  const token = existsSync(paths.token) ? readFileSync(paths.token, "utf8").trim() : "";
  if (!/^[\x21-\x7e]+$/.test(token)) throw new CliError(`${paths.token} does not hold a token: install the service again`);
  return token;
}

/** Asks the service for the model list. A reply checks the port, the token, the stored key and the router. */
async function askService(port: number, token: string, timeoutMs: number, signal?: AbortSignal): Promise<string[]> {
  return modelIds(await probeModels(port, token, timeoutMs, signal));
}

/** Waits for the service to answer. It verifies the router when it starts, which takes a few seconds. */
async function waitForService(port: number, token: string, timeoutMs: number, signal?: AbortSignal): Promise<string[]> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    signal?.throwIfAborted();
    try {
      return await askService(port, token, 10_000, signal);
    } catch (error) {
      signal?.throwIfAborted();
      if (Date.now() > deadline) throw error;
    }
    await delay(500, undefined, { signal });
  }
}

async function serviceInstall(values: Values): Promise<number> {
  const kind = manager();
  const port = parsePort(values);
  if (port === 0) throw new CliError("the service needs a fixed port: pass --port with a number from 1 to 65535");
  const paths = servicePaths(kind);
  const replacement = definition(kind, serviceCommand(values, paths, port), paths);
  const apiKey = readApiKey(values);
  const { client } = await connect({ ...clientOptions(values), apiKey });
  try {
    console.error(`the router serves: ${(await listModels(client)).join(", ")}`);
  } finally {
    client.reset();
  }
  const prior = registration(kind);
  if (prior.started && !existsSync(paths.definition)) throw new ServiceError(`a service is already loaded without ${paths.definition}`);
  const priorToken = existsSync(paths.token) ? readFileSync(paths.token, "utf8").trim() : "";
  const kept = /^[\x21-\x7e]+$/.test(priorToken);
  const token = kept ? priorToken : newToken();
  let priorSettings: ServiceSettings | undefined;
  if (prior.started) {
    // Reinstall can repair damaged settings; the original definition can still restart the job.
    try {
      priorSettings = readSettings(paths);
    } catch {
      // Its definition can still be restored and checked through the manager.
    }
  }
  const busy = (): CliError => new CliError(`port ${port} is in use: pass --port with a free port`);
  // Without readable settings, the running service may be the process holding this port.
  const mayBePreviousPort = prior.started && (priorSettings === undefined || priorSettings.port === port);
  if (!mayBePreviousPort && !(await portIsFree(port))) throw busy();

  let models: string[];
  const existingDirectory = existsSync(paths.directory);
  makePrivateDirectory(paths.directory);
  const files = new StagedServiceFiles();
  let installed = false;
  let keepBackups = false;
  const interruption = new AbortController();
  const interrupt = (signal: NodeJS.Signals): void => interruption.abort(new ServiceError(`service install interrupted by ${signal}`));
  process.on("SIGINT", interrupt);
  process.on("SIGTERM", interrupt);
  try {
    mkdirSync(dirname(paths.definition), { recursive: true });
    files.add(paths.apiKey, `${apiKey}\n`);
    if (!kept) files.add(paths.token, `${token}\n`);
    files.add(paths.settings, `${JSON.stringify({ port, signedProbe: true })}\n`);
    files.add(paths.definition, replacement);
    let previousStopped = false;
    let startAttempted = false;
    try {
      if (prior.started) {
        stop(kind);
        previousStopped = true;
      }
      if (!(await portIsFree(port))) throw busy();
      interruption.signal.throwIfAborted();
      files.apply();
      startAttempted = true;
      load(kind, paths);
      models = await waitForService(port, token, 60_000, interruption.signal);
      interruption.signal.throwIfAborted();
      if (!prior.enabled) enable(kind, true);
      // Let signals queued during synchronous manager commands reach the transaction before committing.
      await nextTurn();
      interruption.signal.throwIfAborted();
      installed = true;
    } catch (error) {
      const removalPending = error instanceof LaunchdRemovalPending;
      // A rejected stop leaves the old job alone. An accepted bootout must be recovered even after a timeout.
      if (prior.started && !previousStopped && !removalPending) throw error;
      try {
        if (removalPending) waitForLaunchdRemoval();
        if (startAttempted) {
          const current = registration(kind);
          if (current.started) {
            try {
              stop(kind);
            } catch (stopError) {
              if (!(stopError instanceof LaunchdRemovalPending)) throw stopError;
              waitForLaunchdRemoval();
            }
          }
          if (!prior.enabled && current.enabled) enable(kind, false);
        }
        files.restore();
        if (prior.started) {
          load(kind, paths);
          if (priorSettings?.signedProbe && kept) {
            await waitForService(priorSettings.port, priorToken, 60_000);
          } else if (!registration(kind).started) {
            throw new ServiceError("the previous service did not restart");
          }
        } else if (startAttempted) {
          forget(kind);
        }
      } catch (rollbackError) {
        keepBackups = true;
        throw new ServiceError(`install failed (${String(error)}); restoring the previous service also failed (${String(rollbackError)}). Staged files remain beside the service files. ${logHint(kind, paths)}`);
      }
      const cause = interruption.signal.aborted ? interruption.signal.reason : error;
      const restored = prior.started && (removalPending || interruption.signal.aborted) ? " The previous service was restored." : "";
      throw new ServiceError(`${cause instanceof Error ? cause.message : String(cause)}.${restored} ${logHint(kind, paths)}`);
    }
  } finally {
    process.off("SIGINT", interrupt);
    process.off("SIGTERM", interrupt);
    if (!keepBackups) {
      files.close();
      if (!installed && !existingDirectory) rmdirSync(paths.directory);
    }
  }
  console.error(`the service runs on port ${port} and serves: ${models.join(", ")}`);
  console.error(`OpenAI format:    http://127.0.0.1:${port}/v1`);
  console.error(`Anthropic format: http://127.0.0.1:${port}`);
  console.error(
    `credential: the token that aptos-inference-proxy service token prints (${kept ? "the token of the earlier install" : "a new token"})`,
  );
  console.error(logHint(kind, paths));
  if (kind === "systemd" && lingers() === false) {
    console.error(
      "warning: systemd stops your services when you log out. To keep the service running, run: sudo loginctl enable-linger $USER",
    );
  }
  return 0;
}

function serviceUninstall(): number {
  const kind = manager();
  const paths = servicePaths(kind);
  unload(kind);
  const removed = removeFiles(paths);
  if (removed.includes(paths.definition)) forget(kind);
  console.error(removed.length === 0 ? "the service is not installed" : `stopped the service and removed ${removed.join(" and ")}`);
  return 0;
}

async function serviceStatus(): Promise<number> {
  const kind = manager();
  const paths = servicePaths(kind);
  const settings = readSettings(paths);
  if (settings === undefined) {
    console.error("the service is not installed: run aptos-inference-proxy service install");
    return 1;
  }
  const state = managerState(kind);
  console.error(`service: ${state.text}, port ${settings.port}`);
  if (!state.running) {
    console.error(logHint(kind, paths));
    return 1;
  }
  let answers = false;
  try {
    console.error(`answers: the router serves ${(await askService(settings.port, storedToken(paths), 30_000)).join(", ")}`);
    answers = true;
  } catch (error) {
    console.error(`does not answer: ${error instanceof Error ? error.message : String(error)}`);
  }
  console.error(logHint(kind, paths));
  return answers ? 0 : 1;
}

async function service(values: Values, args: string[]): Promise<number> {
  const [action, ...extra] = args;
  if (extra.length > 0) throw new CliError(`service ${action ?? ""} takes no more arguments: ${extra.join(" ")}`);
  if (action === "install" || action === "uninstall") {
    const release = acquireServiceLock(servicePaths(manager()).directory);
    try {
      return action === "install" ? await serviceInstall(values) : serviceUninstall();
    } finally {
      release();
    }
  }
  if (action === "status") return serviceStatus();
  if (action === "token") {
    console.log(storedToken(servicePaths(manager())));
    return 0;
  }
  throw new CliError(`service needs an action: install, uninstall, status or token\n\n${HELP}`);
}

async function main(argv: string[]): Promise<number> {
  let parsed: ReturnType<typeof parseArgs<{ options: typeof OPTIONS; allowPositionals: true }>>;
  try {
    parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true });
  } catch (error) {
    throw new CliError(`${error instanceof Error ? error.message : String(error)}\n\n${HELP}`);
  }
  const { values, positionals } = parsed;
  const [command, ...rest] = positionals;
  if (values.help === true || command === undefined) {
    console.log(HELP);
    return command === undefined && values.help !== true ? 2 : 0;
  }
  if (command === "launch") return launch(values, rest[0], rest.slice(1));
  if (command === "service") return service(values, rest);
  if (rest.length > 0) throw new CliError(`${command} takes no arguments: ${rest.join(" ")}`);
  if (command === "serve") return serve(values);
  if (command === "verify") return verify(values);
  throw new CliError(`unknown command ${command}\n\n${HELP}`);
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    const plain = error instanceof CliError || error instanceof LaunchError || error instanceof ServiceError;
    console.error(plain ? error.message : error instanceof Error ? `${error.name}: ${error.message}` : String(error));
    process.exitCode = 1;
  },
);

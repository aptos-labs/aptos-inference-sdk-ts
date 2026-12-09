#!/usr/bin/env node
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { constants, tmpdir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";

import { SecureClient, type SecureClientOptions, type Transport, type VerificationDocument } from "@aptos-labs/inference-sdk";

import { isObject } from "./chat.js";
import { LaunchError, planLaunch, TOOLS, type LaunchPlan, type Tool } from "./launch.js";
import { createProxy, type ProxyOptions } from "./server.js";
import { UsageTally } from "./usage.js";

const HELP = `Usage:
  aptos-inference-proxy launch <claude|codex> [options] [-- <tool arguments>]
  aptos-inference-proxy serve [options]
  aptos-inference-proxy verify [options]

launch   Verify the router, start a private local proxy, and start the tool on it.
         The router API key comes from APTOS_INFERENCE_API_KEY or --api-key-file.
         The tool gets a token for this session only, not the API key.
serve    Verify the router and serve a local endpoint for any tool:
         OpenAI format at /v1, Anthropic format at /v1/messages.
         Each request must carry the router API key as its credential.
verify   Verify the router and print the verification document.

Options for launch:
  --model <id>            Model to use. Optional when the router serves one model.
  --api-key-file <path>   File that holds the router API key.

Options for serve:
  --port <number>         Local port. Default 3301.
  --default-model <id>    Model for requests that name a Claude model.
  --quiet                 Do not print one line per request.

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

async function serve(values: Values): Promise<number> {
  const port = Number(values.port ?? "3301");
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new CliError("--port must be a number from 0 to 65535");
  const { client } = await connect(clientOptions(values));
  const options: ProxyOptions = { upstream: client, warn: (line) => console.error(line) };
  if (values["default-model"] !== undefined) options.defaultModel = values["default-model"];
  if (values.quiet !== true) options.log = (line) => console.error(line);
  const proxy = await listen(options, port);
  console.error(`listening on ${proxy.origin} (OpenAI format at /v1, Anthropic format at /v1/messages)`);
  console.error("each request must carry the router API key as its credential");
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

async function chooseModel(client: SecureClient, requested: string | undefined): Promise<string> {
  const response = await client.fetch(`${client.baseURL}/models`);
  if (!response.ok) throw new CliError(`the router refused the model list request with status ${response.status}: check the API key`);
  const body: unknown = await response.json();
  const entries = isObject(body) && Array.isArray(body.data) ? body.data : [];
  const models = entries.flatMap((entry) => (isObject(entry) && typeof entry.id === "string" ? [entry.id] : []));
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
    const plain = error instanceof CliError || error instanceof LaunchError;
    console.error(plain ? error.message : error instanceof Error ? `${error.name}: ${error.message}` : String(error));
    process.exitCode = 1;
  },
);

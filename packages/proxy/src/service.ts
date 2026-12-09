/** Runs `serve` as a login service: a launchd agent on macOS, a systemd user unit on Linux. */

import { execFileSync, type ExecFileSyncOptionsWithStringEncoding } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir, userInfo } from "node:os";
import { dirname, isAbsolute, join, relative, sep } from "node:path";

export const LABEL = "com.aptoslabs.inference-proxy";
export const UNIT = "aptos-inference-proxy.service";
export const DEFAULT_PORT = 3301;

export type Manager = "launchd" | "systemd";

/** The service cannot be installed, changed or read. The message is the whole report. */
export class ServiceError extends Error {}

export function manager(platform: NodeJS.Platform = process.platform): Manager {
  if (platform === "darwin") return "launchd";
  if (platform === "linux") return "systemd";
  throw new ServiceError(
    `service supports macOS and Linux, not ${platform}. Run serve with --api-key-file and --token-file under the service manager of your system`,
  );
}

export interface ServicePaths {
  /** A directory that only the user can read. It holds the files below. */
  directory: string;
  apiKey: string;
  token: string;
  /** The port and the other settings that `status` reads. */
  settings: string;
  /** The launchd property list or the systemd unit. It holds no secret. */
  definition: string;
  /** The log file. Undefined for systemd, which logs to the journal. */
  log: string | undefined;
}

export function servicePaths(kind: Manager, env: NodeJS.ProcessEnv = process.env, home: string = homedir()): ServicePaths {
  if (kind === "launchd") {
    const directory = join(home, "Library", "Application Support", "aptos-inference-proxy");
    return {
      ...files(directory),
      definition: join(home, "Library", "LaunchAgents", `${LABEL}.plist`),
      log: join(home, "Library", "Logs", "aptos-inference-proxy.log"),
    };
  }
  // The XDG specification says to ignore a relative path.
  const configured = env.XDG_CONFIG_HOME;
  const config = configured !== undefined && isAbsolute(configured) ? configured : join(home, ".config");
  return { ...files(join(config, "aptos-inference-proxy")), definition: join(config, "systemd", "user", UNIT), log: undefined };
}

function files(directory: string): Pick<ServicePaths, "directory" | "apiKey" | "token" | "settings"> {
  return { directory, apiKey: join(directory, "api-key"), token: join(directory, "token"), settings: join(directory, "service.json") };
}

export function newToken(): string {
  return randomBytes(32).toString("base64url");
}

/** Replaces the file in one step. A reader never sees a part of it, and the file has mode 0600 from the start. */
export function writePrivate(path: string, content: string): void {
  const temporary = `${path}.${randomBytes(6).toString("hex")}.tmp`;
  writeFileSync(temporary, content, { mode: 0o600, flag: "wx" });
  renameSync(temporary, path);
}

export function makePrivateDirectory(path: string): void {
  mkdirSync(path, { recursive: true, mode: 0o700 });
  // mkdir leaves the mode of a directory that exists.
  chmodSync(path, 0o700);
}

function xml(text: string): string {
  if (/[^\t\n\r\u0020-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/u.test(text)) {
    throw new ServiceError("a value for the launchd definition contains an invalid XML character");
  }
  return text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&apos;");
}

export function launchdPlist(command: readonly string[], log: string): string {
  const words = command.map((word) => `    <string>${xml(word)}</string>`).join("\n");
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${LABEL}</string>
  <key>ProgramArguments</key>
  <array>
${words}
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>StandardOutPath</key>
  <string>${xml(log)}</string>
  <key>StandardErrorPath</key>
  <string>${xml(log)}</string>
</dict>
</plist>
`;
}

/** One word of a systemd command line. systemd expands `%` and `$` even inside quotes. */
function unitWord(word: string): string {
  if (/[\x00-\x1f\x7f]/.test(word)) throw new ServiceError(`a path of the service has a control character: ${JSON.stringify(word)}`);
  return `"${word.replaceAll("\\", "\\\\").replaceAll('"', '\\"').replaceAll("%", "%%").replaceAll("$", "$$$$")}"`;
}

export function systemdUnit(command: readonly string[]): string {
  return `[Unit]
Description=Aptos confidential inference proxy

[Service]
ExecStart=${command.map(unitWord).join(" ")}
Restart=always
RestartSec=10
UMask=0077

[Install]
WantedBy=default.target
`;
}

/** Runs a command of the service manager and returns its output. */
export type Runner = (program: string, args: readonly string[], timeoutMs?: number) => string;

class ManagerCommandError extends ServiceError {
  constructor(message: string, readonly status: number | undefined, readonly stdout: string) {
    super(message);
  }
}

export const runCommand: Runner = (program, args, timeoutMs) => {
  // A terminal interrupt goes to the installer. Let each manager operation finish so rollback knows its outcome.
  const options: ExecFileSyncOptionsWithStringEncoding & { detached: true } = {
    detached: true,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    ...(timeoutMs === undefined ? {} : { timeout: timeoutMs, killSignal: "SIGKILL" }),
  };
  try {
    return execFileSync(program, args, options);
  } catch (error) {
    const failed = error as NodeJS.ErrnoException & { stderr?: string; stdout?: string; status?: number };
    if (failed.code === "ENOENT") throw new ServiceError(`${program} is not installed, or it is not on PATH`);
    const reason = (failed.stderr ?? "").trim() || (failed.stdout ?? "").trim() || failed.code || `exit status ${failed.status ?? "unknown"}`;
    throw new ManagerCommandError(`${program} ${args.join(" ")} failed: ${reason}`, failed.status, failed.stdout ?? "");
  }
};

function launchdTarget(): string {
  return `gui/${userInfo().uid}`;
}

/** A loaded launchd job or a systemd unit that should resume after a failed update. */
export interface Registration {
  started: boolean;
  enabled: boolean;
}

function sameSystemdInstallation(fragment: string, paths: ServicePaths): boolean {
  if (fragment === paths.definition) return true;
  // Compare the config roots, since both the unit and the credential directory belong to them.
  // A symlink to just the unit in a different config root does not identify the same credentials.
  const configRoot = dirname(paths.directory);
  const unitSuffix = sep + relative(configRoot, paths.definition);
  if (!isAbsolute(fragment) || !fragment.endsWith(unitSuffix)) return false;
  const fragmentRoot = fragment.slice(0, -unitSuffix.length) || sep;
  const options = { bigint: true, throwIfNoEntry: false } as const;
  const expected = statSync(configRoot, options);
  const loaded = statSync(fragmentRoot, options);
  return expected !== undefined && loaded !== undefined && expected.dev === loaded.dev && expected.ino === loaded.ino;
}

/** Read the manager before changing files. Only the manager's positive "absent" result is ignored. */
export function registration(kind: Manager, run: Runner = runCommand, timeoutMs?: number): Registration {
  if (kind === "launchd") {
    try {
      run("launchctl", ["print", `${launchdTarget()}/${LABEL}`], timeoutMs);
      return { started: true, enabled: false };
    } catch (error) {
      if (error instanceof ServiceError && error.message.includes(`Could not find service "${LABEL}"`)) {
        return { started: false, enabled: false };
      }
      throw error;
    }
  }
  let shown: string;
  try {
    shown = run("systemctl", ["--user", "show", UNIT, "--property=LoadState,ActiveState,UnitFileState,FragmentPath"]);
  } catch (error) {
    if (!(error instanceof ManagerCommandError && error.status === 4 && /^LoadState=not-found$/m.test(error.stdout))) throw error;
    shown = error.stdout;
  }
  const field = (name: string): string | undefined => new RegExp(`^${name}=(.*)$`, "m").exec(shown)?.[1];
  const load = field("LoadState");
  const active = field("ActiveState");
  if (load === "not-found" && (active === undefined || active === "inactive")) return { started: false, enabled: false };
  const unitFile = field("UnitFileState");
  if (!load || !active || unitFile === undefined) throw new ServiceError(`systemctl could not read the state of ${UNIT}`);
  const registered = field("FragmentPath");
  const paths = servicePaths(kind);
  if (!registered) throw new ServiceError(`systemctl did not report the installed unit path for ${UNIT}`);
  if (!sameSystemdInstallation(registered, paths)) {
    throw new ServiceError(`${UNIT} is registered at ${registered}, but the current configuration expects ${paths.definition}. Run the command with the XDG_CONFIG_HOME used at installation.`);
  }
  return { started: active !== "inactive" && active !== "failed", enabled: unitFile === "enabled" || unitFile === "enabled-runtime" };
}

/** Start the staged definition. Keep systemd's login configuration until the service is healthy. */
export function load(kind: Manager, paths: ServicePaths, run: Runner = runCommand): void {
  if (kind === "launchd") {
    run("launchctl", ["bootstrap", launchdTarget(), paths.definition]);
    return;
  }
  forget(kind, run);
  run("systemctl", ["--user", "start", UNIT]);
}

/** Allow launchd's default 20-second termination grace period plus time to deregister the job. */
export const LAUNCHD_REMOVAL_TIMEOUT_MS = 30_000;

/** launchd accepted bootout. Removal may still complete after this error. */
export class LaunchdRemovalPending extends ServiceError {}

export function waitForLaunchdRemoval(
  run: Runner = runCommand,
  pause: (ms: number) => void = sleep,
  now: () => number = () => performance.now(),
): void {
  const deadline = now() + LAUNCHD_REMOVAL_TIMEOUT_MS;
  let lastState = "the job is still registered";
  for (let remaining = deadline - now(); remaining > 0; remaining = deadline - now()) {
    try {
      if (!registration("launchd", run, Math.ceil(remaining)).started) return;
      lastState = "the job is still registered";
    } catch (error) {
      // A manager query can fail temporarily after bootout. Only a confirmed absence permits bootstrap.
      lastState = error instanceof Error ? error.message : String(error);
    }
    const delay = Math.min(250, deadline - now());
    if (delay > 0) pause(delay);
  }
  throw new LaunchdRemovalPending(
    `launchd accepted bootout for ${LABEL} but removal was not confirmed within ${LAUNCHD_REMOVAL_TIMEOUT_MS / 1000} s (${lastState})`,
  );
}

/** Stops the service and returns when the manager no longer runs it. */
export function stop(kind: Manager, run: Runner = runCommand, wait = waitForLaunchdRemoval): void {
  if (kind === "systemd") {
    run("systemctl", ["--user", "stop", UNIT]);
    return;
  }
  run("launchctl", ["bootout", `${launchdTarget()}/${LABEL}`]);
  wait(run);
}

function sleep(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

export function enable(kind: Manager, enabled: boolean, run: Runner = runCommand): void {
  if (kind === "systemd") run("systemctl", ["--user", enabled ? "enable" : "disable", UNIT]);
}

/** Stop first. A failed stop leaves the credential files and login configuration intact. */
export function unload(kind: Manager, run: Runner = runCommand): void {
  const prior = registration(kind, run);
  if (prior.started) stop(kind, run);
  if (prior.enabled) enable(kind, false, run);
}

/** After an uninstall, systemd still knows the unit until it reloads. */
export function forget(kind: Manager, run: Runner = runCommand): void {
  if (kind === "systemd") run("systemctl", ["--user", "daemon-reload"]);
}

export interface ManagerState {
  running: boolean;
  /** One line for the user, such as `running (pid 123)` or `not running, last exit status 1`. */
  text: string;
}

export function managerState(kind: Manager, run: Runner = runCommand): ManagerState {
  if (kind === "launchd") {
    let printed: string;
    try {
      printed = run("launchctl", ["print", `${launchdTarget()}/${LABEL}`]);
    } catch {
      return { running: false, text: "not loaded in launchd" };
    }
    const field = (name: string): string | undefined => new RegExp(`^\\s*${name} = (.+)$`, "m").exec(printed)?.[1]?.trim();
    const state = field("state") ?? "unknown";
    const pid = field("pid");
    const exit = field("last exit code");
    const running = state === "running";
    return { running, text: running ? `running (pid ${pid ?? "unknown"})` : `${state}${exit === undefined ? "" : `, last exit: ${exit}`}` };
  }
  let shown: string;
  try {
    shown = run("systemctl", ["--user", "show", UNIT, "--property=ActiveState,SubState,MainPID,ExecMainStatus"]);
  } catch (error) {
    return { running: false, text: error instanceof Error ? error.message : String(error) };
  }
  const values = new Map(shown.split("\n").flatMap((line) => (line.includes("=") ? [line.split("=", 2) as [string, string]] : [])));
  const running = values.get("ActiveState") === "active" && values.get("SubState") === "running";
  return {
    running,
    text: running
      ? `running (pid ${values.get("MainPID") ?? "unknown"})`
      : `${values.get("ActiveState") ?? "unknown"}/${values.get("SubState") ?? "unknown"}, last exit status ${values.get("ExecMainStatus") ?? "unknown"}`,
  };
}

/** False when the user's systemd stops at logout, which stops the service too. Undefined when it is not known. */
export function lingers(run: Runner = runCommand): boolean | undefined {
  try {
    return run("loginctl", ["show-user", userInfo().username, "--property=Linger", "--value"]).trim() === "yes";
  } catch {
    return undefined;
  }
}

export interface ServiceSettings {
  port: number;
  signedProbe: boolean;
}

export function readSettings(paths: ServicePaths): ServiceSettings | undefined {
  if (!existsSync(paths.definition) || !existsSync(paths.settings)) return undefined;
  const parsed: unknown = JSON.parse(readFileSync(paths.settings, "utf8"));
  const port = typeof parsed === "object" && parsed !== null && "port" in parsed ? parsed.port : undefined;
  if (typeof port !== "number") throw new ServiceError(`${paths.settings} names no port: install the service again`);
  return { port, signedProbe: parsed !== null && typeof parsed === "object" && "signedProbe" in parsed && parsed.signedProbe === true };
}

/** Keep private copies on the destination filesystem so applying and reverting use atomic renames. */
export class StagedServiceFiles {
  private files: { path: string; directory: string; existed: boolean; applied: boolean }[] = [];

  add(path: string, content: string): void {
    const directory = mkdtempSync(join(dirname(path), ".aptos-proxy-stage-"));
    const file = { path, directory, existed: existsSync(path), applied: false };
    this.files.push(file);
    if (file.existed) copyFileSync(path, join(directory, "previous"));
    writeFileSync(join(directory, "next"), content, { mode: 0o600 });
  }

  apply(): void {
    for (const file of this.files) {
      renameSync(join(file.directory, "next"), file.path);
      file.applied = true;
    }
  }

  restore(): void {
    for (const file of this.files) {
      if (!file.applied) continue;
      if (file.existed) renameSync(join(file.directory, "previous"), file.path);
      else rmSync(file.path, { force: true });
      file.applied = false;
    }
  }

  close(): void {
    for (const file of this.files) rmSync(file.directory, { recursive: true, force: true });
  }
}

/** Removes the definition and the directory with the key and the token. Returns the paths it removed. */
export function removeFiles(paths: ServicePaths): string[] {
  const removed = [paths.definition, paths.directory].filter((path) => existsSync(path));
  rmSync(paths.definition, { force: true });
  rmSync(paths.directory, { recursive: true, force: true });
  return removed;
}

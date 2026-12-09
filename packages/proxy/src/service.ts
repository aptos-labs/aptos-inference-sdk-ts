/** Runs `serve` as a login service: a launchd agent on macOS, a systemd user unit on Linux. */

import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { homedir, userInfo } from "node:os";
import { isAbsolute, join } from "node:path";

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
export type Runner = (program: string, args: readonly string[]) => string;

export const runCommand: Runner = (program, args) => {
  try {
    return execFileSync(program, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  } catch (error) {
    const failed = error as NodeJS.ErrnoException & { stderr?: string; status?: number };
    if (failed.code === "ENOENT") throw new ServiceError(`${program} is not installed, or it is not on PATH`);
    const reason = (failed.stderr ?? "").trim() || `exit status ${failed.status ?? "unknown"}`;
    throw new ServiceError(`${program} ${args.join(" ")} failed: ${reason}`);
  }
};

function launchdTarget(): string {
  return `gui/${userInfo().uid}`;
}

/** Starts the service from its definition file. A running instance stops first, so that it reads new settings. */
export function load(kind: Manager, paths: ServicePaths, run: Runner = runCommand): void {
  if (kind === "launchd") {
    unload(kind, run);
    run("launchctl", ["bootstrap", launchdTarget(), paths.definition]);
    return;
  }
  run("systemctl", ["--user", "daemon-reload"]);
  run("systemctl", ["--user", "enable", UNIT]);
  run("systemctl", ["--user", "restart", UNIT]);
}

/** Stops the service and keeps it from starting at the next login. It is not an error when the service is not loaded. */
export function unload(kind: Manager, run: Runner = runCommand): void {
  try {
    if (kind === "launchd") run("launchctl", ["bootout", `${launchdTarget()}/${LABEL}`]);
    else run("systemctl", ["--user", "disable", "--now", UNIT]);
  } catch (error) {
    if (!(error instanceof ServiceError) || error.message.includes("is not installed")) throw error;
  }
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
}

export function readSettings(paths: ServicePaths): ServiceSettings | undefined {
  if (!existsSync(paths.definition) || !existsSync(paths.settings)) return undefined;
  const parsed: unknown = JSON.parse(readFileSync(paths.settings, "utf8"));
  const port = typeof parsed === "object" && parsed !== null && "port" in parsed ? parsed.port : undefined;
  if (typeof port !== "number") throw new ServiceError(`${paths.settings} names no port: install the service again`);
  return { port };
}

/** Removes the definition and the directory with the key and the token. Returns the paths it removed. */
export function removeFiles(paths: ServicePaths): string[] {
  const removed = [paths.definition, paths.directory].filter((path) => existsSync(path));
  rmSync(paths.definition, { force: true });
  rmSync(paths.directory, { recursive: true, force: true });
  return removed;
}

import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, expect, it } from "vitest";

import { LAUNCHD_REMOVAL_TIMEOUT_MS, launchdPlist, LaunchdRemovalPending, managerState, ServiceError, servicePaths, stop, systemdUnit, unload, waitForLaunchdRemoval, writePrivate, type Runner } from "../src/service.js";

let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "proxy-service-test-"));
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

it("escapes the words of the launchd command", () => {
  const plist = launchdPlist(["/opt/a&b/node", "<x>"], "/logs/proxy.log");
  expect(plist).toContain("<string>/opt/a&amp;b/node</string>");
  expect(plist).toContain("<string>&lt;x&gt;</string>");
  expect(plist).toContain("<key>KeepAlive</key>\n  <true/>");
});

it("quotes the words of the systemd command so that systemd expands none of them", () => {
  expect(systemdUnit(["/home/a b/node", 'say "hi"', "50%", "$HOME", "back\\slash"])).toContain(
    'ExecStart="/home/a b/node" "say \\"hi\\"" "50%%" "$$HOME" "back\\\\slash"\n',
  );
  expect(() => systemdUnit(["/home/a\nb/node"])).toThrow(ServiceError);
});

it("keeps the service files in the configuration directory of each system", () => {
  expect(servicePaths("launchd", {}, "/Users/a")).toEqual({
    directory: "/Users/a/Library/Application Support/aptos-inference-proxy",
    apiKey: "/Users/a/Library/Application Support/aptos-inference-proxy/api-key",
    token: "/Users/a/Library/Application Support/aptos-inference-proxy/token",
    settings: "/Users/a/Library/Application Support/aptos-inference-proxy/service.json",
    definition: "/Users/a/Library/LaunchAgents/com.aptoslabs.inference-proxy.plist",
    log: "/Users/a/Library/Logs/aptos-inference-proxy.log",
  });
  expect(servicePaths("systemd", { XDG_CONFIG_HOME: "/etc/u" }, "/home/a").definition).toBe("/etc/u/systemd/user/aptos-inference-proxy.service");
  // The XDG specification says to ignore a relative path.
  expect(servicePaths("systemd", { XDG_CONFIG_HOME: "relative" }, "/home/a").token).toBe("/home/a/.config/aptos-inference-proxy/token");
});

it("replaces a readable file with a private one", () => {
  const path = join(root, "api-key");
  writeFileSync(path, "old\n", { mode: 0o644 });
  writePrivate(path, "new\n");
  expect(readFileSync(path, "utf8")).toBe("new\n");
  expect(statSync(path).mode & 0o777).toBe(0o600);
});

it("reads why a service does not run", () => {
  const launchd: Runner = () => "\tstate = not running\n\tlast exit code = 1\n";
  expect(managerState("launchd", launchd)).toEqual({ running: false, text: "not running, last exit: 1" });
  const notLoaded: Runner = () => {
    throw new ServiceError("launchctl print failed: Could not find service");
  };
  expect(managerState("launchd", notLoaded)).toEqual({ running: false, text: "not loaded in launchd" });
  const systemd: Runner = () => "ActiveState=activating\nSubState=auto-restart\nMainPID=0\nExecMainStatus=1\n";
  expect(managerState("systemd", systemd)).toEqual({ running: false, text: "activating/auto-restart, last exit status 1" });
});

it("propagates service manager and stop errors while ignoring confirmed absent services", () => {
  const unavailable: Runner = () => { throw new ServiceError("service manager is unavailable"); };
  for (const kind of ["launchd", "systemd"] as const) expect(() => unload(kind, unavailable)).toThrow("unavailable");
  const missing: Runner = () => { throw new ServiceError('Could not find service "com.aptoslabs.inference-proxy" in domain for user'); };
  expect(() => unload("launchd", missing)).not.toThrow();
  const calls: string[] = [];
  const systemd: Runner = (_program, args) => {
    calls.push(args[1]!);
    if (args[1] === "show") return `LoadState=loaded\nActiveState=active\nUnitFileState=enabled\nFragmentPath=${servicePaths("systemd").definition}`;
    throw new ServiceError("failed to stop");
  };
  expect(() => unload("systemd", systemd)).toThrow("failed to stop");
  expect(calls).toEqual(["show", "stop"]);
});

it("waits through transient launchd print errors and the default termination grace period", () => {
  let time = 0;
  const calls: string[] = [];
  const launchd: Runner = (_program, args, timeout) => {
    calls.push(args[0]!);
    if (args[0] === "print") {
      expect(timeout).toBe(LAUNCHD_REMOVAL_TIMEOUT_MS - time);
      if (time === 0) throw new ServiceError("launchctl print temporarily unavailable");
      if (time >= 21_000) throw new ServiceError('Could not find service "com.aptoslabs.inference-proxy" in domain for user');
    }
    return "";
  };
  stop("launchd", launchd, (run) => waitForLaunchdRemoval(run, (ms) => { time += ms; }, () => time));
  expect(time).toBe(21_000);
  expect(calls.filter((call) => call === "bootout")).toHaveLength(1);
});

it("distinguishes a rejected bootout from an accepted removal that cannot be confirmed", () => {
  const rejected = new ServiceError("bootout denied");
  expect(() => stop("launchd", () => { throw rejected; })).toThrow(rejected);
  let time = 0;
  const unavailable: Runner = (_program, args) => {
    if (args[0] === "print") throw new ServiceError("could not contact launchd");
    return "";
  };
  const waiting = () => stop("launchd", unavailable, (run) => waitForLaunchdRemoval(run, (ms) => { time += ms; }, () => time));
  expect(waiting).toThrow(LaunchdRemovalPending);
  expect(time).toBe(LAUNCHD_REMOVAL_TIMEOUT_MS);
  expect(waiting).toThrow(/accepted bootout.*could not contact launchd/);
});

import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, expect, it } from "vitest";

import { acquireServiceLock } from "../src/service-lock.js";

let root: string;
let directory: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "proxy-lock-test-"));
  directory = join(root, "service");
});

afterEach(() => rmSync(root, { recursive: true, force: true }));

it("keeps the lock when uninstall removes the service directory", () => {
  mkdirSync(directory);
  const release = acquireServiceLock(directory);
  rmSync(directory, { recursive: true });
  expect(() => acquireServiceLock(directory)).toThrow(/another service install or uninstall is running/);
  release();
  expect(readdirSync(root)).toEqual([]);
});

it("recovers a lock left by a process that exited", () => {
  const exited = spawnSync(process.execPath, ["-e", ""]);
  expect(exited.status).toBe(0);
  const lock = `${directory}.lock`;
  mkdirSync(lock);
  const stale = join(lock, `${exited.pid}-${randomUUID()}`);
  writeFileSync(stale, "");
  const release = acquireServiceLock(directory);
  expect(existsSync(stale)).toBe(false);
  expect(() => acquireServiceLock(directory)).toThrow(/another service install or uninstall is running/);
  release();
  expect(readdirSync(root)).toEqual([]);
});

it("leaves a replacement lock intact when the previous owner releases again", () => {
  const previous = acquireServiceLock(directory);
  previous();
  const current = acquireServiceLock(directory);
  previous();
  expect(() => acquireServiceLock(directory)).toThrow(/another service install or uninstall is running/);
  current();
  expect(readdirSync(root)).toEqual([]);
});

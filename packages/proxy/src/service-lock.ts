import { randomUUID } from "node:crypto";
import { mkdirSync, readdirSync, renameSync, rmdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

import { ServiceError } from "./service.js";

function code(error: unknown): string | undefined {
  return (error as NodeJS.ErrnoException).code;
}

function removeOwner(lock: string, owner: string): void {
  // A later owner has a different marker. rmdir also leaves its nonempty directory alone.
  rmSync(join(lock, owner), { force: true });
  try {
    rmdirSync(lock);
  } catch (error) {
    if (!["ENOENT", "EEXIST", "ENOTEMPTY"].includes(code(error) ?? "")) throw error;
  }
}

function checkOwner(lock: string): void {
  let entries: string[];
  try {
    entries = readdirSync(lock);
  } catch (error) {
    if (code(error) === "ENOENT") return;
    throw error;
  }
  if (entries.length === 0) return; // The previous owner just released it.
  const [owner] = entries;
  const marker = /^([1-9]\d*)-[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.exec(owner ?? "");
  const pid = Number(marker?.[1]);
  if (entries.length !== 1 || !owner || !marker || pid > 0x7fffffff) {
    throw new ServiceError(`cannot identify the owner of ${lock}`);
  }
  try {
    process.kill(pid, 0);
  } catch (error) {
    if (code(error) === "ESRCH") return removeOwner(lock, owner);
    if (code(error) !== "EPERM") throw error;
  }
  throw new ServiceError(`another service install or uninstall is running (pid ${pid})`);
}

/** Publish an already-owned, nonempty lock directory so other processes never see a half-acquired lock. */
export function acquireServiceLock(directory: string): () => void {
  const lock = `${directory}.lock`;
  const owner = `${process.pid}-${randomUUID()}`;
  const staged = `${lock}.${owner}`;
  mkdirSync(dirname(lock), { recursive: true });
  mkdirSync(staged, { mode: 0o700 });
  try {
    writeFileSync(join(staged, owner), "");
    for (;;) {
      try {
        renameSync(staged, lock);
        return () => removeOwner(lock, owner);
      } catch (error) {
        if (code(error) !== "EEXIST" && code(error) !== "ENOTEMPTY") throw error;
      }
      checkOwner(lock);
    }
  } finally {
    rmSync(staged, { force: true, recursive: true });
  }
}

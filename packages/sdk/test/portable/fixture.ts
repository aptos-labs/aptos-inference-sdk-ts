import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { verifyRouterDocument } from "@aptos-labs/inference-verifier";
import { build, type BuildOptions } from "esbuild";

import { ATTEST_STEPS } from "../../src/react-native.js";
import { keyConfig } from "../byte-fetch.js";
import type { Input } from "./scenario.js";

const document = new Uint8Array(readFileSync(new URL("../../../verifier/test/corpus/router-v0.0.175-aptos.3.json", import.meta.url)));
const nonce = new Uint8Array(Buffer.from("245b9731c3434bc3a72d409002e3f33edd53725734c2f2d231986ddbbfecf53e", "hex"));
const repo = "aptos-labs/confidential-model-router";
const time = Date.parse("2026-11-12T07:37:00Z");
const evidence = verifyRouterDocument(document, nonce, repo, time / 1000);
const publicKey = new Uint8Array(Buffer.from(evidence.hpkePublicKey, "hex"));

export const input: Input = {
  origin: "https://router.example",
  document,
  nonce,
  time,
  policy: {
    repo,
    editionFloor: 20,
    releases: [{ tag: "release", rtmr1: evidence.rtmrs[1], rtmr2: evidence.rtmrs[2] }],
    entries: [{ name: "hardware", mrtd: evidence.mrtd, rtmr0: evidence.rtmrs[0] }],
  },
  keyConfig: keyConfig(publicKey),
  publicKey,
};

export const expected = {
  ok: true,
  steps: ATTEST_STEPS.flatMap((step) => [{ step, status: "running" }, { step, status: "passed" }]),
  matched: { release: "release", entry: "hardware" },
  pinned: { release: input.policy.releases[0], entry: input.policy.entries[0] },
  reply: "hello hermes",
  sealedAsExpected: true,
  replayed: true,
};

export async function bundle(entry: URL, options: BuildOptions): Promise<string> {
  const result = await build({
    entryPoints: [fileURLToPath(entry)],
    bundle: true,
    write: false,
    platform: "neutral",
    format: "iife",
    globalName: "scenario",
    mainFields: ["module", "main"],
    conditions: ["react-native", "import"],
    logLevel: "silent",
    ...options,
  });
  return result.outputFiles[0]!.text;
}

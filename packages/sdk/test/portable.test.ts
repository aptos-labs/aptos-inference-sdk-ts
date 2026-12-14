import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createContext, runInContext } from "node:vm";

import { verifyRouterDocument } from "@aptos-labs/inference-verifier";
import { build } from "esbuild";
import { describe, expect, it } from "vitest";

import { ATTEST_STEPS } from "../src/react-native.js";
import { keyConfig } from "./byte-fetch.js";
import type { Input, run } from "./portable/scenario.js";

const document = new Uint8Array(readFileSync(new URL("../../verifier/test/corpus/router-v0.0.175-aptos.3.json", import.meta.url)));
const nonce = Buffer.from("245b9731c3434bc3a72d409002e3f33edd53725734c2f2d231986ddbbfecf53e", "hex");
const repo = "aptos-labs/confidential-model-router";
const time = Date.parse("2026-11-12T07:37:00Z");

async function bundle(entry: string): Promise<string> {
  const result = await build({
    entryPoints: [fileURLToPath(new URL(entry, import.meta.url))],
    bundle: true,
    write: false,
    platform: "neutral",
    format: "iife",
    globalName: "scenario",
    mainFields: ["module", "main"],
    conditions: ["react-native", "import"],
    alias: { "@aptos-labs/inference-verifier": fileURLToPath(new URL("../../verifier/src/index.ts", import.meta.url)) },
    logLevel: "silent",
  });
  return result.outputFiles[0]!.text;
}

describe("react-native entry", () => {
  it("bundles with no Node built-in, undici or TransformStream", async () => {
    const code = await bundle("../src/react-native.ts");
    expect(code).not.toMatch(/\bundici\b|node:|TransformStream|\bBuffer\b/);
  });

  it("attests, talks over the channel and replays in a realm without Node or Web globals", async () => {
    const realm = createContext({ setTimeout });
    expect(runInContext("[typeof Buffer, typeof process, typeof crypto, typeof TextEncoder, typeof TextDecoder, typeof URL, typeof atob, typeof ReadableStream]", realm)).toEqual(Array(8).fill("undefined"));
    runInContext(await bundle("./portable/scenario.ts"), realm);
    const scenario: { run: typeof run } = realm.scenario;
    const evidence = verifyRouterDocument(document, nonce, repo, time / 1000);
    const input: Input = {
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
      keyConfig: keyConfig(Buffer.from(evidence.hpkePublicKey, "hex")),
      publicKey: Buffer.from(evidence.hpkePublicKey, "hex"),
    };
    const result = await scenario.run(input);
    expect(result).toEqual({
      ok: true,
      steps: ATTEST_STEPS.flatMap((step) => [{ step, status: "running" }, { step, status: "passed" }]),
      matched: { release: "release", entry: "hardware" },
      reply: "hello hermes",
      sealedAsExpected: true,
      replayed: true,
    });
  });
});

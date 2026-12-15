import { fileURLToPath } from "node:url";
import { createContext, runInContext } from "node:vm";

import { describe, expect, it } from "vitest";

import { bundle, expected, input } from "./portable/fixture.js";
import type { run } from "./portable/scenario.js";

const source = (path: string): string => fileURLToPath(new URL(path, import.meta.url));
const alias = {
  "@aptos-labs/inference-sdk/react-native": source("../src/react-native.ts"),
  "@aptos-labs/inference-sdk/ehbp": source("../src/ehbp.ts"),
  "@aptos-labs/inference-verifier": source("../../verifier/src/index.ts"),
};

describe("react-native entry", () => {
  it("bundles with no Node built-in, undici or TransformStream", async () => {
    const code = await bundle(new URL("../src/react-native.ts", import.meta.url), { alias });
    expect(code).not.toMatch(/\bundici\b|node:|TransformStream|\bBuffer\b/);
  });

  it("attests, talks over the channel and replays in a realm without Node or Web globals", async () => {
    const realm = createContext({ setTimeout });
    expect(runInContext("[typeof Buffer, typeof process, typeof crypto, typeof TextEncoder, typeof TextDecoder, typeof URL, typeof atob, typeof ReadableStream]", realm)).toEqual(Array(8).fill("undefined"));
    runInContext(await bundle(new URL("./portable/scenario.ts", import.meta.url), { alias }), realm);
    const scenario: { run: typeof run } = realm.scenario;
    expect(await scenario.run(input)).toEqual(expected);
  });
});

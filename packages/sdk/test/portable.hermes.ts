import { execFileSync } from "node:child_process";

import Babel from "@babel/standalone";
import { expect, it } from "vitest";

import { bundle, expected, input } from "./portable/fixture.js";

it("attests, talks over the channel and replays with the built react-native entry on Hermes", async () => {
  const hermes = process.env.HERMES;
  if (!hermes) throw new Error("Set HERMES to the path of a Hermes CLI binary");
  // Hermes v0.13 parses neither classes nor async functions. The es2020 target lowers class fields, so two Babel plugins cover the rest.
  const bundled = await bundle(new URL("./portable/scenario.ts", import.meta.url), { target: "es2020" });
  const { code } = Babel.transform(bundled, { plugins: ["transform-classes", "transform-async-to-generator"] });
  const args = JSON.stringify(input, (_key, value) => (value instanceof Uint8Array ? Array.from(value) : value));
  const script = `${code}
const hermes = typeof HermesInternal === "object";
scenario.run(${args}).then(
  (result) => print(JSON.stringify({ hermes, result })),
  (error) => print(JSON.stringify({ hermes, error: String(error) })),
);
`;
  const output = execFileSync(hermes, ["-w", "-"], { input: script, encoding: "utf8", timeout: 60_000 });
  expect(JSON.parse(output)).toEqual({ hermes: true, result: expected });
}, 120_000);

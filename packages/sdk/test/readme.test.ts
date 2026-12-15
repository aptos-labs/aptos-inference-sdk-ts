import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import ts from "typescript";
import { describe, expect, it } from "vitest";

const source = (path: string) => fileURLToPath(new URL(path, import.meta.url));

describe("README", () => {
  it.each([
    [
      "React Native",
      "/expo.d.ts",
      [
        'declare module "expo-crypto" { export function getRandomBytes(byteCount: number): Uint8Array; }',
        'declare module "expo/fetch" { export function fetch(input: string, init?: { body?: BodyInit | null; headers?: HeadersInit; method?: string; signal?: AbortSignal | null; redirect?: RequestRedirect }): Promise<Response>; }',
      ].join("\n"),
    ],
    ["Browser", "/inputs.d.ts", 'declare const policy: import("@aptos-labs/inference-sdk/browser").RouterPolicy;\ndeclare const token: string;'],
    ["Server-sent events", "/inputs.d.ts", 'declare const response: import("@aptos-labs/inference-sdk/browser").ByteResponse;'],
  ])("has a %s example that compiles with the DOM library", (section, name, declaration) => {
    const readme = readFileSync(source("../README.md"), "utf8");
    const example = /```ts\n([\s\S]*?)```/.exec(readme.slice(readme.indexOf(`## ${section}`)))![1]!;
    const virtual = new Map([
      ["/example.ts", example],
      [name, declaration],
    ]);
    const options: ts.CompilerOptions = {
      strict: true,
      exactOptionalPropertyTypes: true,
      noUncheckedIndexedAccess: true,
      noEmit: true,
      skipLibCheck: true,
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.ESNext,
      moduleResolution: ts.ModuleResolutionKind.Bundler,
      lib: ["lib.es2023.d.ts", "lib.dom.d.ts", "lib.dom.iterable.d.ts"],
      types: [],
      paths: {
        "@aptos-labs/inference-sdk/browser": [source("../src/browser.ts")],
        "@aptos-labs/inference-sdk/react-native": [source("../src/react-native.ts")],
        "@aptos-labs/inference-sdk/sse": [source("../src/sse.ts")],
        "@aptos-labs/inference-verifier": [source("../../verifier/src/index.ts")],
      },
    };
    const host = ts.createCompilerHost(options);
    const { fileExists, readFile, getSourceFile } = host;
    host.fileExists = (name) => virtual.has(name) || fileExists(name);
    host.readFile = (name) => virtual.get(name) ?? readFile(name);
    host.getSourceFile = (name, version, ...rest) => {
      const text = virtual.get(name);
      return text === undefined ? getSourceFile(name, version, ...rest) : ts.createSourceFile(name, text, version);
    };
    const program = ts.createProgram([...virtual.keys()], options, host);
    const errors = ts.getPreEmitDiagnostics(program).map((diagnostic) => ts.flattenDiagnosticMessageText(diagnostic.messageText, "\n"));
    expect(errors).toEqual([]);
  });
});

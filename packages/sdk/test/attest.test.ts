import { readFileSync } from "node:fs";

import { verifyRouterDocument } from "@aptos-labs/inference-verifier";
import { describe, expect, it } from "vitest";

import {
  ATTEST_STEPS,
  attest,
  verifyRecording,
  type AttestOptions,
  type ByteRequest,
  type Recording,
  type RouterPolicy,
  type StepEvent,
} from "../src/react-native.js";
import { fakeFetch, keyConfig, respond, split, type Handler } from "./byte-fetch.js";

const document = new Uint8Array(readFileSync(new URL("../../verifier/test/corpus/router-v0.0.175-aptos.3.json", import.meta.url)));
const nonce = Buffer.from("245b9731c3434bc3a72d409002e3f33edd53725734c2f2d231986ddbbfecf53e", "hex");
const repo = "aptos-labs/confidential-model-router";
const time = Date.parse("2026-11-12T07:37:00Z");
const evidence = verifyRouterDocument(document, nonce, repo, time / 1000);
const origin = "https://router.example";
const documentUrl = `${origin}/.well-known/tinfoil-attestation?nonce=${nonce.toString("hex")}`;
const keysUrl = `${origin}/.well-known/hpke-keys`;
const publishedKey = keyConfig(Buffer.from(evidence.hpkePublicKey, "hex"));

const policy: RouterPolicy = {
  repo,
  editionFloor: 20,
  releases: [{ tag: "release-label", rtmr1: evidence.rtmrs[1], rtmr2: evidence.rtmrs[2] }],
  entries: [{ name: "hardware-label", mrtd: evidence.mrtd, rtmr0: evidence.rtmrs[0] }],
};

function router(overrides: Partial<Record<"document" | "keys", Handler>> = {}) {
  return fakeFetch((request: ByteRequest) => {
    if (request.url === documentUrl) return (overrides.document ?? (() => respond(request.url, 200, [], split(document, 4096))))(request);
    if (request.url === keysUrl) return (overrides.keys ?? (() => respond(request.url, 200, [], [publishedKey])))(request);
    return respond(request.url, 404, [], null);
  });
}

function options(fetch: AttestOptions["fetch"], extra: Partial<AttestOptions> = {}): AttestOptions & { events: StepEvent[]; draws: number[] } {
  const events: StepEvent[] = [];
  const draws: number[] = [];
  return {
    origin,
    policy,
    fetch,
    randomBytes: (n) => {
      draws.push(n);
      return draws.length === 1 ? new Uint8Array(nonce) : new Uint8Array(n).fill(7);
    },
    now: () => time,
    signal: new AbortController().signal,
    onStep: (event) => events.push(event),
    events,
    draws,
    ...extra,
  };
}

describe("attest", () => {
  it("verifies a captured V3 document, reports six steps and records what arrived", async () => {
    const run = options(router());
    const check = await attest(run);
    expect(check.ok).toBe(true);
    if (!check.ok) return;
    expect(run.events).toEqual(ATTEST_STEPS.flatMap((step) => [{ step, status: "running" }, { step, status: "passed" }]));
    expect(check.evidence.matched).toEqual({ release: "release-label", entry: "hardware-label" });
    expect(check.evidence.editions).toEqual({ tcbInfo: 20, qeIdentity: 20 });
    expect(check.channel.expiresAt).toBe(Math.min(evidence.collateralExpiresAt * 1000, time + 60 * 60 * 1000));
    expect(check.recording).toEqual({
      version: 1,
      origin,
      nonce: nonce.toString("hex"),
      time,
      documentStatus: 200,
      document: Buffer.from(document).toString("base64"),
      keyConfigStatus: 200,
      keyConfig: Buffer.from(publishedKey).toString("base64"),
    });
    expect(run.draws).toEqual([32]);
  });

  it("replays a stored recording offline to the same evidence", async () => {
    const check = await attest(options(router()));
    const stored = JSON.parse(JSON.stringify(check.recording)) as Recording;
    const verdict = verifyRecording(stored, policy);
    expect(verdict).toEqual({ ok: true, evidence: check.ok ? check.evidence : undefined });
    expect("channel" in verdict).toBe(false);
  });

  it("names a release pin miss with the measured registers", async () => {
    const check = await attest(options(router(), { policy: { ...policy, releases: [{ tag: "x", rtmr1: evidence.rtmrs[2], rtmr2: evidence.rtmrs[1] }] } }));
    expect(check.ok).toBe(false);
    if (check.ok) return;
    expect(check.error).toMatchObject({ step: "measurements", code: "release-not-pinned", category: "policy" });
    expect(check.error.measured).toEqual({ mrtd: evidence.mrtd, rtmrs: evidence.rtmrs });
    expect(check.recording.keyConfig).toBeNull();
    expect(verifyRecording(check.recording, policy)).toMatchObject({ ok: false, error: { step: "keyBinding", code: "key-config-unavailable" } });
  });

  it("refuses a published key other than the attested one", async () => {
    const other = keyConfig(new Uint8Array(32).fill(9));
    const run = options(router({ keys: (request) => respond(request.url, 200, [], [other]) }));
    const check = await attest(run);
    expect(check.ok ? undefined : check.error).toMatchObject({ step: "keyBinding", code: "key-config-mismatch" });
    expect(run.events.at(-1)).toEqual({ step: "keyBinding", status: "failed" });
    expect(check.recording.keyConfig).toBe(Buffer.from(other).toString("base64"));
    expect(verifyRecording(check.recording, policy)).toMatchObject({ ok: false, error: { code: "key-config-mismatch" } });
  });

  it("records an unavailable document with its status", async () => {
    const answer = respond(documentUrl, 503, [], [new Uint8Array([1])]);
    const run = options(router({ document: () => answer }));
    const check = await attest(run);
    expect(check.ok ? undefined : check.error).toMatchObject({ step: "document", code: "document-unavailable", status: 503 });
    expect(run.events).toEqual([{ step: "document", status: "running" }, { step: "document", status: "failed" }]);
    expect(answer.settled()).toBe(true);
    expect(check.recording).toMatchObject({ documentStatus: 503, document: null, keyConfig: null });
    expect(verifyRecording(check.recording, policy)).toMatchObject({ ok: false, error: { code: "document-unavailable", status: 503 } });
  });

  it("treats a redirected response as unavailable", async () => {
    const run = options(router({ document: () => respond("https://elsewhere.example/doc", 200, [], [document]) }));
    expect(await attest(run)).toMatchObject({ ok: false, error: { code: "document-unavailable", status: 200 } });
  });

  it("records a fetch that throws without a status", async () => {
    const run = options(router({ document: () => Promise.reject(new Error("offline")) }));
    expect(await attest(run)).toMatchObject({ ok: false, error: { code: "document-unavailable", status: null }, recording: { documentStatus: null } });
  });

  it("stops at the step running when the signal aborts", async () => {
    const controller = new AbortController();
    const run = options(router(), {
      signal: controller.signal,
      onStep: (event) => {
        if (event.step === "collateral" && event.status === "running") controller.abort();
      },
    });
    expect(await attest(run)).toMatchObject({ ok: false, error: { step: "collateral", code: "aborted" } });
  });

  it("fails a recording whose document was altered", async () => {
    const check = await attest(options(router()));
    const altered = Buffer.from(check.recording.document!, "base64");
    altered[altered.indexOf("report_base64") + 400] ^= 1;
    const verdict = verifyRecording({ ...check.recording, document: altered.toString("base64") }, policy);
    expect(verdict.ok).toBe(false);
  });

  it("rejects a malformed recording", () => {
    const verdict = verifyRecording({ version: 2 } as unknown as Recording, policy);
    expect(verdict).toMatchObject({ ok: false, error: { step: "document", code: "recording-invalid" } });
  });

  it("rejects an origin that is not a bare https origin", async () => {
    for (const bad of ["http://router.example", "https://Router.example", "https://router.example/", "https://user@router.example"]) {
      await expect(attest(options(router(), { origin: bad }))).rejects.toBeInstanceOf(TypeError);
    }
  });
});

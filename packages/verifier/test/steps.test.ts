import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  matchPins,
  VERIFICATION_STEPS,
  VerificationError,
  verifyRouterDocument,
  verifyRouterSteps,
  type PinnedRouterEvidence,
  type RouterPolicy,
  type VerificationStep,
} from "../src/index.js";

const document = readFileSync(new URL("./corpus/router-v0.0.175-aptos.3.json", import.meta.url));
const nonce = Buffer.from("245b9731c3434bc3a72d409002e3f33edd53725734c2f2d231986ddbbfecf53e", "hex");
const repo = "aptos-labs/confidential-model-router";
const now = Date.parse("2026-11-12T07:37:00Z") / 1000;
const evidence = verifyRouterDocument(document, nonce, repo, now);

function policy(overrides: Partial<RouterPolicy> = {}): RouterPolicy {
  return {
    repo,
    editionFloor: 20,
    releases: [
      { tag: "older", rtmr1: "ab".repeat(48), rtmr2: "cd".repeat(48) },
      { tag: "pinned-release", rtmr1: evidence.rtmrs[1], rtmr2: evidence.rtmrs[2] },
    ],
    entries: [{ name: "pinned-hardware", mrtd: evidence.mrtd, rtmr0: evidence.rtmrs[0] }],
    ...overrides,
  };
}

function run(value: RouterPolicy): { steps: VerificationStep[]; error?: VerificationError; result?: PinnedRouterEvidence } {
  const steps: VerificationStep[] = [];
  const generator = verifyRouterSteps(document, nonce, value, now);
  try {
    for (;;) {
      const next = generator.next();
      if (next.done === true) return { steps, result: next.value };
      steps.push(next.value);
    }
  } catch (error) {
    if (!(error instanceof VerificationError)) throw error;
    return { steps, error };
  }
}

describe("verifyRouterSteps", () => {
  it("runs every step in order and returns the matched policy labels", () => {
    const { steps, result } = run(policy());
    expect(steps).toEqual([...VERIFICATION_STEPS]);
    expect(result?.matched).toEqual({ release: "pinned-release", entry: "pinned-hardware" });
    expect(result?.fmspc).toBe("90c06f000000");
    expect(result?.editions).toEqual({ tcbInfo: 20, qeIdentity: 20 });
    expect(result?.releaseDigest).toBe(evidence.releaseDigest);
  });

  it("rejects RTMR1 and RTMR2 from different approved releases", () => {
    const { steps, error } = run(
      policy({
        releases: [
          { tag: "one", rtmr1: evidence.rtmrs[1], rtmr2: "00".repeat(48) },
          { tag: "two", rtmr1: "00".repeat(48), rtmr2: evidence.rtmrs[2] },
        ],
      }),
    );
    expect(steps.at(-1)).toBe("measurements");
    expect(error?.code).toBe("release-not-pinned");
    expect(error?.measured).toEqual({ mrtd: evidence.mrtd, rtmrs: evidence.rtmrs });
  });

  it("reports the release first when neither pair matches", () => {
    const { error } = run(
      policy({
        releases: [{ tag: "x", rtmr1: "00".repeat(48), rtmr2: "00".repeat(48) }],
        entries: [{ name: "y", mrtd: "00".repeat(48), rtmr0: "00".repeat(48) }],
      }),
    );
    expect(error?.code).toBe("release-not-pinned");
  });

  it("rejects hardware whose MRTD matches but RTMR0 does not", () => {
    const { steps, error } = run(policy({ entries: [{ name: "x", mrtd: evidence.mrtd, rtmr0: "00".repeat(48) }] }));
    expect(steps.at(-1)).toBe("measurements");
    expect(error?.code).toBe("hardware-not-pinned");
    expect(error?.measured?.rtmrs[0]).toBe(evidence.rtmrs[0]);
  });

  it("applies the edition floor to the collateral step", () => {
    const { steps, error } = run(policy({ editionFloor: 21 }));
    expect(steps.at(-1)).toBe("collateral");
    expect(error?.code).toBe("edition-below-floor");
    expect(error?.measured).toBeNull();
  });

  it("keeps the SDK edition floor when the policy floor is lower", () => {
    expect(run(policy({ editionFloor: 0 })).result?.editions.tcbInfo).toBe(20);
  });

  it("rejects a malformed policy in the document step", () => {
    const { steps, error } = run(policy({ releases: [{ tag: "upper", rtmr1: evidence.rtmrs[1].toUpperCase(), rtmr2: evidence.rtmrs[2] }] }));
    expect(steps).toEqual(["document"]);
    expect(error?.category).toBe("policy");
    expect(error?.code).toBe("verification-failed");
  });

  it("attributes a tampered quote signature to the signatures step", () => {
    const parsed = JSON.parse(document.toString("utf8")) as { cpu_evidence: { report_base64: string } };
    const quote = Buffer.from(parsed.cpu_evidence.report_base64, "base64");
    quote[700] ^= 0x01;
    parsed.cpu_evidence.report_base64 = quote.toString("base64");
    const generator = verifyRouterSteps(Buffer.from(JSON.stringify(parsed)), nonce, policy(), now);
    const seen: VerificationStep[] = [];
    expect(() => {
      for (let next = generator.next(); next.done !== true; next = generator.next()) seen.push(next.value);
    }).toThrow(VerificationError);
    expect(seen.at(-1)).toBe("signatures");
  });
});

describe("matchPins", () => {
  const measured = { mrtd: "a0".repeat(48), rtmrs: ["b0".repeat(48), "b1".repeat(48), "b2".repeat(48), "00".repeat(48)] as [string, string, string, string] };
  const release = { tag: "current", rtmr1: "b1".repeat(48), rtmr2: "b2".repeat(48), notes: "kept" };
  const entry = { name: "board", mrtd: "a0".repeat(48), rtmr0: "b0".repeat(48), catalog: "v1" };

  it("returns the first matching release and entry as the caller's own objects", () => {
    const later = { ...release, tag: "later" };
    const matched = matchPins({ releases: [{ ...release, rtmr2: "ff".repeat(48) }, release, later], entries: [entry] }, measured);
    expect(matched.release).toBe(release);
    expect(matched.entry).toBe(entry);
  });

  it("matches neither pair from registers split across two items", () => {
    const matched = matchPins(
      {
        releases: [
          { tag: "one", rtmr1: release.rtmr1, rtmr2: "ff".repeat(48) },
          { tag: "two", rtmr1: "ff".repeat(48), rtmr2: release.rtmr2 },
        ],
        entries: [
          { name: "one", mrtd: entry.mrtd, rtmr0: "ff".repeat(48) },
          { name: "two", mrtd: "ff".repeat(48), rtmr0: entry.rtmr0 },
        ],
      },
      measured,
    );
    expect(matched).toEqual({ release: null, entry: null });
  });

  it("compares registers as exact strings", () => {
    const matched = matchPins({ releases: [{ ...release, rtmr1: release.rtmr1.toUpperCase() }], entries: [{ ...entry, mrtd: entry.mrtd.toUpperCase() }] }, measured);
    expect(matched).toEqual({ release: null, entry: null });
  });

  it("matches the release and the entry independently", () => {
    expect(matchPins({ releases: [], entries: [entry] }, measured)).toEqual({ release: null, entry });
    expect(matchPins({ releases: [release], entries: [] }, measured)).toEqual({ release, entry: null });
  });
});

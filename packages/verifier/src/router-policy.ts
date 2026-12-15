import { isValidRepo } from "./document.js";
import { fail, VerificationError, type Registers } from "./error.js";

/** Narrows what the verifier accepts. Every check of the verifier still runs. */
export interface RouterPolicy {
  /** `owner/name` whose signed releases are accepted. */
  repo: string;
  /** Lowest TCB evaluation data number accepted for both the TCB info and the QE identity. */
  editionFloor: number;
  /** Accepted RTMR1 and RTMR2 pairs. `tag` is a label. It is not compared to the attested tag. */
  releases: readonly { tag: string; rtmr1: string; rtmr2: string }[];
  /** Accepted MRTD and RTMR0 pairs. `name` is a label. It is not compared to the catalog name. */
  entries: readonly { name: string; mrtd: string; rtmr0: string }[];
}

/** The policy labels of the pairs that matched. */
export interface PolicyMatch {
  release: string;
  entry: string;
}

const REGISTER = /^[0-9a-f]{96}$/;

export function checkPolicy(policy: RouterPolicy): void {
  if (typeof policy !== "object" || policy === null) fail("policy", "policy is not an object");
  if (typeof policy.repo !== "string" || !isValidRepo(policy.repo)) fail("policy", "policy repo must be owner/name");
  if (!Number.isSafeInteger(policy.editionFloor) || policy.editionFloor < 0) {
    fail("policy", "policy editionFloor must be a non-negative integer");
  }
  if (!Array.isArray(policy.releases) || !Array.isArray(policy.entries)) fail("policy", "policy releases and entries must be arrays");
  for (const release of policy.releases) {
    if (typeof release?.tag !== "string" || !REGISTER.test(release.rtmr1) || !REGISTER.test(release.rtmr2)) {
      fail("policy", "a policy release needs a tag and RTMR1 and RTMR2 as 96 lowercase hex characters");
    }
  }
  for (const entry of policy.entries) {
    if (typeof entry?.name !== "string" || !REGISTER.test(entry.mrtd) || !REGISTER.test(entry.rtmr0)) {
      fail("policy", "a policy entry needs a name and MRTD and RTMR0 as 96 lowercase hex characters");
    }
  }
}

/** The first release and the first entry whose register pairs equal `measured` as exact strings, or null. */
export function matchPins<R extends { readonly rtmr1: string; readonly rtmr2: string }, E extends { readonly mrtd: string; readonly rtmr0: string }>(
  pins: { readonly releases: readonly R[]; readonly entries: readonly E[] },
  measured: Registers,
): { release: R | null; entry: E | null } {
  const [rtmr0, rtmr1, rtmr2] = measured.rtmrs;
  return {
    release: pins.releases.find((item) => item.rtmr1 === rtmr1 && item.rtmr2 === rtmr2) ?? null,
    entry: pins.entries.find((item) => item.mrtd === measured.mrtd && item.rtmr0 === rtmr0) ?? null,
  };
}

export function matchPolicy(policy: RouterPolicy, measured: Registers): PolicyMatch {
  const { release, entry } = matchPins(policy, measured);
  if (release === null) {
    throw new VerificationError("policy", "RTMR1 and RTMR2 match no approved release", "release-not-pinned", measured);
  }
  if (entry === null) {
    throw new VerificationError("policy", "MRTD and RTMR0 match no approved hardware entry", "hardware-not-pinned", measured);
  }
  return { release: release.tag, entry: entry.name };
}

import { verifyRouterDocument as verify, verifyRouterSteps as steps, type PinnedRouterEvidence, type RouterEvidence, type VerificationStep } from "./verify.js";
import type { RouterPolicy } from "./router-policy.js";

export type { PinnedRouterEvidence, RouterEvidence, RouterPolicy, VerificationStep };
export { matchPins, type PolicyMatch } from "./router-policy.js";
export { VERIFICATION_STEPS } from "./verify.js";
export { VerificationError, type Registers, type VerificationCategory, type VerificationCode } from "./error.js";

/** Verifies a router attestation document. `nowSecs` is Unix seconds. */
export function verifyRouterDocument(bytes: Uint8Array, nonce: Uint8Array, repo: string, nowSecs: number): RouterEvidence {
  return verify(bytes, nonce, repo, nowSecs);
}

/**
 * Verifies a router attestation document under `policy`, one step at a time. Each `next()` returns the
 * name of the next step before running it. A `VerificationError` thrown by `next()` belongs to the step
 * returned last.
 */
export function verifyRouterSteps(
  bytes: Uint8Array,
  nonce: Uint8Array,
  policy: RouterPolicy,
  nowSecs: number,
): Generator<VerificationStep, PinnedRouterEvidence, void> {
  return steps(bytes, nonce, policy, nowSecs);
}

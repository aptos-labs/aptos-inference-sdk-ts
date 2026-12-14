import { verifyRouterDocument as verify, verifyRouterSteps as steps, type PinnedRouterEvidence, type RouterEvidence, type VerificationStep } from "./verify.js";
import type { RouterPolicy } from "./router-policy.js";

export type { PinnedRouterEvidence, RouterEvidence, RouterPolicy, VerificationStep };
export type { PolicyMatch } from "./router-policy.js";
export { VERIFICATION_STEPS } from "./verify.js";
export { VerificationError, type Registers, type VerificationCategory, type VerificationCode } from "./error.js";

/** Verifies a router attestation document. `nowSecs` is Unix seconds. */
export function verifyRouterDocument(bytes: Uint8Array, nonce: Uint8Array, repo: string, nowSecs: number): RouterEvidence {
  return verify(bytes, nonce, repo, nowSecs);
}

/**
 * Verifies a router attestation document under `policy`, one step at a time. Each `next()` runs the
 * step it returned before; a `VerificationError` it throws belongs to that step.
 */
export function verifyRouterSteps(
  bytes: Uint8Array,
  nonce: Uint8Array,
  policy: RouterPolicy,
  nowSecs: number,
): Generator<VerificationStep, PinnedRouterEvidence, void> {
  return steps(bytes, nonce, policy, nowSecs);
}

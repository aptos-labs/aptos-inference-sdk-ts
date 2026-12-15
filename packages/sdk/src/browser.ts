import { attest as attestWith, type AttestOptions as PortableAttestOptions, type Check } from "./attest.js";
import { adaptFetch } from "./fetch.js";

export {
  ATTEST_STEPS,
  verifyRecording,
  type AttestFailure,
  type AttestFailureCode,
  type AttestStep,
  type Check,
  type Recording,
  type StepEvent,
  type Verdict,
} from "./attest.js";
export type { ByteReader, ByteResponse, Channel, ChannelRequest, RequestAttempt } from "./channel.js";
export { ChannelError, KeyConfigError, SdkError, type ChannelErrorCode } from "./errors.js";
export type {
  PinnedRouterEvidence as RouterEvidence,
  Registers,
  RouterPolicy,
  VerificationCategory,
} from "@aptos-labs/inference-verifier";
export { matchPins } from "@aptos-labs/inference-verifier";

export type AttestOptions = Omit<PortableAttestOptions<AbortSignal>, "fetch" | "randomBytes" | "now">;

/** The react-native `attest` over the page's `fetch`, `crypto.getRandomValues` and `Date.now`. */
export function attest(options: AttestOptions): Promise<Check<AbortSignal>> {
  return attestWith({
    ...options,
    fetch: adaptFetch((url, init) => fetch(url, init), "manual", (requested, final) => (final === new URL(requested).href ? requested : final)),
    randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)),
    now: Date.now,
  });
}

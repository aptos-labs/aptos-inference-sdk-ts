import { attest as attestWith, type AttestOptions as PortableAttestOptions, type Check } from "./attest.js";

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

export type AttestOptions = Omit<PortableAttestOptions<AbortSignal>, "fetch" | "randomBytes" | "now">;

/** The react-native `attest` over the page's `fetch`, `crypto.getRandomValues` and `Date.now`. */
export function attest(options: AttestOptions): Promise<Check<AbortSignal>> {
  return attestWith({
    ...options,
    fetch: async ({ url, method, headers, body, signal }) => {
      const response = await fetch(url, { method, headers, body: body ?? null, signal, redirect: "manual" });
      return {
        status: response.status,
        headers: [...response.headers],
        url: response.url === new URL(url).href ? url : response.url,
        body: response.body,
      };
    },
    randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)),
    now: Date.now,
  });
}

import {
  VerificationError,
  verifyRouterSteps,
  type PinnedRouterEvidence,
  type Registers,
  type RouterPolicy,
  type VerificationCategory,
} from "@aptos-labs/inference-verifier";

import { decodeBase64, encodeBase64, fromCheckedHex, hex } from "./bytes.js";
import { openChannel, type AbortSignalLike, type ByteFetch, type ByteReader, type ByteResponse, type Channel } from "./channel.js";
import { KEYS_PATH, parseKeyConfig } from "./ehbp.js";

declare function setTimeout(callback: () => void, ms: number): unknown;

/** The checks of an attestation, in order. `onStep` reports each as it runs. */
export const ATTEST_STEPS = ["document", "signatures", "collateral", "tdFields", "measurements", "keyBinding"] as const;
export type AttestStep = (typeof ATTEST_STEPS)[number];

export interface StepEvent {
  step: AttestStep;
  status: "running" | "passed" | "failed";
}

export type AttestFailureCode =
  | "aborted"
  | "document-unavailable"
  | "edition-below-floor"
  | "release-not-pinned"
  | "hardware-not-pinned"
  | "key-config-unavailable"
  | "key-config-invalid"
  | "key-config-mismatch"
  | "recording-invalid"
  | "verification-failed";

export interface AttestFailure {
  step: AttestStep;
  code: AttestFailureCode;
  /** The verifier's category for verifier failures, otherwise null. */
  category: VerificationCategory | null;
  /** The HTTP status of a fetch that answered without the expected body, otherwise null. */
  status: number | null;
  /** The verified quote registers, for release-not-pinned and hardware-not-pinned only. */
  measured: Registers | null;
  message: string;
}

/** What an attestation received, as JSON-safe data. `verifyRecording` checks it again offline. */
export interface Recording {
  version: 1;
  origin: string;
  /** 64 lowercase hex characters. */
  nonce: string;
  /** Milliseconds since the epoch, read once when the attestation started. */
  time: number;
  documentStatus: number | null;
  /** Base64 of the attestation document, if a successful response carried one within 4 MiB. */
  document: string | null;
  keyConfigStatus: number | null;
  /** Base64 of the HPKE key configuration, if a successful response carried one within 1 KiB. */
  keyConfig: string | null;
}

export type Verdict = { ok: true; evidence: PinnedRouterEvidence } | { ok: false; error: AttestFailure };

export type Check<Signal extends AbortSignalLike = AbortSignalLike> = (
  | { ok: true; channel: Channel<Signal>; evidence: PinnedRouterEvidence }
  | { ok: false; error: AttestFailure }
) & {
  recording: Recording;
};

export interface AttestOptions<Signal extends AbortSignalLike = AbortSignalLike> {
  /** `https://host` or `https://host:port`, with a lowercase host. */
  origin: string;
  policy: RouterPolicy;
  fetch: ByteFetch<Signal>;
  /** Returns `n` bytes from a cryptographically secure generator. */
  randomBytes: (n: number) => Uint8Array;
  /** Milliseconds since the epoch. */
  now: () => number;
  signal: Signal;
  onStep?: (event: StepEvent) => void;
}

const ATTESTATION_PATH = "/.well-known/tinfoil-attestation";
const MAX_DOCUMENT = 4 * 1024 * 1024;
const MAX_KEY_CONFIG = 1024;
const SESSION_MS = 60 * 60 * 1000;
const ORIGIN = /^https:\/\/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*(?::[1-9][0-9]{0,4})?$/;

type Outcome = Omit<AttestFailure, "step">;

class Failed extends Error {
  constructor(readonly outcome: Outcome) {
    super(outcome.message);
  }
}

/**
 * Attests the router at `origin` once with a fresh nonce and opens an EHBP channel to the attested key.
 * Every outcome resolves to a Check. It rejects only for invalid arguments.
 */
export async function attest<Signal extends AbortSignalLike>(options: AttestOptions<Signal>): Promise<Check<Signal>> {
  const { origin, policy, fetch, randomBytes, now, signal } = options;
  if (!ORIGIN.test(origin)) throw new TypeError("origin must be https://host[:port] with a lowercase host");
  const nonce = randomBytes(32);
  if (nonce.length !== 32) throw new TypeError("randomBytes(32) must return 32 bytes");
  const recording: Recording = {
    version: 1,
    origin,
    nonce: hex(nonce),
    time: now(),
    documentStatus: null,
    document: null,
    keyConfigStatus: null,
    keyConfig: null,
  };
  const progress = new Progress(options.onStep);
  progress.enter("document");
  try {
    const document = await download(fetch, `${origin}${ATTESTATION_PATH}?nonce=${recording.nonce}`, signal, MAX_DOCUMENT, "document-unavailable", (status) => {
      recording.documentStatus = status;
    });
    recording.document = encodeBase64(document);
    const steps = verifyRouterSteps(document, nonce, policy, Math.floor(recording.time / 1000));
    let evidence: PinnedRouterEvidence;
    for (;;) {
      const next = steps.next();
      if (next.done === true) {
        evidence = next.value;
        break;
      }
      progress.enter(next.value);
      await new Promise<void>((resolve) => setTimeout(resolve, 0));
      if (signal.aborted) throw new Failed(aborted());
    }
    progress.enter("keyBinding");
    const keyConfig = await download(fetch, origin + KEYS_PATH, signal, MAX_KEY_CONFIG, "key-config-unavailable", (status) => {
      recording.keyConfigStatus = status;
    });
    recording.keyConfig = encodeBase64(keyConfig);
    const publicKey = bindKey(keyConfig, evidence);
    progress.pass();
    const expiresAt = Math.min(evidence.collateralExpiresAt * 1000, recording.time + SESSION_MS);
    const channel = openChannel({ origin, evidence, expiresAt, publicKey, fetch, randomBytes, now });
    return { ok: true, channel, evidence, recording };
  } catch (error) {
    const outcome = signal.aborted ? aborted() : failure(error);
    return { ok: false, error: progress.fail(outcome), recording };
  }
}

/**
 * Checks a recording offline at its recorded time, key binding included. The verdict carries no
 * channel, so a recording never stands in for a live attestation.
 */
export function verifyRecording(recording: Recording, policy: RouterPolicy): Verdict {
  const progress = new Progress(undefined);
  try {
    const parsed = parseRecording(recording);
    if (parsed.document === undefined) {
      throw new Failed(unavailable("document-unavailable", recording.documentStatus, "no attestation document was recorded"));
    }
    const steps = verifyRouterSteps(parsed.document, parsed.nonce, policy, Math.floor(recording.time / 1000));
    let evidence: PinnedRouterEvidence;
    for (;;) {
      const next = steps.next();
      if (next.done === true) {
        evidence = next.value;
        break;
      }
      progress.enter(next.value);
    }
    progress.enter("keyBinding");
    if (parsed.keyConfig === undefined) {
      throw new Failed(unavailable("key-config-unavailable", recording.keyConfigStatus, "no key configuration was recorded"));
    }
    bindKey(parsed.keyConfig, evidence);
    return { ok: true, evidence };
  } catch (error) {
    return { ok: false, error: progress.fail(failure(error)) };
  }
}

class Progress {
  private current: AttestStep = "document";
  private running = false;

  constructor(private readonly report: ((event: StepEvent) => void) | undefined) {}

  enter(step: AttestStep): void {
    if (this.running && step === this.current) return;
    if (this.running) this.report?.({ step: this.current, status: "passed" });
    this.current = step;
    this.running = true;
    this.report?.({ step, status: "running" });
  }

  pass(): void {
    this.report?.({ step: this.current, status: "passed" });
    this.running = false;
  }

  fail(outcome: Outcome): AttestFailure {
    if (!this.running) this.report?.({ step: this.current, status: "running" });
    this.report?.({ step: this.current, status: "failed" });
    this.running = false;
    return { step: this.current, ...outcome };
  }
}

async function download<Signal extends AbortSignalLike>(
  fetch: ByteFetch<Signal>,
  url: string,
  signal: Signal,
  limit: number,
  code: "document-unavailable" | "key-config-unavailable",
  record: (status: number) => void,
): Promise<Uint8Array> {
  if (signal.aborted) throw new Failed(aborted());
  let response: ByteResponse;
  try {
    response = await fetch({ url, method: "GET", headers: {}, signal });
  } catch (error) {
    throw new Failed(unavailable(code, null, `the request failed: ${describe(error)}`));
  }
  record(response.status);
  if (response.status < 200 || response.status >= 300 || response.url !== url) {
    await response.body?.getReader().cancel().catch(() => undefined);
    const reason = response.url === url ? `the router answered ${response.status}` : "the request was redirected";
    throw new Failed(unavailable(code, response.status, reason));
  }
  const bytes = response.body === null ? new Uint8Array(0) : await readAll(response.body.getReader(), limit, code, response.status);
  if (bytes.length === 0) throw new Failed(unavailable(code, response.status, "the response is empty"));
  return bytes;
}

async function readAll(reader: ByteReader, limit: number, code: "document-unavailable" | "key-config-unavailable", status: number): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  let length = 0;
  for (;;) {
    let next: { done: boolean; value?: Uint8Array | undefined };
    try {
      next = await reader.read();
    } catch (error) {
      throw new Failed(unavailable(code, status, `reading the response failed: ${describe(error)}`));
    }
    if (next.done) break;
    const chunk = next.value ?? new Uint8Array(0);
    length += chunk.length;
    if (length > limit) {
      await reader.cancel().catch(() => undefined);
      const tooLarge = code === "document-unavailable" ? code : "key-config-invalid";
      throw new Failed(unavailable(tooLarge, status, `the response exceeds ${limit} bytes`));
    }
    chunks.push(chunk);
  }
  const out = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

function bindKey(keyConfig: Uint8Array, evidence: PinnedRouterEvidence): Uint8Array {
  let published: Uint8Array;
  try {
    published = parseKeyConfig(keyConfig);
  } catch (error) {
    throw new Failed(outcome("key-config-invalid", describe(error)));
  }
  if (hex(published) !== evidence.hpkePublicKey) {
    throw new Failed(outcome("key-config-mismatch", "the published HPKE key is not the attested key"));
  }
  return published;
}

function parseRecording(recording: Recording): { nonce: Uint8Array; document: Uint8Array | undefined; keyConfig: Uint8Array | undefined } {
  const invalid = (reason: string): never => {
    throw new Failed(outcome("recording-invalid", `the recording is invalid: ${reason}`));
  };
  if (typeof recording !== "object" || recording === null || recording.version !== 1) invalid("version is not 1");
  if (typeof recording.origin !== "string" || !ORIGIN.test(recording.origin)) invalid("origin");
  if (typeof recording.nonce !== "string" || !/^[0-9a-f]{64}$/.test(recording.nonce)) invalid("nonce");
  if (!Number.isSafeInteger(recording.time)) invalid("time");
  for (const status of [recording.documentStatus, recording.keyConfigStatus]) {
    if (status !== null && !Number.isSafeInteger(status)) invalid("status");
  }
  const bytes = (value: unknown, name: string): Uint8Array | undefined => {
    if (value === null) return undefined;
    const decoded = typeof value === "string" ? decodeBase64(value) : undefined;
    return decoded ?? invalid(name);
  };
  return {
    nonce: fromCheckedHex(recording.nonce),
    document: bytes(recording.document, "document"),
    keyConfig: bytes(recording.keyConfig, "keyConfig"),
  };
}

function failure(error: unknown): Outcome {
  if (error instanceof Failed) return error.outcome;
  if (error instanceof VerificationError) {
    return { code: error.code, category: error.category, status: null, measured: error.measured, message: error.message };
  }
  return outcome("verification-failed", describe(error));
}

function outcome(code: AttestFailureCode, message: string): Outcome {
  return { code, category: null, status: null, measured: null, message };
}

function unavailable(code: AttestFailureCode, status: number | null, message: string): Outcome {
  return { ...outcome(code, message), status };
}

function aborted(): Outcome {
  return outcome("aborted", "the attestation was aborted");
}

function describe(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

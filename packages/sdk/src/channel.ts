import type { PinnedRouterEvidence } from "@aptos-labs/inference-verifier";

import { fromCheckedHex, hex } from "./bytes.js";
import { ENCAPSULATED_KEY, KEY_CONFIG_PROBLEM, RESPONSE_NONCE, responseOpener, sealRequest, type FrameOpener } from "./ehbp.js";
import { ChannelError } from "./errors.js";

/** The parts of an `AbortSignal` the SDK uses. */
export interface AbortSignalLike {
  readonly aborted: boolean;
  addEventListener(type: "abort", listener: () => void, options?: { once?: boolean }): void;
  removeEventListener(type: "abort", listener: () => void): void;
}

/** `signal` is the signal the caller passed to `attest` or `channel.request`. */
export interface ByteRequest<Signal extends AbortSignalLike = AbortSignalLike> {
  url: string;
  method: "GET" | "POST";
  headers: Readonly<Record<string, string>>;
  body?: Uint8Array<ArrayBuffer>;
  signal: Signal;
}

export interface ByteReader {
  read(): Promise<{ done: boolean; value?: Uint8Array | undefined }>;
  cancel(reason?: unknown): Promise<void>;
}

export interface ByteResponse {
  status: number;
  headers: readonly (readonly [string, string])[];
  /** The final URL. It must equal the request URL. */
  url: string;
  body: { getReader(): ByteReader } | null;
}

/** Sends one request. It must not follow redirects. */
export type ByteFetch<Signal extends AbortSignalLike = AbortSignalLike> = (request: ByteRequest<Signal>) => Promise<ByteResponse>;

/** How the fetch of one `channel.request` settled. `backendHost` is the `Tinfoil-Enclave` response header, or null. */
export type RequestAttempt = { kind: "response"; status: number; backendHost: string | null } | { kind: "network-error" };

export interface ChannelRequest<Signal extends AbortSignalLike = AbortSignalLike> {
  /** Origin-relative path, such as `/v1/chat/completions`. */
  path: string;
  method: "GET" | "POST";
  headers: Readonly<Record<string, string>>;
  /** Sealed to the attested key when non-empty. Absent or empty, the request and its response are plaintext. */
  body?: Uint8Array;
  signal: Signal;
  /** Called once when the fetch settles, before the SDK checks the response. If it throws, the request rejects with that error. */
  onAttempt?: (attempt: RequestAttempt) => void;
}

export interface Channel<Signal extends AbortSignalLike = AbortSignalLike> {
  readonly origin: string;
  readonly evidence: PinnedRouterEvidence;
  /** Milliseconds since the epoch. Requests at or after it fail with `expired`. */
  readonly expiresAt: number;
  request(request: ChannelRequest<Signal>): Promise<ByteResponse>;
}

export interface ChannelOptions<Signal extends AbortSignalLike> {
  origin: string;
  evidence: PinnedRouterEvidence;
  expiresAt: number;
  publicKey: Uint8Array;
  fetch: ByteFetch<Signal>;
  randomBytes: (n: number) => Uint8Array;
  now: () => number;
}

const PATH = /^\/(?!\/)[^\\#\s\x00-\x1f\x7f-\uffff]*$/;
const ENCLAVE = "tinfoil-enclave";
const MAX_PROBLEM = 64 * 1024;

export function openChannel<Signal extends AbortSignalLike>(options: ChannelOptions<Signal>): Channel<Signal> {
  return {
    origin: options.origin,
    evidence: options.evidence,
    expiresAt: options.expiresAt,
    request: (request) => send(options, request),
  };
}

async function send<Signal extends AbortSignalLike>(options: ChannelOptions<Signal>, request: ChannelRequest<Signal>): Promise<ByteResponse> {
  if (options.now() >= options.expiresAt) throw new ChannelError("expired", "the attested channel has expired", null);
  if (!PATH.test(request.path)) throw new ChannelError("cross-origin", "the path is not on the attested origin", null);
  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(request.headers)) {
    const lower = name.toLowerCase();
    if (lower.startsWith("ehbp-")) throw new ChannelError("invalid-input", `${name} is set by the SDK`, null);
    if (lower !== "content-length") headers[name] = value;
  }
  const url = options.origin + request.path;
  const plaintext = request.body;
  if (plaintext === undefined || plaintext.length === 0) {
    const response = await attempt(options.fetch, { url, method: request.method, headers, signal: request.signal }, request.onAttempt);
    await refuseRedirect(response, url);
    return response;
  }
  const sealed = sealRequest(options.publicKey, plaintext, options.randomBytes(32));
  headers[ENCAPSULATED_KEY] = hex(sealed.encapsulatedKey);
  const response = await attempt(options.fetch, { url, method: request.method, headers, body: sealed.body, signal: request.signal }, request.onAttempt);
  await refuseRedirect(response, url);
  const nonces = response.headers.filter(([name]) => name.toLowerCase() === RESPONSE_NONCE);
  if (nonces.length === 0) {
    if (response.status === 422) {
      const problem = await consumeProblemAsLatin1(response);
      if (problem !== undefined && isKeyConfigProblem(problem)) {
        throw new ChannelError("key-config", "the router could not open the request with the attested key", 422);
      }
    } else {
      await discard(response);
    }
    throw new ChannelError("unencrypted", `the router answered ${response.status} without encryption`, response.status);
  }
  const nonce = nonces.length === 1 ? nonces[0]![1] : "";
  if (!/^[0-9a-f]{64}$/.test(nonce)) {
    await discard(response);
    throw new ChannelError("malformed", "the response nonce is not one 32-byte hex value", response.status);
  }
  if (response.body === null) throw new ChannelError("truncated", "the encrypted response has no body", response.status);
  const opener = responseOpener(sealed.responseSecret, sealed.encapsulatedKey, fromCheckedHex(nonce), response.status);
  const reader = response.body.getReader();
  const first = await readUntilFirstFrameAuthenticates(reader, opener, response.status);
  return {
    status: response.status,
    headers: response.headers.filter(([name]) => name.toLowerCase() !== "content-length"),
    url: response.url,
    body: decrypted(reader, opener, first),
  };
}

async function attempt<Signal extends AbortSignalLike>(
  fetch: ByteFetch<Signal>,
  request: ByteRequest<Signal>,
  observe: ((attempt: RequestAttempt) => void) | undefined,
): Promise<ByteResponse> {
  let response: ByteResponse;
  try {
    response = await fetch(request);
  } catch (error) {
    observe?.({ kind: "network-error" });
    throw error;
  }
  if (observe === undefined) return response;
  const backendHost = response.headers.find(([name]) => name.toLowerCase() === ENCLAVE)?.[1] ?? null;
  try {
    observe({ kind: "response", status: response.status, backendHost });
  } catch (error) {
    void discard(response).catch(() => undefined);
    throw error;
  }
  return response;
}

async function refuseRedirect(response: ByteResponse, url: string): Promise<void> {
  const status = response.status;
  if (status >= 200 && (status < 300 || status >= 400) && response.url === url) return;
  await discard(response);
  throw new ChannelError("redirect", "the router answered with a redirect", status);
}

async function readUntilFirstFrameAuthenticates(reader: ByteReader, opener: FrameOpener, status: number): Promise<Uint8Array[]> {
  const out: Uint8Array[] = [];
  while (opener.opened === 0) {
    const next = await reader.read();
    if (next.done) throw new ChannelError("truncated", "the encrypted response ended before a frame authenticated", status);
    try {
      out.push(...opener.push(next.value ?? new Uint8Array(0)));
    } catch (error) {
      await reader.cancel(error).catch(() => undefined);
      throw error;
    }
  }
  return out.filter((chunk) => chunk.length > 0);
}

function decrypted(source: ByteReader, opener: FrameOpener, buffered: Uint8Array[]): { getReader(): ByteReader } {
  let taken = false;
  return {
    getReader() {
      if (taken) throw new TypeError("the response body is already being read");
      taken = true;
      const queue = buffered;
      let ended = false;
      let cancelled = false;
      let failure: { reason: unknown } | undefined;
      const failed = () => failure;
      const stop = async (reason: unknown): Promise<void> => {
        if (failure !== undefined) return;
        failure = { reason };
        queue.length = 0;
        await source.cancel(reason).catch(() => undefined);
      };
      return {
        async read() {
          for (;;) {
            if (cancelled) return { done: true };
            if (failure !== undefined) throw failure.reason;
            const value = queue.shift();
            if (value !== undefined) return { done: false, value };
            if (opener.error !== undefined) {
              await stop(opener.error);
              continue;
            }
            if (ended) return { done: true };
            let next: { done: boolean; value?: Uint8Array | undefined };
            try {
              next = await source.read();
            } catch (error) {
              await stop(error);
              continue;
            }
            if (cancelled) return { done: true };
            const stoppedWhileReading = failed();
            if (stoppedWhileReading !== undefined) throw stoppedWhileReading.reason;
            try {
              if (next.done) {
                opener.end();
                ended = true;
              } else if (next.value !== undefined) {
                for (const chunk of opener.push(next.value)) if (chunk.length > 0) queue.push(chunk);
              }
            } catch (error) {
              await stop(error);
            }
          }
        },
        cancel(reason?: unknown) {
          cancelled = true;
          queue.length = 0;
          return source.cancel(reason);
        },
      };
    },
  };
}

async function consumeProblemAsLatin1(response: ByteResponse): Promise<string | undefined> {
  const type = response.headers.find(([name]) => name.toLowerCase() === "content-type")?.[1];
  if (type?.split(";")[0]?.trim().toLowerCase() !== "application/problem+json" || response.body === null) {
    await discard(response);
    return undefined;
  }
  const reader = response.body.getReader();
  let text = "";
  for (;;) {
    const next = await reader.read();
    if (next.done) return text;
    for (const byte of next.value ?? []) text += String.fromCharCode(byte);
    if (text.length > MAX_PROBLEM) {
      await reader.cancel().catch(() => undefined);
      return undefined;
    }
  }
}

function isKeyConfigProblem(text: string): boolean {
  try {
    const problem: unknown = JSON.parse(text);
    return typeof problem === "object" && problem !== null && "type" in problem && problem.type === KEY_CONFIG_PROBLEM;
  } catch {
    return false;
  }
}

async function discard(response: ByteResponse): Promise<void> {
  await response.body?.getReader().cancel().catch(() => undefined);
}

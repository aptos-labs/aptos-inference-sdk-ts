import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { get, type IncomingMessage } from "node:http";
import { json } from "node:stream/consumers";

import { RequestError } from "./chat.js";

export const PROBE_HEADER = "x-aptos-service-probe";
const MAX_PROBE_AGE_MS = 30_000;

function proof(token: string, direction: "request" | "response", port: number, challenge: string): string {
  return createHmac("sha256", token).update(`aptos-proxy/models/${direction}/${port}/${challenge}`).digest("hex");
}

function matches(value: unknown, expected: string): boolean {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value) && timingSafeEqual(Buffer.from(value), Buffer.from(expected));
}

/** Only GET /v1/models accepts this short-lived proof. Bind the reply to the actual listener port and this request. */
export function answerModelProbe(header: unknown, port: number | undefined, token: string): string {
  const match = typeof header === "string" ? /^(\d{13})\.([a-f0-9]{32})\.([a-f0-9]{64})$/.exec(header) : null;
  if (port === undefined || match === null) throw new RequestError(401, "invalid service probe");
  const [, time, nonce, signature] = match;
  const challenge = `${time}.${nonce}`;
  if (Math.abs(Date.now() - Number(time)) > MAX_PROBE_AGE_MS || !matches(signature, proof(token, "request", port, challenge))) {
    throw new RequestError(401, "invalid service probe");
  }
  return proof(token, "response", port, challenge);
}

/** The status command never sends the bearer token. A fresh, direct connection authenticates its peer before reading the model list. */
export async function probeModels(port: number, token: string, timeoutMs: number, callerSignal?: AbortSignal): Promise<unknown> {
  const challenge = `${Date.now()}.${randomBytes(16).toString("hex")}`;
  const header = `${challenge}.${proof(token, "request", port, challenge)}`;
  const timeout = AbortSignal.timeout(timeoutMs);
  const signal = callerSignal ? AbortSignal.any([callerSignal, timeout]) : timeout;
  const response = await new Promise<IncomingMessage>((resolve, reject) => {
    get({ hostname: "127.0.0.1", port, path: "/v1/models", agent: false, signal, headers: { [PROBE_HEADER]: header } }, resolve).on("error", reject);
  });
  try {
    if (!matches(response.headers[PROBE_HEADER], proof(token, "response", port, challenge))) {
      throw new Error("the listener did not authenticate as the installed service");
    }
    if (response.statusCode !== 200) throw new Error(`the service answered the model list request with status ${response.statusCode}`);
    return await json(response);
  } finally {
    response.destroy();
  }
}

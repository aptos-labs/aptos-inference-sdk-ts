import { sealRequest, sealResponse } from "@aptos-labs/inference-sdk/ehbp";
import { attest, createByteFetch, matchPins, verifyRecording, type AbortSignalLike, type ByteReader, type RouterPolicy, type StepEvent } from "@aptos-labs/inference-sdk/react-native";

export interface Input {
  origin: string;
  document: Uint8Array;
  nonce: Uint8Array;
  time: number;
  policy: RouterPolicy;
  keyConfig: Uint8Array;
  publicKey: Uint8Array;
}

const ascii = (text: string): Uint8Array => Uint8Array.from(text, (char) => char.charCodeAt(0));
const text = (bytes: Uint8Array): string => String.fromCharCode(...bytes);
const hex = (bytes: Uint8Array): string => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

function respond(url: string, status: number, headers: [string, string][], chunks: Uint8Array[]) {
  return {
    status,
    headers: { forEach: (callback: (value: string, name: string) => void) => headers.forEach(([name, value]) => callback(value, name)) },
    url,
    body: {
      getReader: (): ByteReader => ({
        read: async () => {
          const value = chunks.shift();
          return value === undefined ? { done: true } : { done: false, value };
        },
        cancel: async () => undefined,
      }),
    },
  };
}

export async function run(input: Input) {
  const document = Uint8Array.from(input.document);
  const keyConfig = Uint8Array.from(input.keyConfig);
  const publicKey = Uint8Array.from(input.publicKey);
  const ephemeral = new Uint8Array(32).fill(5);
  const draws = [Uint8Array.from(input.nonce), ephemeral];
  const prompt = ascii('{"model":"m","messages":[{"role":"user","content":"hi"}]}');
  const signal = { aborted: false, addEventListener: () => undefined, removeEventListener: () => undefined };
  const steps: StepEvent[] = [];
  let sealedAsExpected = false;
  const fetch = createByteFetch<AbortSignalLike>(async (url, init) => {
    if (url.includes("/.well-known/tinfoil-attestation")) return respond(url, 200, [], [document.subarray(0, 1000), document.subarray(1000)]);
    if (url.endsWith("/.well-known/hpke-keys")) return respond(url, 200, [], [keyConfig]);
    const expected = sealRequest(publicKey, prompt, ephemeral);
    sealedAsExpected = hex(expected.body) === hex(init.body!) && init.headers["ehbp-encapsulated-key"] === hex(expected.encapsulatedKey);
    const nonce = new Uint8Array(32).fill(9);
    const body = sealResponse(expected.responseSecret, expected.encapsulatedKey, nonce, [ascii("hello "), ascii("hermes")]);
    return respond(url, 200, [["ehbp-response-nonce", hex(nonce)]], Array.from(body, (byte) => Uint8Array.of(byte)));
  });
  const check = await attest({
    origin: input.origin,
    policy: input.policy,
    fetch,
    randomBytes: () => draws.shift()!,
    now: () => input.time,
    signal,
    onStep: (event) => steps.push(event),
  });
  if (!check.ok) return { ok: false, error: check.error };
  const response = await check.channel.request({ path: "/v1/chat/completions", method: "POST", headers: {}, body: prompt, signal });
  const reader = response.body!.getReader();
  let reply = "";
  for (let next = await reader.read(); !next.done; next = await reader.read()) reply += text(next.value!);
  const verdict = verifyRecording(JSON.parse(JSON.stringify(check.recording)), input.policy);
  const pinned = matchPins(input.policy, check.evidence);
  return { ok: true, steps, matched: check.evidence.matched, pinned, reply, sealedAsExpected, replayed: verdict.ok };
}

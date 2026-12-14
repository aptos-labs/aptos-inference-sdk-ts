import type { ByteFetch, ByteReader, ByteRequest, ByteResponse } from "../src/react-native.js";

export interface FakeResponse extends ByteResponse {
  /** True once the SDK cancelled the body or read it to the end. */
  settled(): boolean;
}

/** A response whose body arrives in the given chunks. Like a ReadableStream, it hands out one reader. */
export function respond(
  url: string,
  status: number,
  headers: [string, string][],
  chunks: readonly Uint8Array[] | null,
): FakeResponse {
  let settled = chunks === null;
  const queue = [...(chunks ?? [])];
  const reader: ByteReader = {
    async read() {
      const value = queue.shift();
      if (value === undefined) {
        settled = true;
        return { done: true };
      }
      return { done: false, value };
    },
    async cancel() {
      settled = true;
      queue.length = 0;
    },
  };
  let locked = false;
  const getReader = (): ByteReader => {
    if (locked) throw new TypeError("ReadableStream is locked");
    locked = true;
    return reader;
  };
  return {
    status,
    headers,
    url,
    body: chunks === null ? null : { getReader },
    settled: () => settled,
  };
}

/** Splits bytes into chunks of `size`. */
export function split(bytes: Uint8Array, size: number): Uint8Array[] {
  const out: Uint8Array[] = [];
  for (let i = 0; i < bytes.length; i += size) out.push(bytes.subarray(i, i + size));
  return out;
}

export function keyConfig(publicKey: Uint8Array): Uint8Array {
  const out = new Uint8Array(41);
  out[2] = 0x20;
  out.set(publicKey, 3);
  out[36] = 4;
  out[38] = 1;
  out[40] = 2;
  return out;
}

export async function readBody(response: ByteResponse): Promise<Uint8Array> {
  const reader = response.body!.getReader();
  const chunks: Uint8Array[] = [];
  for (;;) {
    const next = await reader.read();
    if (next.done) return Buffer.concat(chunks);
    chunks.push(next.value!);
  }
}

export type Handler = (request: ByteRequest) => ByteResponse | Promise<ByteResponse>;

/** A fetch that records each request and answers with `handler`. */
export function fakeFetch(handler: Handler): ByteFetch & { requests: ByteRequest[] } {
  const requests: ByteRequest[] = [];
  const fetch = async (request: ByteRequest) => {
    requests.push(request);
    return handler(request);
  };
  return Object.assign(fetch, { requests });
}

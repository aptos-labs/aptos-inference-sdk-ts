import type { AbortSignalLike, ByteFetch, ByteReader } from "./channel.js";

interface FetchInit<Signal, Redirect> {
  method: "GET" | "POST";
  headers: Readonly<Record<string, string>>;
  body?: Uint8Array<ArrayBuffer>;
  signal: Signal;
  redirect: Redirect;
}

interface FetchResponse {
  readonly status: number;
  readonly url: string;
  readonly headers: { forEach(callback: (value: string, name: string) => void): void };
  readonly body: { getReader(): ByteReader } | null;
}

type Fetch<Signal, Redirect> = (url: string, init: FetchInit<Signal, Redirect>) => Promise<FetchResponse>;

export type FetchLike<Signal = AbortSignalLike> = Fetch<Signal, "error">;

/**
 * Adapts `fetchLike` to `ByteFetch` with `redirect: "error"` and passes the response URL on unchanged.
 * `Signal` admits `null` and `undefined` because `fetch` declares its `signal` option that way.
 */
export function createByteFetch<Signal extends AbortSignalLike | null | undefined>(fetchLike: FetchLike<Signal>): ByteFetch<NonNullable<Signal>> {
  return adaptFetch(fetchLike, "error", (_requested, final) => final);
}

export function adaptFetch<Signal extends AbortSignalLike | null | undefined, Redirect extends "error" | "manual">(
  fetchLike: Fetch<Signal, Redirect>,
  redirect: Redirect,
  finalUrl: (requested: string, final: string) => string,
): ByteFetch<NonNullable<Signal>> {
  return async ({ url, method, headers, body, signal }) => {
    const init: FetchInit<Signal, Redirect> = { method, headers, signal, redirect };
    if (body !== undefined) init.body = body;
    const response = await fetchLike(url, init);
    const pairs: [string, string][] = [];
    response.headers.forEach((value, name) => pairs.push([name, value]));
    return { status: response.status, headers: pairs, url: finalUrl(url, response.url), body: response.body };
  };
}

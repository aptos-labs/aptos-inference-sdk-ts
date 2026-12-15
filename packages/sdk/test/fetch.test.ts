import { describe, expect, it } from "vitest";

import { createByteFetch } from "../src/react-native.js";

describe("createByteFetch", () => {
  it("sends the request with redirect error and returns the response's status, headers, URL and body", async () => {
    const calls: unknown[] = [];
    const body = { getReader: () => ({ read: async () => ({ done: true }), cancel: async () => undefined }) };
    const byteFetch = createByteFetch<AbortSignal>(async (url, init) => {
      calls.push([url, init]);
      return {
        status: 201,
        url: "https://router.example:443/v1/chat/completions",
        headers: new Headers([["ehbp-response-nonce", "aa"], ["content-type", "text/event-stream"]]),
        body,
      };
    });
    const signal = new AbortController().signal;
    const sealed = new Uint8Array([1, 2, 3]);
    const headers = { authorization: "Bearer t" };
    const response = await byteFetch({ url: "https://router.example/v1/chat/completions", method: "POST", headers, body: sealed, signal });
    expect(calls).toEqual([["https://router.example/v1/chat/completions", { method: "POST", headers, body: sealed, signal, redirect: "error" }]]);
    expect(response.status).toBe(201);
    expect(response.headers).toEqual([
      ["content-type", "text/event-stream"],
      ["ehbp-response-nonce", "aa"],
    ]);
    expect(response.url).toBe("https://router.example:443/v1/chat/completions");
    expect(response.body).toBe(body);
  });

  it("sends no body key for a request without a body", async () => {
    const inits: object[] = [];
    const byteFetch = createByteFetch<AbortSignal>(async (_url, init) => {
      inits.push(init);
      return { status: 200, url: "https://router.example/v1/models", headers: new Headers(), body: null };
    });
    await byteFetch({ url: "https://router.example/v1/models", method: "GET", headers: {}, signal: new AbortController().signal });
    expect(inits[0]).not.toHaveProperty("body");
  });

  it("rejects with the error of a fetch that refuses a redirect", async () => {
    const refused = new TypeError("redirect mode is set to error");
    const byteFetch = createByteFetch<AbortSignal>(async () => {
      throw refused;
    });
    await expect(byteFetch({ url: "https://router.example/v1/models", method: "GET", headers: {}, signal: new AbortController().signal })).rejects.toBe(refused);
  });
});

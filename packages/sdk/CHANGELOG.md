# @aptos-labs/inference-sdk

## 0.6.0

### Minor Changes

- 01daf19: Add `@aptos-labs/inference-sdk/browser`. Its `attest` runs the attestation and EHBP channel of the `react-native` entry with the page's `fetch`, `crypto.getRandomValues`, and `Date.now`. Each fetch refuses redirects and follows the caller's abort signal, and response bodies decrypt as frames arrive. The entry needs no Node.js polyfills. The README documents the CORS headers it needs, how to handle the bearer token, and what a page cannot protect.
  
  The main entry still throws in browsers, and its error now names the browser entry.
- 586fced: Add `onAttempt` to `channel.request` in the `react-native` and `browser` entries. The SDK calls it once when the fetch settles, before the SDK checks the response. It receives `{ kind: "response", status, backendHost }` or `{ kind: "network-error" }`. `backendHost` is the `Tinfoil-Enclave` response header, or `null`. A request that fails before anything is sent reports nothing. Both entries export the `RequestAttempt` type.
- 40aaa79: Add `matchPins(pins, measured)`. It returns the first release whose RTMR1 and RTMR2 equal the measured registers, and the first entry whose MRTD and RTMR0 do, each as the caller's own object or `null`. The policy check of `verifyRouterSteps` uses the same comparison. The `react-native` and `browser` entries of the SDK export it.
  
  Add `createByteFetch(fetchLike)` to `@aptos-labs/inference-sdk/react-native`. It adapts a `fetch` function, such as the one from `expo/fetch`, to `ByteFetch`. It passes `redirect: "error"` and returns the response URL unchanged.
- 32570b3: Add `@aptos-labs/inference-sdk/sse`. Its `SseParser` splits server-sent event text into `{ data, event }` events and uses no platform API, so it runs on Node.js, in browsers, and on Hermes. `push` returns the events that a blank line completes. Lines end at CRLF, LF, or CR, also when a CR and its LF arrive in two pieces. `finish` returns the last event of a stream that ended before its blank line.

### Patch Changes

- Updated dependencies [40aaa79]
  - @aptos-labs/inference-verifier@0.3.0

## 0.5.0

### Minor Changes

- b1ad34b: Add `@aptos-labs/inference-sdk/react-native`. `attest` verifies the router under a `RouterPolicy` with a caller-supplied fetch, random source, and clock, reports each step, and opens an EHBP channel to the attested key. Each result carries a JSON-safe recording that `verifyRecording` checks again offline. The entry imports no Node.js API.
  
  Add `@aptos-labs/inference-sdk/ehbp` with the EHBP primitives. `SecureClient` uses the same implementation. Decryption failures now throw `ChannelError`, a subclass of `KeyConfigError` with a `code`.
  
  Export `./package.json` so applications can read the installed version.

### Patch Changes

- Updated dependencies [b1ad34b]
  - @aptos-labs/inference-verifier@0.2.0

## 0.4.1

### Patch Changes

- 4f192fa: Pass the abort signal of a request to the router on the default `tls` transport. A request that the caller cancels, or that reaches the timeout of the OpenAI client, now closes its connection to the router.
- 4f192fa: Run under Bun. The client refuses the `tls` transport there with an `OriginError`, because Bun does not run the TLS hook that checks the pin. Use `ehbp` under Bun. A response with no trailers and a dispatcher with no `close` method no longer make the client throw.
  
  Honor request cancellation while waiting for shared attestation verification.

## 0.4.0

### Minor Changes

- 2fd8de3: Add `releaseDigests` to pin the signed router release. Verification rejects an attested digest that is not on the list, including when the client verifies again after the session is reset. `ReleaseNotPinnedError` carries the digest the router presented.

## 0.3.3

### Patch Changes

- c398768: Require an npm provenance attestation when publishing. The publish fails if npm cannot attach one.
- Updated dependencies [c398768]
  - @aptos-labs/inference-verifier@0.1.5

## 0.3.2

### Patch Changes

- 0f0a02e: Stop the OpenAI client from retrying a failed request, refuse request URLs that carry userinfo, and do not follow a symlink when reading the prompt-cache secret. Reject duplicate keys in Sigstore statements and Rekor entries, and select the highest matching TCB level for the TDX module and quoting enclave.
- Updated dependencies [0f0a02e]
  - @aptos-labs/inference-verifier@0.1.4

## 0.3.1

### Patch Changes

- Updated dependencies [ff456ca]
  - @aptos-labs/inference-verifier@0.1.3

## 0.3.0

### Minor Changes

- 00f1837: Add an EHBP transport that encrypts request bodies to the attested HPKE key, including through a relay, and reads the router's usage header.
- 95c57ca: Fix verification of Sigstore certificates whose identity fields are 128 bytes or longer. The verifier read DER string lengths as a single byte, so it truncated the signing workflow URI of `aptos-labs/confidential-model-router` releases and rejected them with "certificate workflow does not match".
  
  The SDK now trusts `aptos-labs/confidential-model-router` by default, which is the repository behind the production router. Pass `configRepo: "aptos-labs/confidential-inference-router"` to keep verifying the previous router.

### Patch Changes

- Updated dependencies [95c57ca]
  - @aptos-labs/inference-verifier@0.1.2

## 0.2.0

### Minor Changes

- 32e4b13: Update the SDK to AI SDK 7, OpenAI 7, Zod 4, and Undici 7.30.1. Applications using `createInferenceAI` should use AI SDK 7 and update structured output schemas to Zod 4.
  
  Fix SDK recovery from TLS pin mismatches, preserve the `PinMismatchError` type, and prevent the transport from replaying requests after unrelated network failures. Add bearer authentication to direct HTTP requests while preserving explicit authorization headers, and support streaming request bodies with the updated Undici client.
  
  Remove test-only hooks from the public SDK options and expand the SDK and verifier documentation with API parameters, verification policy, TLS pinning, session behavior, and error handling.

### Patch Changes

- Updated dependencies [32e4b13]
  - @aptos-labs/inference-verifier@0.1.1

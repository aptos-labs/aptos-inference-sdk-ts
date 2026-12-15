# @aptos-labs/inference-sdk

`@aptos-labs/inference-sdk` is a TypeScript client for the Aptos confidential inference router. It exposes an OpenAI-compatible API and verifies the router's attestation before sending inference requests. Verification uses a document served by the router, including the Intel collateral required to validate its hardware evidence. Subsequent requests use TLS connections pinned to the attested public key, or encrypt their bodies to the attested HPKE key.

The package is distributed as an ECMAScript module (ESM). Its main entry requires Node.js 22 or later and does not run in browsers. Browser apps use the [`browser` entry](#browser), and React Native apps use the [`react-native` entry](#react-native).

## Installation

```sh
npm install @aptos-labs/inference-sdk
```

Inference endpoints require bearer authentication. Configure the token through the `APTOS_INFERENCE_API_KEY` environment variable or the client's `apiKey` option.

## Usage

Create an `InferenceClient` to access the router through OpenAI client methods. Attestation verification runs automatically before the first request.

```ts
import { InferenceClient } from "@aptos-labs/inference-sdk";

const client = new InferenceClient();

const completion = await client.chat.completions.create({
  model: "glm-5.3",
  messages: [{ role: "user", content: "Hello" }],
});
```

To stream a chat completion, include `stream: true` in the request and consume the returned asynchronous iterator. The router delivers streaming responses as server-sent events. Use `client.models.list()` to retrieve the currently available models.

## Configuration

The constructor accepts the following options. Each option is optional; the defaults target the Aptos inference router.

| Option | Description | Default |
| --- | --- | --- |
| `apiKey` | Bearer token for inference requests. | `APTOS_INFERENCE_API_KEY` |
| `enclaveURL` | HTTPS origin of the router. | `https://router.inference.aptoslabs.com` |
| `configRepo` | Trusted source repository, optionally pinned to a release tag. | `aptos-labs/confidential-model-router` |
| `releaseDigests` | SHA-256 subjects of signed releases the client accepts. One digest or a list. | any verified release from `configRepo` |
| `userCacheSecret` | Secret used to isolate the caller's prompt cache. | `APTOS_INFERENCE_USER_CACHE_SECRET`, then `~/.aptos-inference/user_cache_secret` |
| `transport` | `tls` pins the attested certificate. `ehbp` encrypts request bodies to the attested HPKE key. | `tls` |
| `relayURL` | HTTPS origin that receives EHBP requests. | `enclaveURL` |
| `requestUsageMetrics` | Ask the router for `X-Tinfoil-Usage-Metrics` on each request. | `false` |

For example, the following configuration makes the default endpoint and repository explicit:

```ts
new InferenceClient({
  apiKey: process.env.APTOS_INFERENCE_API_KEY,
  enclaveURL: "https://router.inference.aptoslabs.com",
  configRepo: "aptos-labs/confidential-model-router",
});
```

`enclaveURL` must contain only an HTTPS origin, without a non-root path, query, fragment, or user information. With the TLS transport, application requests stay on that origin and must not carry user information. Redirects are rejected.

`configRepo` identifies the repository whose signed releases the client trusts. A value such as `owner/repo` accepts releases from that repository when their provenance and measurements pass verification. To require a specific release tag, append it, for example `owner/repo@v0.0.13`. Verification fails if the attested release does not match the configured tag.

`releaseDigests` pins the SHA-256 subject of the signed release, the same value as `releaseDigest` on the verification document. Pass one digest or several. The client accepts an attested release only when its digest is on that list, and it applies the check again each time it verifies. A later release stays refused until its digest is added. Each digest is 64 hexadecimal characters, and letter case does not matter.

For JSON chat completion and completion requests, the SDK adds `userCacheSecret` as the `user_cache_secret` field. An explicit option takes precedence over the environment variable and stored file. If no secret is available, the SDK generates one and saves it to `~/.aptos-inference/user_cache_secret`. A symlink at that path is not followed. If persistence fails, the secret remains unset.

## Verification and sessions

The client establishes a verified session before sending its first application request and reuses that session for subsequent requests. A session expires at the earliest Intel collateral expiry or one hour after verification, whichever occurs first. The next request after expiry triggers a new verification.

Call `ready()` to complete verification explicitly, or use `getVerificationDocument()` to obtain the verified endpoint and release information:

```ts
await client.ready();
const doc = await client.getVerificationDocument();
// doc.securityVerified, doc.releaseDigest, doc.releaseTag, doc.enclaveHost
```

`InferenceClient.getVerificationDocument()` waits for verification to complete before returning the document. Calling `client.reset()` invalidates the cached session and requires verification again before the next request.

If the router presents a different TLS key, the handshake fails before the request body is transmitted. For a replayable body, `SecureClient` discards the session, verifies a fresh attestation, and retries the request once. Stream bodies are not replayed, and a second pin mismatch raises `PinMismatchError`. This recovery applies specifically to TLS pin mismatches; other network failures are returned to the caller. OpenAI API methods do not retry a failed request, because a dropped connection can occur after the router has already run the prompt.

## Encrypted bodies

Set `transport` to `"ehbp"` to encrypt each request body to the HPKE key in the attestation. `relayURL` is the HTTPS origin that receives the ciphertext. It defaults to `enclaveURL`, and it is accepted only when the transport is `"ehbp"`.

Under Bun, set `transport` to `"ehbp"`. Bun does not run the TLS hook that checks the `tls` pin, so the client refuses `tls` there with an `OriginError`.

```ts
new InferenceClient({
  transport: "ehbp",
  relayURL: "https://relay.example",
  requestUsageMetrics: true,
});
```

The client fetches the attestation through that origin and requires `/.well-known/hpke-keys` to contain the attested key. The relay sees the bearer token, request sizes, and the usage line. The prompt and the completion stay ciphertext.

A request with an empty body, such as `GET /v1/models`, is sent unchanged. Multipart bodies are rejected. A `422` with no response nonce makes the client verify again and retry that request once. Other responses without a nonce, including `401`, `429`, and `5xx`, are returned as plaintext. A successful response without a nonce raises `KeyConfigError`.

`requestUsageMetrics: true` sends `X-Tinfoil-Request-Usage-Metrics: true` on both transports. The router returns `X-Tinfoil-Usage-Metrics` as a header, or as a trailer after a stream. `usageMetrics(response)` reads it. For a stream, read the body to completion first. If that read fails or is cancelled before a trailer arrives, the promise resolves to `undefined`.

```ts
import { SecureClient, usageMetrics } from "@aptos-labs/inference-sdk";

const secure = new SecureClient({ transport: "ehbp", requestUsageMetrics: true });
const response = await secure.fetch("https://router.inference.aptoslabs.com/v1/chat/completions", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ model: "glm-5.3", messages: [{ role: "user", content: "Hello" }] }),
});
await response.json();
await usageMetrics(response);
```

## Direct HTTP requests

Use `SecureClient` for direct HTTP access with the same attestation verification. Its `fetch()` method accepts an absolute URL on the request origin, the router for TLS and `relayURL` for EHBP, and establishes a verified session automatically when necessary.

Pass an `AbortSignal` in the fetch options to cancel a request. If the request is waiting for attestation, cancellation ends its wait immediately. Other requests can continue using the same verification.

```ts
import { SecureClient } from "@aptos-labs/inference-sdk";

const client = new SecureClient();
const response = await client.fetch(
  "https://router.inference.aptoslabs.com/v1/models",
);
```

Application requests include `Authorization: Bearer <apiKey>` when a token is configured, unless an explicit `Authorization` header is provided. Attestation requests do not include the API key.

`SecureClient.getVerificationDocument()` is synchronous and requires an active verified session. Call `ready()` before reading it, or read it after a successful request. It throws `NotReadyError` if verification has not completed or the session has expired.

## Vercel AI SDK

`createInferenceAI` provides an integration with AI SDK 7. Install `ai@7` in the application to use its generation functions; structured output schemas can use Zod 4.

```ts
import { generateText } from "ai";
import { createInferenceAI } from "@aptos-labs/inference-sdk";

const provider = await createInferenceAI();
const result = await generateText({
  model: provider("glm-5.3"),
  prompt: "Hello",
});
```

`createInferenceAI(apiKey?, options?)` completes attestation verification before returning the provider function. The optional second argument accepts `enclaveURL`, `configRepo`, `releaseDigests`, `userCacheSecret`, `transport`, `relayURL`, and `requestUsageMetrics`, with the same defaults as `InferenceClient`.

## React Native

`@aptos-labs/inference-sdk/react-native` attests the router and opens an EHBP channel without Node.js APIs. It does not use `Buffer`, Web Crypto, `URL`, web streams, or undici, so the app needs no polyfills. The app supplies the network, the random bytes, and the clock. The SDK runs one attestation per call and never retries.

```ts
import { attest, createByteFetch } from "@aptos-labs/inference-sdk/react-native";
import { getRandomBytes } from "expo-crypto";
import { fetch } from "expo/fetch";

const controller = new AbortController();
const check = await attest({
  origin: "https://router.inference.aptoslabs.com",
  policy: {
    repo: "aptos-labs/confidential-model-router",
    editionFloor: 20,
    releases: [{ tag: "v0.0.175-aptos.10", rtmr1: "…", rtmr2: "…" }],
    entries: [{ name: "small_0d_v011", mrtd: "…", rtmr0: "…" }],
  },
  fetch: createByteFetch(fetch),
  randomBytes: getRandomBytes,
  now: Date.now,
  signal: controller.signal,
  onStep: ({ step, status }) => console.log(step, status),
});
```

### Options

| Option | Description |
| --- | --- |
| `origin` | `https://host` or `https://host:port` with a lowercase host. Any other value makes `attest` reject with a `TypeError`. |
| `policy` | The `RouterPolicy` described below. |
| `fetch` | Sends one request and returns its status, headers, final URL, and a body with `getReader()`. It must not follow redirects. A response whose `url` differs from the request URL counts as a redirect. The request's `signal` is the signal passed to `attest` or `channel.request`, so `ByteFetch<AbortSignal>` receives an `AbortSignal`. [`createByteFetch`](#fetch-adapter) builds one from a `fetch` function. |
| `randomBytes` | Returns `n` bytes from a cryptographically secure generator. `attest` draws 32 bytes for the nonce. Each sealed request draws 32 bytes for its ephemeral key. |
| `now` | Milliseconds since the epoch. |
| `signal` | Abort signal. An abort ends the attestation with the `aborted` code. |
| `onStep` | Receives `{ step, status }` for each step as `running`, then `passed` or `failed`. |

`RouterPolicy` narrows what the verifier accepts. Every check of [`@aptos-labs/inference-verifier`](../verifier/README.md) still runs.

| Field | Description |
| --- | --- |
| `repo` | `owner/name` of the repository whose signed releases are accepted. |
| `editionFloor` | Lowest TCB evaluation data number accepted for both the TCB info and the QE identity. The verifier's own minimum of 19 still applies. |
| `releases` | Accepted `{ tag, rtmr1, rtmr2 }` pairs. RTMR1 and RTMR2 must both match one entry. `tag` is a label and is not compared to the attested tag. |
| `entries` | Accepted `{ name, mrtd, rtmr0 }` pairs. MRTD and RTMR0 must both match one entry. `name` is a label and is not compared to the catalog name. |

Registers are 96 lowercase hexadecimal characters.

### Fetch adapter

`createByteFetch(fetchLike)` returns a `ByteFetch` that calls `fetchLike(url, { method, headers, body, signal, redirect: "error" })`. The `body` key is absent when the request has no body. The response's body must have `getReader()`. `expo/fetch` returns such a body.

- A redirect makes `fetchLike` reject. `attest` then fails with `document-unavailable` or `key-config-unavailable` and `status: null`, and `channel.request` rejects with the error of `fetchLike`.
- The response's `url` is passed on unchanged. A final URL that `fetchLike` spells differently from the request URL, for example without an explicit `:443`, counts as a redirect.

### Steps

`ATTEST_STEPS` lists the steps in order. Between steps, `attest` yields to the event loop so a UI can render progress.

| Step | Checks |
| --- | --- |
| `document` | Fetches `/.well-known/tinfoil-attestation` with a fresh nonce, up to 4 MiB, and checks the V3 envelope, nonce, and report-data hashes. |
| `signatures` | Intel root and PCK revocation lists, the PCK certificate chain, the QE report signature and binding, and the quote signature. |
| `collateral` | TCB info and QE identity signatures, chains, and dates, the FMSPC, `UpToDate` platform, module, and QE levels, and both editions against the floor. |
| `tdFields` | Report data, zero launch inputs, and the SDK's TDX policy. |
| `measurements` | Sigstore code and hardware provenance, then the policy's release and hardware pairs. |
| `keyBinding` | Fetches `/.well-known/hpke-keys`, up to 1 KiB, and requires the attested HPKE key. |

### Results and recordings

`attest` resolves to a `Check` for every outcome. A passing check carries `channel` and `evidence`. `evidence` is the verifier's `RouterEvidence` with `matched`, the policy labels of the release and hardware pairs that matched. A failing check carries `error` with `step`, `code`, `category`, `status`, `measured`, and `message`.

| Code | Condition |
| --- | --- |
| `aborted` | The signal aborted. |
| `document-unavailable` | The attestation request failed, redirected, answered with a non-2xx status, or returned an empty or oversized body. `status` holds the HTTP status when a response arrived. |
| `edition-below-floor` | A signed edition is below the floor. |
| `release-not-pinned` | RTMR1 and RTMR2 match no `releases` entry. `measured` holds the verified registers. |
| `hardware-not-pinned` | MRTD and RTMR0 match no `entries` entry. `measured` holds the verified registers. |
| `key-config-unavailable` | The key configuration request failed, redirected, or answered with a non-2xx status. |
| `key-config-invalid` | The key configuration is not exactly one X25519, HKDF-SHA256, and AES-256-GCM configuration, or exceeds 1 KiB. |
| `key-config-mismatch` | The published HPKE key is not the attested key. |
| `recording-invalid` | `verifyRecording` received data that is not a version 1 recording. |
| `verification-failed` | Any other check failed. `category` holds the verifier category. |

`matchPins(pins, measured)` applies the policy's comparison to your own lists. `pins` has `releases` with `rtmr1` and `rtmr2`, and `entries` with `mrtd` and `rtmr0`. It returns `{ release, entry }`. Each is the first item whose two registers equal the registers in `measured`, or `null`. The items are your own objects, so they keep any other fields. Registers compare as exact strings. Pass `error.measured` of a `release-not-pinned` or `hardware-not-pinned` failure to find the pair that did match.

Every check also carries `recording`, a JSON-safe record of what arrived: the origin, the nonce, the time, the attestation document and key configuration as base64, and their HTTP statuses. `verifyRecording(recording, policy)` repeats every check offline at the recorded time and returns `{ ok: true, evidence }` or `{ ok: false, error }`. It never returns a channel, so a stored recording cannot stand in for a live attestation.

### Channel

`channel.request({ path, method, headers, body, signal, onAttempt })` sends one request to `origin + path` and returns the same response shape as `fetch`.

- A request without a body, such as `GET /v1/models`, goes out unchanged, and its response comes back unchanged.
- A non-empty body is sealed to the attested HPKE key with a fresh ephemeral key. The response body is decrypted as frames authenticate. Status and headers are kept, except `content-length`. `request` resolves only after the first frame authenticates.
- The caller sets `Authorization`. The SDK never resends a request.
- `channel.expiresAt` is the earlier of the collateral expiry and one hour after the attestation started, in milliseconds.
- Errors that `fetch` or the body reader throw reach the caller unchanged.
- If you set `onAttempt`, the SDK calls it once when `fetch` settles, before the SDK checks the response. A response gives `{ kind: "response", status, backendHost }`. `backendHost` is the value of the `Tinfoil-Enclave` response header, with the name matched in any case, or `null` when the response has no such header. A rejected `fetch`, an abort included, gives `{ kind: "network-error" }`. A request that fails before anything is sent reports nothing. If `onAttempt` throws, `request` rejects with that error at once. The SDK starts to cancel the response body and does not wait for the cancel to finish.

Other failures throw `ChannelError`, a `KeyConfigError` with a `code` and a `status`. `status` is the status of the response the failure came from, or `null` when nothing was sent:

| Code | Condition |
| --- | --- |
| `expired` | The channel expired. Nothing was sent. |
| `cross-origin` | `path` is not an origin-relative path. Nothing was sent. |
| `invalid-input` | The caller set an `ehbp-*` header. Nothing was sent. |
| `redirect` | The response is a redirect, or its URL differs from the request URL. |
| `key-config` | A sealed request received the plaintext `422` key-configuration problem (`urn:ietf:params:ehbp:error:key-config`). The router read nothing, so attest again and resend. |
| `unencrypted` | A sealed request received any other response without `Ehbp-Response-Nonce`. |
| `malformed` | The response nonce is not one 32-byte hexadecimal value, or a frame exceeds 64 MiB. |
| `truncated` | The body ended inside a frame, or before any frame authenticated. |
| `authentication` | A frame failed authentication. |

After a body read fails, every later read throws the same error, including an error from the underlying reader. Frames that authenticated before the failure are still delivered.

`@aptos-labs/inference-sdk/ehbp` exports the EHBP primitives the channel uses, such as `sealRequest`, `sealResponse`, `acceptRequest`, `openResponse`, and `parseKeyConfig`, for tests and servers.

## Browser

`@aptos-labs/inference-sdk/browser` runs the `attest` of the [`react-native` entry](#react-native) with the page's `fetch`, `crypto.getRandomValues`, and `Date.now`. It needs no Node.js polyfills. Import it through a bundler that reads package `exports`, such as Vite or esbuild.

A page cannot pin a TLS key, so the browser entry has no `tls` transport. It seals every request body to the attested HPKE key, as `transport: "ehbp"` does.

```ts
import { attest } from "@aptos-labs/inference-sdk/browser";

const check = await attest({
  origin: "https://router.inference.aptoslabs.com",
  policy,
  signal: AbortSignal.timeout(60_000),
});
if (!check.ok) throw new Error(`${check.error.step} failed: ${check.error.message}`);

const controller = new AbortController();
const response = await check.channel.request({
  path: "/v1/chat/completions",
  method: "POST",
  headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
  body: new TextEncoder().encode(
    JSON.stringify({ model: "glm-5.3", stream: true, messages: [{ role: "user", content: "Hello" }] }),
  ),
  signal: controller.signal,
});

const reader = response.body!.getReader();
const decoder = new TextDecoder();
let events = "";
for (let next = await reader.read(); !next.done; next = await reader.read()) {
  events += decoder.decode(next.value, { stream: true });
}
```

`policy` is a `RouterPolicy`, described under [Options](#options). Fill its registers with the 96-character hexadecimal measurements of the releases and hardware that you accept, and take them from a source you trust. `token` is the bearer token for the router. Read [Bearer tokens](#bearer-tokens) before you give a page one. Call `controller.abort()` to stop the stream.

`attest` takes the [options](#options) of the `react-native` entry except `fetch`, `randomBytes`, and `now`. It resolves to the same [`Check`](#results-and-recordings), and its channel works as described under [Channel](#channel). The entry also exports [`matchPins`](#results-and-recordings).

- Each fetch uses `redirect: "manual"`, so the browser follows no redirect. When the redirect response passes the CORS check, the browser returns it with status `0`. `attest` then fails with `document-unavailable` or `key-config-unavailable`, and `channel.request` throws the `ChannelError` code `redirect`. A redirect response that fails the CORS check makes `fetch` reject, as described under [CORS](#cors).
- The browser reports the final URL in normalized form. A final URL that equals the request URL after normalization, such as one without an explicit `:443` or a `/./` segment, counts as the request URL. Any other final URL counts as a redirect.
- An abort of `signal` cancels the fetch in flight, including its response body. During `attest`, the check fails with `aborted`. Reads after the abort still return the frames that had already authenticated. A read that then reaches the aborted body rejects with the error of the aborted fetch.
- The channel decrypts the response body as each frame authenticates, so the page reads a streamed completion as the router sends it.

### CORS

A page whose origin differs from `origin` needs CORS headers from `origin`.

- The `GET` requests for `/.well-known/tinfoil-attestation` and `/.well-known/hpke-keys` need `Access-Control-Allow-Origin` for the page origin.
- A sealed request carries `Ehbp-Encapsulated-Key` and the headers you set, such as `Authorization` and `Content-Type`. The browser first sends a preflight `OPTIONS` request, and its answer must allow `POST` and each of these headers.
- Each sealed response must list `Ehbp-Response-Nonce` in `Access-Control-Expose-Headers`. Without it, the browser hides the nonce, and `channel.request` throws `ChannelError` as for any sealed request answered without a nonce.

When the browser blocks a request, `fetch` rejects. `attest` then fails with `status: null` and the code of the request that failed, `document-unavailable` or `key-config-unavailable`. `channel.request` rejects with the error of the failed fetch, a `TypeError` in current browsers.

### Bearer tokens

The browser entry never adds `Authorization`. Set it in `headers` on each `channel.request`. Attestation requests carry no token.

Every script on the page can read a token that the page holds, and so can an extension that has access to the page. Do not put a long-lived API key in a page. Instead, pass your own HTTPS origin as `origin`, and run a relay there that adds `Authorization`. The relay forwards `/.well-known/tinfoil-attestation`, `/.well-known/hpke-keys`, and the `/v1/` routes to the router. A relay on the page's origin needs no CORS headers. The relay sees the paths, the headers, and the request sizes. The prompt and the completion stay ciphertext. `attest` accepts only the HPKE key that a verified attestation for its own nonce binds, so the relay cannot substitute a key of its own.

### Trust limits

- The page runs the checks. A script injected into the page, a compromised dependency, or an extension can read a prompt before it is sealed, or skip `attest`.
- The browser checks the TLS certificate of `origin` against its own trust store. The SDK pins no TLS key, so the attestation binds only the HPKE key.
- The SDK seals request bodies and authenticates response bodies, and nothing else. The TLS endpoint of `origin` and any relay can read and change paths, headers, status codes, response headers, sizes, and timing.
- `attest` checks the collateral dates against the device clock.

## Server-sent events

`@aptos-labs/inference-sdk/sse` splits a server-sent event stream, such as a streamed chat completion, into events. `SseParser` takes text and uses no platform API, so it runs on Node.js, in browsers, and on Hermes. Decode the response body with the runtime's `TextDecoder` in streaming mode, and pass each piece of text to `push`.

The [Browser](#browser) example reads the streamed completion into one string. To read it as events, add the following `import` to that example, and replace its code from `const reader` to the end with the rest of the following code. A body has one reader, so do not keep both loops. A `fetch` response works the same way.

```ts
import { SseParser } from "@aptos-labs/inference-sdk/sse";

const parser = new SseParser();
const decoder = new TextDecoder();
const reader = response.body!.getReader();
for (let next = await reader.read(); !next.done; next = await reader.read()) {
  for (const { event, data } of parser.push(decoder.decode(next.value, { stream: true }))) {
    console.log(event, data);
  }
}
```

`push` returns the events that its text completes, in order, as `{ data, event }` objects. A blank line completes an event.

- A line ends at CRLF, LF, or CR. A CR ends its line at once, and an LF that starts the next piece of text belongs to that CR.
- `data` is the event's `data` lines joined with LF. The parser drops one space after the colon of each field.
- `event` is the value of the event's last `event` line, or `null` when the event has none.
- The parser ignores comment lines, which start with a colon, and the `id`, `retry`, and unknown fields. An event without a `data` line is dropped.
- When a stream ends before the blank line of its last event, the server-sent events standard discards that event, and so does `push`. `finish()` returns the event as though a blank line had followed, and resets the parser. Push the text from the final `decoder.decode()` before you call `finish`.

## Supported endpoints

The router currently implements the following inference endpoints:

- `POST /v1/chat/completions`
- `POST /v1/completions`
- `GET /v1/models`
- `POST /v1/videos/sync`

For OpenAI API compatibility, `InferenceClient` also exposes resource groups for embeddings, audio, images, files, fine-tuning, and moderations. Those endpoints are not currently implemented by the router. Realtime WebSocket sessions are also unsupported.

## Error handling

The SDK exports the following error classes for failures in configuration, session management, and transport:

| Error | Condition |
| --- | --- |
| `OriginError` | The endpoint, request URL, or attestation response is rejected; the release does not match a configured tag; a `releaseDigests` value is empty or not 64 hexadecimal characters; the attestation connection's TLS key does not match the evidence; or EHBP is given a body it cannot encrypt. |
| `ReleaseNotPinnedError` | The attested release digest is absent from `releaseDigests`. `releaseDigest` is the digest the router presented. |
| `RedirectRefusedError` | The router returns a redirect response. |
| `PinMismatchError` | A TLS key mismatch cannot be recovered because the request body is not replayable or the retry also fails its pin check. |
| `KeyConfigError` | The published HPKE key does not match the attestation, a successful response to an encrypted request is not encrypted, or an encrypted response fails to decrypt. A decryption failure is a `ChannelError`, the subclass described under [Channel](#channel). |
| `NotReadyError` | A verification document is requested without an active verified session. |
| `SessionClosedError` | `reset()` invalidates a verification attempt while it is still in progress. |

`SecureClient` returns these errors directly. OpenAI API methods may wrap transport failures in an OpenAI connection error, with the original error available through `cause`.

Attestation validation failures raise `VerificationError`, exported by `@aptos-labs/inference-verifier`. Its `category` property identifies the verification stage: `envelope`, `encoding`, `dcap`, `tdx`, `provenance`, or `policy`.

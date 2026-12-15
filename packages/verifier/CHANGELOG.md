# @aptos-labs/inference-verifier

## 0.3.0

### Minor Changes

- 40aaa79: Add `matchPins(pins, measured)`. It returns the first release whose RTMR1 and RTMR2 equal the measured registers, and the first entry whose MRTD and RTMR0 do, each as the caller's own object or `null`. The policy check of `verifyRouterSteps` uses the same comparison. The `react-native` and `browser` entries of the SDK export it.
  
  Add `createByteFetch(fetchLike)` to `@aptos-labs/inference-sdk/react-native`. It adapts a `fetch` function, such as the one from `expo/fetch`, to `ByteFetch`. It passes `redirect: "error"` and returns the response URL unchanged.

## 0.2.0

### Minor Changes

- b1ad34b: Run without Node.js APIs. The verifier now uses `@noble/curves`, `@noble/hashes`, and its own X.509 and revocation-list reader in place of `node:crypto`, `Buffer`, and `@peculiar/x509`, so it also runs in React Native.
  
  Add `verifyRouterSteps` and `RouterPolicy`. A policy requires RTMR1 and RTMR2 to match one approved release pair, MRTD and RTMR0 to match one approved hardware pair, and both signed editions to meet `editionFloor`. Verification yields its steps (`document`, `signatures`, `collateral`, `tdFields`, `measurements`) as it runs. `RouterEvidence` adds `fmspc` and `editions`. `VerificationError` adds a stable `code` and, for pin failures, the `measured` registers.
  
  The QE identity edition must now meet the minimum of 19 that already applied to the TCB info.
  
  Export `./package.json` so applications can read the installed version. The main entry now also resolves for `require` and other non-`import` conditions, so CommonJS tools such as Jest can load it.

## 0.1.5

### Patch Changes

- c398768: Require an npm provenance attestation when publishing. The publish fails if npm cannot attach one.

## 0.1.4

### Patch Changes

- 0f0a02e: Stop the OpenAI client from retrying a failed request, refuse request URLs that carry userinfo, and do not follow a symlink when reading the prompt-cache secret. Reject duplicate keys in Sigstore statements and Rekor entries, and select the highest matching TCB level for the TDX module and quoting enclave.

## 0.1.3

### Patch Changes

- ff456ca: Match go-tdx-guest on Intel revocation and TCB status. CRLs are parsed with `@peculiar/x509`, so revoked PCK and signing certificates listed in v2 Intel CRLs are now rejected. The platform, TDX module, and quoting-enclave TCB levels must each be `UpToDate`; a quoting-enclave `ConfigurationNeeded` is no longer reported as `UpToDate`.

## 0.1.2

### Patch Changes

- 95c57ca: Fix verification of Sigstore certificates whose identity fields are 128 bytes or longer. The verifier read DER string lengths as a single byte, so it truncated the signing workflow URI of `aptos-labs/confidential-model-router` releases and rejected them with "certificate workflow does not match".
  
  The SDK now trusts `aptos-labs/confidential-model-router` by default, which is the repository behind the production router. Pass `configRepo: "aptos-labs/confidential-inference-router"` to keep verifying the previous router.

## 0.1.1

### Patch Changes

- 32e4b13: Update the SDK to AI SDK 7, OpenAI 7, Zod 4, and Undici 7.30.1. Applications using `createInferenceAI` should use AI SDK 7 and update structured output schemas to Zod 4.
  
  Fix SDK recovery from TLS pin mismatches, preserve the `PinMismatchError` type, and prevent the transport from replaying requests after unrelated network failures. Add bearer authentication to direct HTTP requests while preserving explicit authorization headers, and support streaming request bodies with the updated Undici client.
  
  Remove test-only hooks from the public SDK options and expand the SDK and verifier documentation with API parameters, verification policy, TLS pinning, session behavior, and error handling.

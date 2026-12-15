---
"@aptos-labs/inference-sdk": minor
---

Add `onAttempt` to `channel.request` in the `react-native` and `browser` entries. The SDK calls it once when the fetch settles, before the SDK checks the response. It receives `{ kind: "response", status, backendHost }` or `{ kind: "network-error" }`. `backendHost` is the `Tinfoil-Enclave` response header, or `null`. A request that fails before anything is sent reports nothing. Both entries export the `RequestAttempt` type.

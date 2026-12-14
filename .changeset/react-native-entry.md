---
"@aptos-labs/inference-sdk": minor
---

Add `@aptos-labs/inference-sdk/react-native`. `attest` verifies the router under a `RouterPolicy` with a caller-supplied fetch, random source, and clock, reports each step, and opens an EHBP channel to the attested key. Each result carries a JSON-safe recording that `verifyRecording` checks again offline. The entry imports no Node.js API.

Add `@aptos-labs/inference-sdk/ehbp` with the EHBP primitives. `SecureClient` uses the same implementation. Decryption failures now throw `ChannelError`, a subclass of `KeyConfigError` with a `code`.

Export `./package.json` so applications can read the installed version.

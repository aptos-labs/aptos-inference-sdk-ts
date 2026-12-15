---
"@aptos-labs/inference-verifier": minor
"@aptos-labs/inference-sdk": minor
---

Add `matchPins(pins, measured)`. It returns the first release whose RTMR1 and RTMR2 equal the measured registers, and the first entry whose MRTD and RTMR0 do, each as the caller's own object or `null`. The policy check of `verifyRouterSteps` uses the same comparison. The `react-native` and `browser` entries of the SDK export it.

Add `createByteFetch(fetchLike)` to `@aptos-labs/inference-sdk/react-native`. It adapts a `fetch` function, such as the one from `expo/fetch`, to `ByteFetch`. It passes `redirect: "error"` and returns the response URL unchanged.

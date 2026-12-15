---
"@aptos-labs/inference-sdk": minor
---

Add `@aptos-labs/inference-sdk/browser`. Its `attest` runs the attestation and EHBP channel of the `react-native` entry with the page's `fetch`, `crypto.getRandomValues`, and `Date.now`. Each fetch refuses redirects and follows the caller's abort signal, and response bodies decrypt as frames arrive. The entry needs no Node.js polyfills. The README documents the CORS headers it needs, how to handle the bearer token, and what a page cannot protect.

The main entry still throws in browsers, and its error now names the browser entry.

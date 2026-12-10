---
"@aptos-labs/inference-sdk": patch
---

Pass the abort signal of a request to the router on the default `tls` transport. A request that the caller cancels, or that reaches the timeout of the OpenAI client, now closes its connection to the router.

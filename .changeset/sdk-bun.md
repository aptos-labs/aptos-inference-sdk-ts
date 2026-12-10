---
"@aptos-labs/inference-sdk": patch
---

Run under Bun. The client refuses the `tls` transport there with an `OriginError`, because Bun does not run the TLS hook that checks the pin. Use `ehbp` under Bun. A response with no trailers and a dispatcher with no `close` method no longer make the client throw.

Honor request cancellation while waiting for shared attestation verification.

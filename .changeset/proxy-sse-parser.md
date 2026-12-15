---
"@aptos-labs/inference-proxy": patch
---

The proxy reads the router's event stream with `SseParser` from `@aptos-labs/inference-sdk/sse`. A lone CR now ends a line, and a `data` line without a colon now adds an empty line to the event, as the server-sent events standard specifies.

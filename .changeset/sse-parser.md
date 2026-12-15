---
"@aptos-labs/inference-sdk": minor
---

Add `@aptos-labs/inference-sdk/sse`. Its `SseParser` splits server-sent event text into `{ data, event }` events and uses no platform API, so it runs on Node.js, in browsers, and on Hermes. `push` returns the events that a blank line completes. Lines end at CRLF, LF, or CR, also when a CR and its LF arrive in two pieces. `finish` returns the last event of a stream that ended before its blank line.

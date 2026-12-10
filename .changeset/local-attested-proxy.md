---
"@aptos-labs/inference-proxy": minor
---

Add `@aptos-labs/inference-proxy`, a local proxy that verifies the router's attestation and runs coding tools on the confidential inference router. `launch` starts Claude Code or Codex with a session token in place of the API key. `serve` gives any tool an OpenAI-format and an Anthropic-format endpoint on the loopback interface. The proxy translates the Anthropic Messages API and the OpenAI Responses API to the router's chat completions API on the user's machine.

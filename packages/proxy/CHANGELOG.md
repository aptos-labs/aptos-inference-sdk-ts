# @aptos-labs/inference-proxy

## 0.1.2

### Patch Changes

- 32570b3: The proxy reads the router's event stream with `SseParser` from `@aptos-labs/inference-sdk/sse`. A lone CR now ends a line, and a `data` line without a colon now adds an empty line to the event, as the server-sent events standard specifies.
- Updated dependencies [01daf19]
- Updated dependencies [586fced]
- Updated dependencies [40aaa79]
- Updated dependencies [32570b3]
  - @aptos-labs/inference-sdk@0.6.0

## 0.1.1

### Patch Changes

- Updated dependencies [b1ad34b]
  - @aptos-labs/inference-sdk@0.5.0

## 0.1.0

### Minor Changes

- 4f192fa: Add `@aptos-labs/inference-proxy`, a local proxy that verifies the router's attestation and runs coding tools on the confidential inference router. `launch` starts Claude Code or Codex with a session token in place of the API key. `serve` gives any tool an OpenAI-format and an Anthropic-format endpoint on the loopback interface. The proxy translates the Anthropic Messages API and the OpenAI Responses API to the router's chat completions API on the user's machine.
- 4f192fa: Add `service install`, `service status`, `service token` and `service uninstall`. They keep `serve` running as a login service (a launchd agent on macOS, a systemd user unit on Linux) for agent gateways and editor extensions. The service holds the router API key, and tools send a local token in its place. `serve` gets `--api-key-file` and `--token-file` for the same mode, and `--quiet` now prints the requests that fail.

### Patch Changes

- 4f192fa: The README shows how to set up OpenClaw and Hermes Agent with the proxy service, so that the service is their only model provider.
- Updated dependencies [4f192fa]
- Updated dependencies [4f192fa]
  - @aptos-labs/inference-sdk@0.4.1

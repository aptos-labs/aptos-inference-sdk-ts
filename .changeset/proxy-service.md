---
"@aptos-labs/inference-proxy": minor
---

Add `service install`, `service status`, `service token` and `service uninstall`. They keep `serve` running as a login service (a launchd agent on macOS, a systemd user unit on Linux) for agent gateways and editor extensions. The service holds the router API key, and tools send a local token in its place. `serve` gets `--api-key-file` and `--token-file` for the same mode, and `--quiet` now prints the requests that fail. The README shows how to set up OpenClaw and Hermes Agent with the service.

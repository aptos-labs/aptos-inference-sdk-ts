# Aptos inference SDK

TypeScript client for the Aptos confidential inference router. On its first request the client verifies the router. Later traffic is pinned to the attested TLS key, or, with `transport: "ehbp"`, encrypted to the attested HPKE key.

```sh
npm install @aptos-labs/inference-sdk
```

```ts
import { InferenceClient } from "@aptos-labs/inference-sdk";

const client = new InferenceClient();
const completion = await client.chat.completions.create({
  model: "glm-5.3",
  messages: [{ role: "user", content: "Hello" }],
});
```

Set `APTOS_INFERENCE_API_KEY`. Node.js 22 or newer. `InferenceClient` does not run in browsers. Browser apps import `@aptos-labs/inference-sdk/browser`, and React Native apps import `@aptos-labs/inference-sdk/react-native`. Both entries attest the router and encrypt requests without Node.js APIs.

The usage guide that npm publishes is [`packages/sdk/README.md`](packages/sdk/README.md). It covers options, verification, the AI SDK helper, the routes the router serves, and the errors a caller handles.

`@aptos-labs/inference-proxy` runs Claude Code, Codex and other coding tools on the router through a local proxy that verifies the router first. Its commands are documented in [`packages/proxy/README.md`](packages/proxy/README.md).

`@aptos-labs/inference-opencode` is an OpenCode provider. It verifies the router inside OpenCode and needs no proxy. Its configuration is documented in [`packages/opencode/README.md`](packages/opencode/README.md).

`@aptos-labs/inference-openclaw` is an OpenClaw plugin. It verifies the router inside the OpenClaw process and sends each model request through a relay in that process. Its configuration is documented in [`packages/openclaw/README.md`](packages/openclaw/README.md).

`@aptos-labs/inference-verifier` is the offline check the client uses. Its entry point is documented in [`packages/verifier/README.md`](packages/verifier/README.md). [`docs/router-support.md`](docs/router-support.md) is the route list.

[`python/`](python/README.md) holds a Hermes Agent plugin. It verifies the router inside the Hermes process and pins each connection to the attested TLS key. Its installation and configuration are documented in [`python/README.md`](python/README.md).

## Acknowledgements

The attestation and encrypted-transport design in this SDK is inspired by [Tinfoil](https://tinfoil.sh)'s open-source clients, [`tinfoil-js`](https://github.com/tinfoilsh/tinfoil-js) and [`tinfoil-go`](https://github.com/tinfoilsh/tinfoil-go), and by the [Encrypted HTTP Body Protocol](https://github.com/tinfoilsh/encrypted-http-body-protocol). Thank you to the Tinfoil team for publishing that work.

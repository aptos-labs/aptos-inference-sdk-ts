# @aptos-labs/inference-opencode

`@aptos-labs/inference-opencode` is an [OpenCode](https://opencode.ai) provider for the Aptos confidential inference router. OpenCode loads it as the provider package of a custom provider. The provider:

1. Verifies the router's attestation before the first request. The check is the one `@aptos-labs/inference-sdk` runs.
2. Sends each model request to the attested router from inside OpenCode. No local proxy runs.

OpenCode 1.19.6 and 2.5.1 load custom AI SDK v6 providers. This package uses `@ai-sdk/openai-compatible` 2.x for that interface.

## Configure OpenCode

Set the router API key in the environment that starts OpenCode:

```sh
export APTOS_INFERENCE_API_KEY=<key>
```

Add the provider to `opencode.json`. OpenCode 2.5.1 also reads the 1.x configuration shown below. OpenCode installs the package from npm when it first loads the provider.

```json
{
  "$schema": "https://opencode.ai/config.json",
  "model": "aptos/glm-5.3",
  "small_model": "aptos/glm-5.3",
  "enabled_providers": ["aptos"],
  "share": "disabled",
  "autoupdate": false,
  "permission": { "webfetch": "deny" },
  "provider": {
    "aptos": {
      "npm": "@aptos-labs/inference-opencode",
      "name": "Aptos confidential inference",
      "options": {
        "apiKey": "{env:APTOS_INFERENCE_API_KEY}"
      },
      "models": {
        "glm-5.3": {
          "name": "GLM-5.3",
          "limit": { "context": 262144, "output": 32768 }
        },
        "<vision-model>": {
          "name": "Vision model",
          "attachment": true,
          "modalities": { "input": ["text", "image"], "output": ["text"] },
          "limit": { "context": 262144, "output": 32768 }
        }
      }
    }
  }
}
```

| Key | Why |
|---|---|
| `model`, `small_model` | OpenCode uses `small_model` for short tasks such as session titles. Set both to router models. |
| `enabled_providers` | OpenCode loads only the providers on this list. |
| `share` | `"disabled"` stops OpenCode from uploading sessions to its share service. |
| `autoupdate` | `false` stops the update check. |
| `permission.webfetch` | `"deny"` blocks the web fetch tool. That tool sends requests to URLs that the model picks. |
| `models.<id>.attachment`, `models.<id>.modalities.input` | For a vision model, enable attachments and include `"image"` in its input modalities so OpenCode forwards image data to the provider. |

The router lists its models at `GET /v1/models`. Replace `<vision-model>` with the ID of a model that accepts images, then select that model in OpenCode when sending an image.

## Provider options

OpenCode passes the `options` of the provider to the package. The package reads these keys:

| Option | Meaning | Default |
|---|---|---|
| `apiKey` | Router API key. | `APTOS_INFERENCE_API_KEY` |
| `enclaveURL` | HTTPS origin of the router. | the SDK default |
| `configRepo` | Repository whose signed releases the provider trusts, as `owner/repo` or `owner/repo@tag`. | the SDK default |
| `releaseDigests` | SHA-256 subjects of the signed releases that the provider accepts. One digest or a list. | any verified release |
| `aptosTransport` | Aptos transport, either `tls` or `ehbp`. See **Transport**. | `ehbp` under Bun, `tls` under Node.js |
| `relayURL` | HTTPS origin that receives `ehbp` requests. | `enclaveURL` |
| `headers` | Headers added to each request. | none |

The SDK documents these options in [`packages/sdk/README.md`](../sdk/README.md). The provider ignores `baseURL`. Set `enclaveURL` to use another router.

For a Node.js client using a relay, set both `"aptosTransport": "ehbp"` and `"relayURL": "https://your-relay.example"` in the provider options. When upgrading an OpenCode 1.x configuration, rename the old `transport` key to `aptosTransport`. OpenCode 2.5.1 reserves `transport` for its own `http` and `websocket` settings.

## Transport

The OpenCode CLI runs on Bun, where the provider uses `ehbp`. The SDK refuses `tls` on Bun because the runtime skips the hook that checks the TLS pin.

- The provider encrypts each request body to the HPKE key in the attestation. The completion comes back encrypted to the provider.
- The API key, the request sizes and the usage line travel in normal TLS to the router origin, or to `relayURL` when you set it.

The OpenCode Desktop 1.19.6 server runs on Node.js. On Node.js the provider defaults to `tls`, which pins the router's attested TLS public key.

## Notes

- OpenCode passes its own `fetch` to each provider. That `fetch` sends through the plain `fetch` of the runtime, so the provider does not use it. The OpenCode provider options `timeout`, `headerTimeout` and `chunkTimeout` act in that `fetch`, so they do not apply to the router requests.
- OpenCode contacts some services on its own. `share`, `autoupdate` and `enabled_providers` above stop some of them. `OPENCODE_DISABLE_MODELS_FETCH=1` stops the download of the model catalog from `models.opencode.ai`. At start, OpenCode still installs `@opencode-ai/plugin` from the npm registry into its configuration folder. That request sends no prompt.
- `opencode run` in a script waits for standard input. Give it `< /dev/null`.

## What was tested

OpenCode 1.19.6 on Bun 1.4.5, macOS, with the provider loaded from a local `file://` path:

- A plain reply and a turn with a `bash` tool call.
- `permission.webfetch: "deny"`: the model reported that the tool was not available.
- Network: OpenCode ran in a sandbox that allowed only loopback connections, with a logging proxy for HTTPS that let through only the router. With `OPENCODE_DISABLE_MODELS_FETCH=1`, the model requests went only to the router. The one other attempt went to the npm registry for `@opencode-ai/plugin`. The proxy refused it, and OpenCode still worked.

The provider also ran outside OpenCode, as OpenCode calls it, on Node.js 22 with `tls` and on Bun 1.4.5 with `ehbp`. A reply and a stream worked on both, and the `fetch` that OpenCode passes was never called.

An offline check used the vision configuration above and OpenCode 1.19.6's message conversion. The provider received the original PNG bytes in the chat request. Live image inference, installation from the public npm registry, Linux, and forks such as Kilo CLI remain untested.

OpenCode CLI 2.5.1 loaded the provider from a local file with both explicit `aptosTransport` values. The EHBP case initialized with a relay URL. The TLS case reached the SDK's expected Bun refusal. This check covered configuration and provider initialization.

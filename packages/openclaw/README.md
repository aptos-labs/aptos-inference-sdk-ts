# @aptos-labs/inference-openclaw

`@aptos-labs/inference-openclaw` is an [OpenClaw](https://openclaw.ai) plugin for the Aptos confidential inference router. It adds the model provider `aptos`. The plugin:

1. Verifies the router's attestation before the first model request. The check is the one `@aptos-labs/inference-sdk` runs.
2. Starts a relay in the OpenClaw process, on `127.0.0.1`. OpenClaw sends each model request to the relay. The relay sends it to the attested router on a TLS connection that is pinned to the attested key.

OpenClaw reads the router API key from its environment or auth store and passes it to the plugin. Its model HTTP client receives the loopback URL and a random token that only the relay accepts. The relay uses the router URL and API key for the upstream request.

The plugin needs OpenClaw 2026.12.4 or later.

## Install

```sh
openclaw plugins install npm:@aptos-labs/inference-openclaw
```

OpenClaw asks you to confirm the source and the capabilities of the plugin. In a script, add `--force --accept-capabilities`.

Set the router API key in the environment of OpenClaw, for example in its environment file:

```sh
echo "APTOS_INFERENCE_API_KEY=<key>" >> ~/.openclaw/.env
chmod 600 ~/.openclaw/.env
```

`openclaw models auth paste-api-key --provider aptos` also works. It keeps the key in the auth store of OpenClaw. `openclaw agent exec` reads keys only from the environment unless you give `--no-auth-env-only`.

Restart the gateway after you install the plugin or change the key.

## Configure OpenClaw

Merge these keys into `~/.openclaw/openclaw.json`. The example uses `glm-5.3` as the main model. Replace `<vision-model>` with a router model that accepts images: its `multimodal` field is `true` in the model list of the router (`GET /v1/models`).

```json5
{
  plugins: {
    allow: ["aptos-inference"],
  },
  models: {
    mode: "replace",
    catalogRefresh: { enabled: false },
    providers: {
      aptos: {
        baseUrl: "https://relay-not-started.invalid/v1",
        api: "openai-completions",
        models: [
          { id: "glm-5.3", name: "GLM-5.3", input: ["text"], reasoning: true, contextWindow: 262144, maxTokens: 32768 },
          { id: "<vision-model>", name: "<vision-model>", input: ["text", "image"], reasoning: true, contextWindow: 262144, maxTokens: 32768 },
        ],
      },
    },
  },
  agents: {
    defaults: {
      model: { primary: "aptos/glm-5.3", fallbacks: [] },
      modelPolicy: { allow: ["aptos/*"] },
      utilityModel: "",
      imageModel: { primary: "aptos/<vision-model>", fallbacks: [] },
      pdfModel: { primary: "aptos/<vision-model>", fallbacks: [] },
    },
  },
  tools: {
    deny: ["group:web", "image_generate", "music_generate", "video_generate", "tts", "deep_research"],
    media: { image: { enabled: false }, audio: { enabled: false }, video: { enabled: false } },
  },
  memory: { search: { provider: "none" } },
  discovery: { mdns: { mode: "off" } },
  update: { checkOnStart: false },
  telemetry: { enabled: false },
}
```

| Setting | Effect |
| --- | --- |
| `plugins.allow` | Only this plugin loads. A plugin can make its own connections. Add the plugins of the chat channels that you use. |
| `models.mode: "replace"` | OpenClaw uses only the providers in this file, not its built-in providers. |
| `models.providers.aptos.baseUrl` | OpenClaw requires a `baseUrl` for each provider in this file. The plugin replaces it with the relay URL on each request. Keep the placeholder: a request that does not go through the plugin fails at the DNS lookup and sends nothing. |
| `models.providers.aptos.models` | The models that OpenClaw offers. The plugin itself lists only `glm-5.3`. Use the IDs from the model list of the router. Do not set `apiKey` here. |
| `catalogRefresh.enabled: false` | OpenClaw does not download model catalog updates. |
| `model.fallbacks: []`, `modelPolicy.allow` | A failed request does not go to another provider, and a user cannot select a model of another provider. |
| `utilityModel: ""` | Turns off the separate model for short internal tasks, such as titles. |
| `imageModel`, `pdfModel` | Images and PDFs go to a router model that accepts images. |
| `tools.deny`, `tools.media` | Turns off web search and fetch, media generation, speech and media analysis. These tools send data to other services. |
| `memory.search.provider: "none"` | Memory search uses full-text search only. It sends no text to an embedding service. |
| `discovery.mdns.mode: "off"` | The gateway does not announce itself on the local network. |
| `update.checkOnStart: false`, `telemetry.enabled: false` | No update check and no usage statistics. |

The settings do not limit the shell tools of the agent. A command that the agent runs can reach any host.

## Plugin config

The plugin reads `plugins.entries.aptos-inference.config`:

| Key | Meaning | Default |
| --- | --- | --- |
| `enclaveURL` | HTTPS origin of the router. | the SDK default |
| `configRepo` | Repository whose signed releases the plugin trusts, as `owner/repo` or `owner/repo@tag`. | the SDK default |
| `releaseDigests` | SHA-256 subjects of the signed releases that the plugin accepts. | any verified release |

The SDK documents these options in [`packages/sdk/README.md`](../sdk/README.md). The plugin always uses the `tls` transport.

## Proxies

OpenClaw sends the requests to the relay in plain HTTP on `127.0.0.1`. A proxy on that path would see each prompt in clear text. So the plugin refuses a model request, before it connects to anything, when one of these is set:

- `HTTP_PROXY` or `ALL_PROXY`, and `NO_PROXY` does not cover `127.0.0.1` on every port. Add `127.0.0.1`, `127.0.0.0/8` or `127.*` to `NO_PROXY`. When both cases of a variable are set, OpenClaw uses the lower-case one, also when it is empty.
- The managed proxy of OpenClaw: `proxy.proxyUrl` or `OPENCLAW_PROXY_URL`.
- `models.providers.aptos.request.proxy`.

`HTTPS_PROXY` alone is accepted. The plugin connects to the router directly and does not use `HTTPS_PROXY`. On a network where HTTPS goes out only through a proxy, the plugin cannot reach the router.

## Notes

- Each router API key gets its own relay. The relays close when the gateway stops.
- When OpenClaw installs the plugin, its code scan reports warnings for dependencies of the SDK and the relay: `undici`, `@ai-sdk/provider-utils`, `reflect-metadata` and `@peculiar/x509`. These packages change built-in or process-wide objects. The warnings do not stop the install.
- OpenClaw also warns that the plugin ID `aptos-inference` differs from the npm package name. The plugin ID is the config key.
- About 20 seconds after it starts, the gateway connects once to `clawhub.ai`, the plugin hub of OpenClaw. It does this without this plugin too, with `plugins.enabled: false` and with `OPENCLAW_NO_AUTO_UPDATE=1`. In the tests, it did not connect again during turns.
- When `gh` is installed, the gateway runs `gh auth status` when it starts. This call goes to GitHub with your GitHub login.

## What was tested

OpenClaw 2026.12.4 on Node.js 24, macOS, with the plugin installed from a local folder with `openclaw plugins install <folder>`. A Node.js preload logged each TCP connection and each DNS lookup of the OpenClaw process. In each run, the only hosts were the router and `127.0.0.1`, except the `clawhub.ai` connection of the gateway in **Notes**. No run looked up the placeholder host.

- `openclaw agent exec`: a plain reply, a turn with a shell tool call, and an image that the model opened with `view_image`. The one-shot command exited 2 seconds after the reply.
- Gateway: three turns through `openclaw agent` used one relay. The relay port closed when the gateway stopped. After a change of the plugin config, the gateway reloaded the plugin, and the next turn used a new relay with the new config.
- The configuration above: a shell tool call with `agent exec`, and turns through the gateway.
- Keys: a key from the environment, from `~/.openclaw/.env`, and from `openclaw models auth paste-api-key`.
- Errors:
  - A wrong key: the router answered 401. No other provider got the request.
  - No key: OpenClaw stopped before it connected to anything.
  - A `releaseDigests` value that does not match: the check refused the router, and no prompt was sent.
  - A model that the router reports as unavailable: OpenClaw reported the 503 and did not use another provider.
- Proxies: `HTTP_PROXY` without `NO_PROXY`, and `OPENCLAW_PROXY_URL`, stopped the request before any connection. With `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY=127.0.0.1`, the turn worked and the proxy got no connection.
- `openclaw plugins inspect aptos-inference --runtime`: one text inference provider, no tools, no hooks, no diagnostics, and no network connection.

Not tested: the install from npm, Linux, chat channels, the `pdf` tool (`agent exec` does not offer it), and media understanding of chat attachments.

# @aptos-labs/inference-proxy

`@aptos-labs/inference-proxy` runs coding tools on the Aptos confidential inference router. It starts a proxy on your machine that:

1. Verifies the router's attestation before it sends any request. The check is the one `@aptos-labs/inference-sdk` runs.
2. Translates the tool's API to the router's chat completions API. Claude Code speaks the Anthropic Messages API. Codex speaks the OpenAI Responses API. The router serves neither, so the translation runs locally.
3. Sends each request on a connection pinned to the attested router key.

Your prompts and code go from the tool to the proxy on the loopback interface, and from the proxy to the attested router. No other service takes part in a model request unless you pass `--relay-url`. A relay gets the encrypted requests, and it sees your router API key.

The package requires Node.js 22 or later. It has no dependency other than `@aptos-labs/inference-sdk`.

## Installation

```sh
npm install -g @aptos-labs/inference-proxy
```

## Start a coding tool

Set the router API key, then start the tool through `launch`. Arguments after `--` go to the tool.

```sh
export APTOS_INFERENCE_API_KEY=<key>

aptos-inference-proxy launch claude --model glm-5.3
aptos-inference-proxy launch codex --model glm-5.3
aptos-inference-proxy launch claude --model glm-5.3 -- -p "Explain this repository."
```

`launch` does these steps:

1. It verifies the router and prints the release it verified.
2. It asks the router for its models. `--model` is optional when the router serves one model.
3. It starts the proxy on a free loopback port.
4. It starts the tool with a configuration that points to the proxy.
5. When the tool exits, it stops the proxy. It prints the token counts per model and the command that resumes the session through the proxy. If requests failed, it prints how many, with the status and the error code of the last one. It does not print the error text of the router, which can quote a prompt.

The tool does not get the router API key. `launch` makes a random token for the session, and the proxy accepts only that token. The key stays in the proxy process. `launch` also removes `APTOS_INFERENCE_API_KEY`, `ANTHROPIC_API_KEY` and `ANTHROPIC_AUTH_TOKEN` from the tool's environment, so the commands the tool runs do not see them. It removes `CLAUDE_CODE_ENTRYPOINT` and `CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH` too. A Claude host, such as the Claude desktop app, sets them for the sessions it starts. With them, Claude Code sends the host's credential in place of the session token.

Use `--api-key-file <path>` to read the key from a file in place of the environment.

### Claude Code

`launch claude` writes a settings file for the session and passes it with `--settings`. That flag takes precedence over your user and project settings files, so a base URL, token or provider switch in those files does not redirect the session. The file is in a private temporary directory and `launch` removes it when Claude Code exits.

| Setting | Value | Purpose |
| --- | --- | --- |
| `ANTHROPIC_BASE_URL` | The proxy | Sends model requests to the proxy. |
| `ANTHROPIC_AUTH_TOKEN` | The session token | The credential the proxy accepts. |
| `ANTHROPIC_MODEL`, `ANTHROPIC_DEFAULT_*_MODEL`, `CLAUDE_CODE_SUBAGENT_MODEL` | The selected model | Sends the main loop, the model aliases, background requests and subagents to one model. |
| `CLAUDE_CODE_USE_BEDROCK`, `_VERTEX`, `_FOUNDRY`, `_ANTHROPIC_AWS`, `_ANTHROPIC_GOOGLE_CLOUD`, `_MANTLE`, `_GATEWAY` | `0` | Stops a provider selection that would bypass the proxy. These are the switches of Claude Code 2.1.331. A later version can add one: if `launch` warns that the tool sent no request through the proxy, check for a new switch. |
| `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` | `1` | Stops telemetry, error reports and update checks. |
| `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS` | `1` | Stops request fields that only Anthropic's API accepts, tool search included. |
| `CLAUDE_CODE_ATTRIBUTION_HEADER` | `0` | Removes a system prompt block that is meant for Anthropic's API. |
| `NO_PROXY`, `no_proxy` | Your entries, `127.0.0.1` and `localhost` | Keeps the requests to the proxy away from an HTTP proxy of yours. Your entries come from the environment: this value replaces one from a settings file. |

`launch` adds `--model` unless you pass one, and `--session-id` for a new session. It refuses a `--settings` argument of your own, because the session uses that flag. Put your settings in a settings file of Claude Code. It also refuses `--bg`: a background session continues after `launch` stops the proxy.

If one of your settings files sets `apiKeyHelper`, Claude Code warns at start that both `ANTHROPIC_AUTH_TOKEN` and `apiKeyHelper` are set. Claude Code 2.1.331 still sends the session token, so the warning needs no action. If the proxy refuses requests, `launch` says so when Claude Code exits.

### Codex

`launch codex` passes a model provider with `-c` overrides, which take precedence over `config.toml`. The provider uses the Responses API at the proxy and reads the session token from `APTOS_INFERENCE_PROXY_TOKEN`. `launch` also adds `127.0.0.1` and `localhost` to `NO_PROXY` and `no_proxy`, so that an HTTP proxy of yours does not get the requests to the proxy.

`launch` refuses Codex arguments that select a different provider, redefine the Aptos provider, or connect to a remote server. It also refuses commands that hand work to Codex Cloud, Desktop, or existing sessions through `queue` and `agents`. The `debug app-server send-message-v2` diagnostic starts a separate session without the launch provider, so `launch` refuses it as well.

On managed installations, check that your administrator permits the Aptos provider before entering confidential prompts. Codex gives an organization-required provider precedence over command-line settings.

### Resume a session

Resume a session through `launch` too. When the tool exits, `launch` prints the command:

```sh
aptos-inference-proxy launch claude --model glm-5.3 -- --resume <session id>
aptos-inference-proxy launch codex --model glm-5.3 -- resume
```

Do not use the resume command that Claude Code or Codex prints. Without `launch`, the tool uses your own configuration, and that configuration can send the whole conversation to another provider. For Claude Code, the command names the session. For Codex, it lists the sessions to choose from: add the session id that Codex prints after `resume` to skip the list.

## Serve a local endpoint

`serve` starts the proxy and leaves it running for any tool that can use a custom endpoint.

```sh
aptos-inference-proxy serve --port 3301
```

| Format | Base URL | Routes |
| --- | --- | --- |
| OpenAI | `http://127.0.0.1:3301/v1` | `POST /chat/completions`, `POST /completions`, `POST /responses`, `GET /models` |
| Anthropic | `http://127.0.0.1:3301` | `POST /v1/messages` |

By default, `serve` does not hold a key. Each request must carry the router API key as a bearer token or in `x-api-key`, and the proxy sends that key to the router. Chat completions, completions and the model list go to the router unchanged.

With `--api-key-file <path> --token-file <path>`, `serve` holds the key. It reads the key from the first file and accepts only the token in the second file. If the token file is missing, `serve` makes it with a new token. The tool then gets the token, not the key.

If you use an HTTP proxy, add `127.0.0.1` to the `NO_PROXY` variable of the tool. Without that entry, the tool can send your prompts and the credential to the HTTP proxy in clear text.

`--default-model <id>` selects the model for requests that name a Claude model. Tools that speak the Anthropic format send such names for background requests.

## Run the proxy as a service

`service install` keeps the proxy running for tools that run all the time, such as an agent gateway, and for tools that you configure once, such as an editor extension. The service starts when you log in and restarts when it stops. It runs as a launchd agent on macOS and as a systemd user unit on Linux.

```sh
export APTOS_INFERENCE_API_KEY=<key>

aptos-inference-proxy service install
aptos-inference-proxy service token
```

`service install` does these steps:

1. It verifies the router and checks the API key with a model list request.
2. It stores the key and a local token in a directory that only your user can read.
3. It starts `serve` as a service on port `3301`, or on the port that you give with `--port`.
4. It checks the model list over a direct loopback connection. The installer and service use the local token to sign a fresh challenge and its reply. The installer prints the endpoints once the service answers.

Configure the tool with these values:

| Setting | Value |
| --- | --- |
| OpenAI base URL | `http://127.0.0.1:3301/v1` |
| Anthropic base URL | `http://127.0.0.1:3301` |
| API key | The token that `service token` prints |

The tool gets the token, not the router API key. The service accepts only the token, and it sends the key to the router.

| Command | Description |
| --- | --- |
| `service install` | Installs the service, or updates it. It takes `--port`, `--default-model`, `--api-key-file` and the connection options, and the service uses them each time it starts. An update keeps the token, so the tools that you configured continue to work. If the replacement fails to start or answer, the installer restores the previous configuration. |
| `service status` | Shows the manager state and asks a running service for its model list using the same authenticated loopback check as install. The exit status is 0 when the service answers. |
| `service token` | Prints the token. |
| `service uninstall` | Stops the service and removes it, the stored key and the token. |

| File | macOS | Linux |
| --- | --- | --- |
| Key and token | `~/Library/Application Support/aptos-inference-proxy/` | `~/.config/aptos-inference-proxy/` |
| Service definition | `~/Library/LaunchAgents/com.aptoslabs.inference-proxy.plist` | `~/.config/systemd/user/aptos-inference-proxy.service` |
| Log | `~/Library/Logs/aptos-inference-proxy.log` | `journalctl --user -u aptos-inference-proxy.service` |

The log has the result of the router verification and one line for each request that fails. It has no prompt or reply.

- **Programs that run as your user can read the key file.** This includes the commands that an agent runs. To keep the key from an agent, run the agent as a different user.
- **Linux servers.** systemd stops the services of a user when the user logs out, unless lingering is on. `service install` warns when it is off. To turn it on, run `sudo loginctl enable-linger $USER`.
- **The Node.js binary and the package.** The service starts the Node.js binary and the copy of the package that ran `service install`. Install the package with `npm install -g`, not with `npx`. After you change the Node.js version or move the package, run `service install` again.
- **Containers.** The service listens on `127.0.0.1` of the host. A tool in a container can reach it only when the container uses the network of the host.
- **Other systems.** `service` supports macOS and Linux. On other systems, run `serve --api-key-file <path> --token-file <path>` under the service manager of the system.

The service was tested end to end on macOS: install, a model request with the token, a restart after the process was killed, an update and an uninstall. On Linux, the tests check the systemd unit and the `systemctl` commands, but the service has not run on a Linux machine.

## Use the service with an agent gateway

OpenClaw and Hermes Agent run all the time and take requests from chat channels, schedules and the command line. To keep model traffic confidential, make the service their only model provider. Then turn off the features that send prompts, files or images to other services.

Install the service first. Each agent reads the token from its environment file. The examples use `glm-5.3` as the main model. Replace `<vision-model>` with a router model that accepts images: its `multimodal` field is `true` in the model list of the service (`GET /v1/models`).

The settings do not limit the shell tools of the agents. A command that an agent runs can reach any host.

### OpenClaw

1. Add the token to the environment file of OpenClaw:

   ```sh
   echo "APTOS_INFERENCE_PROXY_TOKEN=$(aptos-inference-proxy service token)" >> ~/.openclaw/.env
   chmod 600 ~/.openclaw/.env
   ```

2. Merge these keys into `~/.openclaw/openclaw.json`:

   ```json5
   {
     models: {
       mode: "replace",
       catalogRefresh: { enabled: false },
       providers: {
         aptos: {
           baseUrl: "http://127.0.0.1:3301/v1",
           api: "openai-completions",
           apiKey: "${APTOS_INFERENCE_PROXY_TOKEN}",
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
     plugins: { enabled: false },
     discovery: { mdns: { mode: "off" } },
     update: { checkOnStart: false },
     telemetry: { enabled: false },
   }
   ```

3. Restart the OpenClaw gateway, then send a test message:

   ```sh
   openclaw agent --agent main --message "Reply with OK"
   ```

| Setting | Effect |
| --- | --- |
| `models.mode: "replace"` | OpenClaw uses only the providers in this file, not its built-in providers. |
| `models.catalogRefresh.enabled: false` | OpenClaw does not download model catalog updates. |
| `model.fallbacks: []`, `modelPolicy.allow` | A failed request does not go to another provider, and a user cannot select a model of another provider. |
| `utilityModel: ""` | Turns off the separate model for short internal tasks, such as titles. |
| `imageModel`, `pdfModel` | Images and PDFs go to a router model that accepts images. |
| `tools.deny`, `tools.media` | Turns off web search and fetch, media generation, speech and media analysis. These tools send data to other services. |
| `memory.search.provider: "none"` | Memory search uses full-text search only. It sends no text to an embedding service. |
| `plugins.enabled: false` | No plugin loads. A plugin can make its own connections. |
| `discovery.mdns.mode: "off"` | The gateway does not announce itself on the local network. |
| `update.checkOnStart: false`, `telemetry.enabled: false` | No update check and no usage statistics. |

- **GitHub CLI.** When `gh` is installed, the gateway runs `gh auth status` when it starts. This call goes to GitHub with your GitHub login. It sends no prompt.
- **Chat channels.** A chat channel, such as Telegram or Slack, carries your messages and the replies through the servers of its provider. Chat channels were not tested with `plugins.enabled: false`. If a channel does not start, set `plugins.enabled: true` and list only the plugins that you use in `plugins.allow`.

### Hermes Agent

1. Add the token to the environment file of Hermes Agent:

   ```sh
   echo "APTOS_INFERENCE_PROXY_TOKEN=$(aptos-inference-proxy service token)" >> ~/.hermes/.env
   chmod 600 ~/.hermes/.env
   ```

2. Edit the active profile's `config.yaml` (normally `~/.hermes/config.yaml`). Keep `_config_version` and your unrelated settings. **Replace the existing `providers.aptos`, `model`, `auxiliary` and `delegation` mappings** with the ones below. Apply the other settings shown to their existing sections.

   This clears old providers, endpoints, credentials and fallback chains for every auxiliary task and for subagents. For example, an old `auxiliary.title_generation.base_url` can receive conversation text even after you change the main provider. You can carry over preferences such as timeouts and title language. If your profile has model overrides for particular channels, sessions or scheduled jobs, clear them or point them to Aptos before using those routes.

   On older profiles, also remove the top-level `fallback_model`, any entry named `aptos` in the legacy `custom_providers` list, and any `compression.summary_provider`, `compression.summary_model` or `compression.summary_base_url`. Hermes can still read or migrate those routes.

   ```yaml
   providers:
     aptos:
       api: http://127.0.0.1:3301/v1
       key_env: APTOS_INFERENCE_PROXY_TOKEN
       transport: chat_completions
       discover_models: false
       models:
         glm-5.3: {context_length: 262144, supports_vision: false}
         <vision-model>: {context_length: 262144, supports_vision: true}
   model:
     provider: custom:aptos
     default: glm-5.3
   agent:
     image_input_mode: text
     disabled_toolsets: [web, search, browser, image_gen, video_gen, tts, x_search, computer_use]
   fallback_providers: []
   delegation:
     fallback_providers: []
   auxiliary:
     title_generation: {provider: main}
     compression: {provider: main}
     vision: {provider: aptos, model: <vision-model>}
   web: {keyless_fallback: false, keyless_rescue: false}
   stt: {enabled: false}
   auth: {adopt_external_logins: false}
   nous: {guest: false}
   updates: {check: false}
   model_catalog: {enabled: false}
   telemetry: {shared_metrics: {enabled: false, send: false}}
   security: {allow_lazy_installs: false}
   ```

3. Replace `<vision-model>` in both places with a router model that accepts images. Restart any running Hermes gateway, start a fresh session, and send a test message:

   ```sh
   hermes -z "Reply with OK"
   ```

| Setting | Effect |
| --- | --- |
| `discover_models: false` | Hermes uses the model list in this file. |
| `fallback_providers: []`, `delegation.fallback_providers: []` | A failed request does not go to another provider, also not for a subagent. |
| `auxiliary.title_generation`, `auxiliary.compression` | Session titles and conversation summaries use the main Aptos model. Other text tasks use the Hermes 1.0.0 default of following the main model. |
| `auxiliary.vision` | Images go to a router model that accepts images. Without this key, Hermes can select a vision model of another provider. |
| `image_input_mode: text` | The vision model describes each image, and the main model gets the description. When the main model accepts images, use `native` to send images to it directly. |
| `disabled_toolsets` | Turns off web search, the browser, media generation, speech, X search and computer use. These tools send data to other services. |
| `web.keyless_fallback: false`, `web.keyless_rescue: false` | Web tools do not fall back to free search services. |
| `stt.enabled: false` | Speech-to-text does not send audio to a transcription service. |
| `auth.adopt_external_logins: false` | Hermes does not use the logins of other tools on your machine. |
| `nous.guest: false` | Hermes does not set up the free Nous account. |
| `updates.check`, `model_catalog`, `telemetry.shared_metrics` | No update check, no model catalog download and no usage statistics. |
| `security.allow_lazy_installs: false` | Hermes does not install packages from PyPI when you turn on a feature. |

- **Endpoint probes.** Hermes checks the type of the endpoint with requests such as `GET /api/tags` and `GET /version`. The service answers 404, and its log shows these requests as failed.
- **Model metadata.** Hermes can download model metadata from models.dev. No setting turns this off. The tests did not show it, because each model in the file sets `context_length`.
- **System settings.** Settings in `/etc/hermes` override your file. On a shared machine, check that folder.
- **Messaging platforms.** A messaging platform, such as Telegram or Discord, carries your messages and the replies through the servers of its provider.

### What was tested

OpenClaw 2026.12.4 on Node.js 24.23.0 and Hermes Agent 1.0.0 on Python 3.14.6, on macOS, with the service as the only model provider. For each agent: a reply, a tool call and a turn through its gateway. For Hermes: an image through the vision model. The agents ran in a macOS sandbox that blocked all outbound connections except loopback, and through a local HTTP proxy that logged each destination. With the settings above, Hermes made no outbound connection. In the runs through the logging proxy, OpenClaw made only the `gh auth status` call. Chat channels were not tested.

## Verify the router

`verify` runs the attestation check and prints the verification document as JSON. It sends no inference request and needs no API key.

```sh
aptos-inference-proxy verify
```

## Options

| Option | Commands | Description |
| --- | --- | --- |
| `--model <id>` | `launch` | Model for the session. |
| `--api-key-file <path>` | `launch`, `serve`, `service install` | File that holds the router API key. Default for `launch` and `service install`: `APTOS_INFERENCE_API_KEY`. `serve` needs `--token-file` with it. |
| `--token-file <path>` | `serve` | File that holds the token that requests must carry. `serve` makes it if it is missing. |
| `--port <number>` | `serve`, `service install` | Local port. Default `3301`. |
| `--default-model <id>` | `serve`, `service install` | Model for requests that name a Claude model. |
| `--quiet` | `serve` | Print a line only for a request that fails. |
| `--enclave-url <url>` | all | Router origin. Default: the Aptos inference router. |
| `--config-repo <repo[@tag]>` | all | Repository whose signed releases the proxy trusts. |
| `--release-digest <sha256>` | all | Accept only this release digest. Repeat the option for several digests. |
| `--transport <tls\|ehbp>` | all | `tls` pins the attested certificate key. `ehbp` encrypts request and response bodies to the attested HPKE key. |
| `--relay-url <url>` | all | Origin that receives `ehbp` requests. This relay sees the router API key, the request sizes and the usage line. The prompt and the reply stay encrypted. |

The connection options have the same meaning as the options of `SecureClient` in `@aptos-labs/inference-sdk`. Pass `--release-digest` if you pin router releases: the proxy then refuses a router that runs a different release.

## What the proxy protects

- **Attestation on your machine.** The proxy does not send a request until it has verified the router's hardware evidence and its signed release. A failed check stops the command.
- **Loopback only.** The proxy listens on `127.0.0.1`. It refuses a request whose `Host` header is not a loopback name, and a request that carries an `Origin` header. A web page cannot use the proxy, also not through DNS rebinding.
- **No content on disk.** The proxy keeps token counts per model in memory. It does not store or log a prompt, a reply or a tool result. The request line that `serve` prints has the route, the status, the duration, the model and the token counts.
- **No headers passed on.** The proxy builds each router request itself. It sends the credential and the body. Device identifiers and other headers of the tool stay on your machine.

## What the proxy does not protect

- **The tool's own storage and connections.** Claude Code and Codex keep session transcripts on your disk. Features such as web fetch, MCP servers and plugins make their own network connections. The proxy carries model requests only.
- **Other processes of your user.** In `serve`, a local process that has the router API key can use the proxy. That process can also call the router directly. In `launch`, a process that can read your user's files or process environment can read the session token while the session runs.
- **The router's own trust model.** The router opens each request inside its enclave and sends it to a model enclave. The verification document from `verify` shows what the proxy checked.

## Limits

Claude Code and Codex are made for their vendors' models. These limits apply with the router's models.

Claude Code:

- Auto mode works, but the router's model makes its safety decisions. Claude Code sends the check for an action to the session's model, through the proxy. Claude Code designs this check for Claude models. Pass `--permission-mode default` to approve each action yourself.
- Claude Code can offer to teach auto mode about your environment. This setup reads your recent Claude Code sessions, and optionally your shell history and other repositories. It was not tested through the proxy, so it is not known where Claude Code sends that data, and earlier sessions can hold confidential work. Press Esc to skip it.
- `POST /v1/messages/count_tokens` is not served. Claude Code estimates token counts itself.
- Tool search is off. All tool definitions go to the model in each request. MCP servers with many tools make every request larger: in one test, the MCP servers of a user added about 51,000 input tokens per request. Pass `--strict-mcp-config` to start Claude Code without them.
- Tools that carry an `input_schema` work, MCP tools included. The proxy refuses the tools that Anthropic defines, such as web search and the text editor, with a 400 error.
- The model gets a short note in place of a PDF or another binary document, also in a tool result. The note asks it to extract the text with a tool. A document with a text source is sent as text. Images are sent to the model.
- `cache_control` markers have no effect. The router caches prompt prefixes without them, and the reply reports cached tokens as `cache_read_input_tokens`.
- Claude Code does not know the context window of the router's models and assumes 1M tokens. When a prompt is longer than the model's window, the router answers with a context length error. Claude Code recognizes that error, compacts the conversation through the proxy and continues. `/compact` also works.
- Thinking blocks carry an empty signature. With `thinking.display` set to `omitted`, the proxy returns an empty thinking block. Only reasoning text returned to the client can be passed back to the model on later turns.

Codex:

- An `allowed_tools` choice can select declared function and custom tools. The proxy returns a 400 error for unsupported selections.
- Hosted tools such as `web_search` are not sent to the model. `serve` prints one line per tool type that it drops.
- `previous_response_id` is refused. Codex sends the full conversation in each request, so it does not need it.
- Reasoning items carry plain reasoning text. The proxy does not produce `encrypted_content`.

Models:

- A model that refuses a forced tool choice returns the router's error for a request with `tool_choice` other than `auto`. `glm-5.3` is such a model.
- Effort levels map to the levels the router accepts: `minimal` to `low`, `xhigh` to `max`.
- A Messages request with no `thinking` field or a disabled one is sent with `reasoning_effort: "none"`, because the router's models reason by default. A Responses request with effort `none` is sent the same way.

Other tools: `launch` supports Claude Code and Codex. A tool that takes an OpenAI-compatible or Anthropic-compatible base URL can use `serve`.

The translation was tested end to end on macOS with Claude Code 2.1.331 and Codex 0.166.0: streaming, tool calls, reasoning, images, token counts, auto mode, resume, compaction and replies cut off by the output token limit. On Linux, both tools ran a task with a tool call.

## Use from code

`createProxy` returns a Node.js `http.Server` that is not yet listening. `upstream` is any object with `baseURL` and `fetch`, such as a `SecureClient`.

```ts
import { createProxy } from "@aptos-labs/inference-proxy";
import { SecureClient } from "@aptos-labs/inference-sdk";

const client = new SecureClient();
await client.ready();

const server = createProxy({ upstream: client, defaultModel: "glm-5.3" });
server.listen(3301, "127.0.0.1");
```

Pass `session: { token, apiKey }` to make the proxy accept one local token and send `apiKey` to the router in its place. Listen on a loopback address only: the proxy refuses requests for other host names.

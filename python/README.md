# Hermes Agent plugin

`aptos_inference_hermes` is a model-provider plugin for [Hermes Agent](https://github.com/NousResearch/hermes-agent) 1.0.0 or newer. It adds the provider `aptos`. Before the first request, the plugin verifies the attestation of the Aptos confidential inference router. After that, each connection must present the attested TLS key. All checks run in the Hermes process. You do not need a proxy.

The plugin uses `openai`, `httpx` and `cryptography` from the Hermes environment. It installs no other package.

## Install

```sh
hermes plugins install aptos-labs/aptos-inference-sdk-ts/python/aptos_inference_hermes
```

Hermes asks for `APTOS_INFERENCE_API_KEY` and saves it in `~/.hermes/.env`. If you skip the question, add the line `APTOS_INFERENCE_API_KEY=<key>` to that file later.

Hermes loads provider plugins when it starts. You do not need `hermes plugins enable`. To install by hand, copy the `aptos_inference_hermes` folder to `~/.hermes/plugins/aptos-inference/`.

## Configure

Add this to `~/.hermes/config.yaml`:

```yaml
model:
  provider: aptos
  default: glm-5.3
agent:
  image_input_mode: text
```

For one run without a config change, use `hermes --provider aptos -m glm-5.3`.

Hermes sends side tasks to the main provider: session titles, context compression, image analysis and web-page summaries. When the main provider is `aptos`, Hermes does not try other providers that you are logged in to. To keep all model traffic on the router:

- Do not add another provider to `fallback_providers` or to an `auxiliary.<task>` block. Hermes sends that task's content to the provider you name.
- Do not add an `aptos` entry under `providers:` or `custom_providers:`. If the entry has its own `base_url`, Hermes uses that entry instead of the plugin settings. To use another router, set `APTOS_INFERENCE_BASE_URL`.
- Keep `agent.image_input_mode: text`. `glm-5.3` reads text only. In `text` mode, Hermes describes each attached image with the `vision_analyze` tool. The plugin sends that call to the vision model of the router.

The plugin finds the vision model in the model list of the router: the first model with `multimodal: true`. It reads the list over a verified connection. To choose the model yourself, set `APTOS_INFERENCE_VISION_MODEL=<vision-model>`. If the plugin finds no vision model, Hermes sends the image to `glm-5.3`, and the router refuses the request. The image does not go to another provider.

## Environment variables

| Variable | Default | Use |
|---|---|---|
| `APTOS_INFERENCE_API_KEY` | none | API key of the router. Required. |
| `APTOS_INFERENCE_BASE_URL` | the Aptos router | Another router. It must use `https` and the path `/v1`. |
| `APTOS_INFERENCE_CONFIG_REPO` | `aptos-labs/confidential-model-router` | GitHub repository whose signed release the router must run. Add `@<tag>` to accept one release only. |
| `APTOS_INFERENCE_RELEASE_DIGESTS` | none | Release digests to accept, separated by commas. The plugin refuses all other releases. |
| `APTOS_INFERENCE_VISION_MODEL` | first `multimodal` model of the router | Model for `vision_analyze`. |
| `APTOS_INFERENCE_USER_CACHE_SECRET` | `~/.aptos-inference/user_cache_secret` | Secret that separates your prompt cache from the cache of other users. If the file does not exist, the plugin makes it. The TypeScript SDK uses the same file. |

Put these variables in `~/.hermes/.env`. Hermes 1.0.0 runs each chat in a gateway process in the background, and the plugin runs in that process. The gateway reads `~/.hermes/.env` again before each turn, so a change there applies to the next turn. A variable that you export in a shell does not reach a gateway that is already running.

## What the plugin checks

1. On the first request, the plugin gets the attestation document from `/.well-known/tinfoil-attestation`. The request carries a new random nonce.
2. The plugin verifies the document offline: the Intel TDX quote and its collateral, the nonce, and the Sigstore record of the router release in `APTOS_INFERENCE_CONFIG_REPO`. This is a Python port of [`@aptos-labs/inference-verifier`](../packages/verifier).
3. The TLS key of that connection must be the attested key. If you set a tag or release digests, the release must match them.
4. Each later connection must present the attested key. The check runs after the CA and host-name checks, before the plugin sends any request byte.
5. A check is valid for one hour, or until the collateral expires if that is sooner. Then the plugin verifies the router again.
6. If the router presents another key, the plugin verifies the router again. Then it sends the request one more time, if the request body can be sent again.

The plugin connects directly to the router. It ignores `HTTPS_PROXY` and the other proxy settings, because a proxy hides the TLS key of the router. It does not follow redirects. The model list and the `/models` probe of Hermes also go through these checks. The plugin gives the context length itself (262,144 tokens), so Hermes does not ask the router for it.

## Errors

When a check fails, Hermes ends the turn at once and shows the error, for example `Provider said: ReleaseNotPinnedError: attested release digest … is not pinned`. It does not send the request again, and it does not send it to a fallback provider.

Two failures can happen while the router restarts: `PinMismatchError`, and `AttestationUnavailableError` with the status 408, 429 or 5xx. Hermes retries these two as connection errors.

| Error | Cause |
|---|---|
| `ConfigError` | The API key is missing, or a variable has a bad value. |
| `VerificationError` | The attestation document failed a check. Its `category` names the check. |
| `OriginError` | The attested release, tag or TLS key is not the expected one. |
| `AttestationUnavailableError` | The router answered the attestation request with an error status. Its `status_code` gives the status. It is a subclass of `OriginError`. |
| `ReleaseNotPinnedError` | The attested release digest is not in `APTOS_INFERENCE_RELEASE_DIGESTS`. |
| `PinMismatchError` | A connection presented a key other than the attested key. |
| `RedirectRefusedError` | The router answered with a redirect. |

## What the plugin does not cover

- Tools that call other services, for example web search, image generation, text to speech and the browser tools. Those tools send their content to those services. Turn them off if that content must stay on the router.
- Connections of Hermes itself. For example, Hermes can download the public model catalog from `models.dev`, and it asks `api.github.com` for its latest release.
- `hermes doctor`. It does not check the router.

## Development

The plugin and the tests need Python 3.11 or newer, as Hermes does.

```sh
cd python
python -m pip install openai httpx cryptography anyio pytest
python -m pytest
```

The tests start a local HTTPS router with a test CA. They do not connect to the real router. To also run the tests that load the plugin through Hermes, point `HERMES_AGENT_SRC` to a Hermes 1.0.0 source tree and use the Python environment of Hermes. To make that environment, run `uv sync --frozen --no-install-project --group dev` in the Hermes source tree:

```sh
HERMES_AGENT_SRC=/path/to/hermes-agent /path/to/hermes-agent/.venv/bin/python -m pytest
```

The workflow `.github/workflows/hermes-plugin.yml` runs ruff and the tests for each pull request that changes `python/`. It runs the tests on Python 3.11 to 3.14 with the newest libraries, and with Hermes 1.0.0 and the versions in its `uv.lock`.

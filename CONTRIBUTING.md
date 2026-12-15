# Contributing

## Prerequisites

Install [mise](https://mise.jdx.dev/) to get the pinned Node and pnpm versions from `.mise.toml`:

```bash
mise install
pnpm install
```

## Checks

```bash
pnpm build
pnpm typecheck
pnpm test
```

All three must pass before opening a pull request.

CI ([`typescript.yml`](.github/workflows/typescript.yml)) runs them on Node 22 and 24. It also runs the `@aptos-labs/inference-sdk/react-native` scenario on the [Hermes](https://github.com/meta/hermes) JavaScript engine. To reproduce that run, download `hermes-cli-darwin.tar.gz` or `hermes-cli-linux.tar.gz` from the [v0.13.0 release](https://github.com/meta/hermes/releases/tag/v0.13.0). Point `HERMES` at the `hermes` binary from that archive, not at the Hermes Agent CLI. The run uses the built packages, so build first:

```bash
mkdir /tmp/hermes && tar -xzf hermes-cli-darwin.tar.gz -C /tmp/hermes
pnpm build
HERMES=/tmp/hermes/hermes pnpm --filter @aptos-labs/inference-sdk test:hermes
```

[`router-compatibility.yml`](.github/workflows/router-compatibility.yml) checks the live router once a day and when you run it from the **Actions** tab. It is not a pull request check. It builds the SDK and calls `SecureClient.ready()` against the default router, once with the `tls` transport and once with `ehbp`. The check sends no API key and no inference request. A failed run names the transport and the error in an annotation. To run the same check locally:

```bash
pnpm --filter "@aptos-labs/inference-sdk..." build
node scripts/router-check.mjs
```

## Branch and PR process

1. Create a feature branch from `main`.
2. Keep PRs focused: one logical change per PR.
3. Use [Conventional Commits](https://www.conventionalcommits.org/) for PR titles and commit messages: `feat:`, `fix:`, `refactor:`, `chore:`, `docs:`, etc.
4. If your change affects a published package, add a changeset (see below).

## Changesets

This repo uses [Changesets](https://github.com/changesets/changesets) to version and publish `@aptos-labs/inference-sdk`, `@aptos-labs/inference-verifier` and `@aptos-labs/inference-proxy`.

Add a changeset for any change that affects a published package:

```bash
pnpm changeset
```

Pick the affected packages and a bump type, describe the change, and commit the generated `.changeset/*.md` file alongside your code.

| Type | When to use |
|---|---|
| `patch` | Bug fixes, internal refactors with no API impact |
| `minor` | New functionality, backwards-compatible |
| `major` | Breaking changes to the public API |

Changes that do **not** need a changeset: CI configuration, dev tooling, test-only changes, documentation. CI runs **Require Changeset** when `packages/*/src`, `packages/*/package.json`, `tsconfig.base.json` or `pnpm-lock.yaml` change; label a PR `skip-changeset` or prefix its title with `chore:` to opt out (see [`changeset-check.yml`](.github/workflows/changeset-check.yml)).

## Releasing

Releases are automated by [`release.yml`](.github/workflows/release.yml) on every push to `main` (and via manual `workflow_dispatch` on `main`):

1. **Version PR (`version-pr`)**: While changesets are pending, `changesets/action` opens or updates a **chore: version packages** PR using the Aptos Labs bot GitHub App (`vars.APTOS_LABS_BOT_APP_ID` / `secrets.APTOS_LABS_BOT_APP_PRIVATE_KEY`). It runs `pnpm run version-packages`, which applies the changesets (bumps versions, writes each package's `CHANGELOG.md`, deletes the consumed changesets) and refreshes `pnpm-lock.yaml`.
2. **Build & pack (`build`)**: When that PR merges and bumps one or more package versions (or on `workflow_dispatch`), an isolated read-only job builds, typechecks, tests, and packs the unpublished tarballs in dependency order (`@aptos-labs/inference-verifier`, then `@aptos-labs/inference-sdk`, then `@aptos-labs/inference-proxy`) and uploads them as the `npm-pack` artifact.
3. **Staged publish (`stage-publish`)**: Gated by the `npm-publish` GitHub Environment (`permissions: { contents: read, id-token: write }`), this job downloads the pre-built tarballs and stages them on npm via `pnpm stage publish --provenance --access public` using strict OIDC trusted publishing (no `NPM_TOKEN` / `NODE_AUTH_TOKEN`).
4. **Final 2FA approval**: Approve staged releases in dependency order with 2FA from your npmjs.com account's [**Staged Packages** tab](https://docs.npmjs.com/staged-publishing/#using-npmjscom-1). To approve from the CLI inside this checkout, bypass the repo's pinned `pnpm@10.18.0` (which does not include `stage`) or run outside the checkout:

   ```bash
   pnpm_config_manage_package_manager_versions=false npx --yes pnpm@12.23.0 stage approve
   ```
5. **GitHub tags & releases (`github-releases`)**: For every attested package version live on npm (including older staged versions approved after `main` bumped again), the `github-releases` job creates the `<name>@<version>` git tag and GitHub Release from `CHANGELOG.md`, targeting the exact published commit verified from its npm SLSA v1 provenance attestation. Trigger it immediately after 2FA approval with `gh workflow run release.yml --ref main` (or let the next push to `main` reconcile it automatically).

npm authentication uses [trusted publishing](https://docs.npmjs.com/trusted-publishers) (OIDC, `id-token: write`) with provenance required (`publishConfig.provenance` is set on every package, and `--provenance` is passed to `pnpm stage publish`). Each package must be configured on npmjs.com with this repository, workflow `release.yml`, environment `npm-publish`, and Staged Publishing enabled (`npm trust list <package>` shows the current configuration). A new package has to exist on npm before it can be trusted: build first (`files` whitelists `dist`), check the tarballs, publish any dependency before its dependents, then add the trust with npm ≥ 11.15:

```bash
pnpm build
pnpm -r pack --pack-destination /tmp/pk && for f in /tmp/pk/*.tgz; do tar tzf "$f"; done
npm publish /tmp/pk/<tarball>.tgz --access public
npm trust github <package> --repo aptos-labs/aptos-inference-sdk-ts --file release.yml --env npm-publish --allow-stage-publish
```

`npm publish <tarball>` rather than `pnpm publish`: the pnpm→npm passthrough cannot complete the browser 2FA prompt, while the pnpm-built tarball already has `workspace:*` ranges resolved.

Repository settings must allow GitHub Actions to create pull requests (**Settings → Actions → General → Allow GitHub Actions to create and approve pull requests**).

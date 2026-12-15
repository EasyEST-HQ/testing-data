# Spec: Publishing from the release repository, as an OCI package

Refs: EasyEST-HQ/testing-data#15.

**Objective:**

- This repository runs CI only, and publishes nothing.
- `EasyEST-HQ/release` workflow `testing-data.yml` builds, tests, signs and publishes every version, as for every other product.
- Consumers pull the set by digest with their own `GITHUB_TOKEN`, and hold no token for this repository.

**Scope:**

- Version source and package layout.
- Repository settings S1 to S5 and package setting P1.
- `README.md` consumption rules.

**Out of scope:**

- Organisation settings, credentials, `release` settings and `testing-data.yml`, in `EasyEST-HQ/release`.
- Consumer changes, in each consumer repository.

## Contracts

Version:

- `VERSION` at the repository root holds `X.Y.Z`, starting at `0.1.0`.
- A reviewed PR changes `VERSION`; merging it is the approval of a release.
- A change to `expected/` raises the minor version at least, since it changes every consumer's results.

Package `ghcr.io/easyest-hq/testing-data`:

- One OCI artifact per version, tagged `vX.Y.Z` and pulled by digest.
- Artifact type `application/vnd.easyest.testing-data.v1`.
- One layer, `testing-data.tar.gz`, media type `application/vnd.easyest.testing-data.layer.v1.tar+gzip`.
- Layer holds `certs/`, `csrs/`, `dictionary/`, `examples/`, `expected/`, `policies/`, `names.yaml`, `README.md`, `LICENSE`, `NOTICE` and `TRADEMARKS.md`, at the pinned commit.
- Layer leaves out `scripts/`, `tests/`, `archive/`, `specs/`, `pyproject.toml` and `.github/`.
- Signed keyless by `release`, identity `https://github.com/EasyEST-HQ/release/.github/workflows/testing-data.yml@refs/heads/main`.

GitHub release:

- `vX.Y.Z` with `testing-data.tar.gz`, its `.sha256` and its `.sigstore.json` bundle, created in one call by App `easyest-testing-data-publisher`, which creates the tag; there is no draft.

Workflows:

- `ci.yml` kept, read-only; no workflow declares `contents: write`, `packages: write`, `id-token: write` or an environment.
- `ci.yml` checks that `VERSION` is `X.Y.Z` and that the layer file list above matches the tree.
- `ci.yml` ends in job `Gate`, which passes only when `Hooks` succeeded, as `EasyEST-HQ/release` C6a and C6b set.

Repository settings:

- S1. Tag ruleset on every tag, `**`: no creation, update or deletion; App `easyest-testing-data-publisher` is the only bypass.
- S2. Immutable releases on.
- S3. `main` ruleset: PR, code-owner review and required check `Gate` from GitHub Actions; CODEOWNERS covers `.github/` and `expected/`. Stale approvals dismissed, and approval of the most recent push required, so a force-pushed bot branch needs a fresh review.
- S4. No environment, no repository secret, no `pull_request_target` workflow.
- S5. Write for the owner only; agents through team `agents` Read and App `easyest-agents`, pushing `agent/*` branches in place; contributors through forks.

Package settings:

- P1. `ghcr.io/easyest-hq/testing-data`: **Write** for `release`; **Read** for `easyest-policy` and `testing-data`.

`README.md`:

- Consumers pin the package digest in a file changed only by a reviewed PR, not a commit, tag or branch.
- Pull command with `oras pull ghcr.io/easyest-hq/testing-data@sha256:<digest>` and the verification command.

## Security

- No file in this repository can publish, sign, tag or push the package.
- Consumers need no token for this repository, so none is stored in theirs.
- Content stays synthetic, with no private key or secret, as today; the package makes it no more public.

## Edge cases

- `VERSION` already released stops `testing-data.yml` in `resolve`.
- File added at the root outside the layer list fails `ci.yml` until the list or the file changes.
- Consumers still on the submodule keep working until they move; the repository stays readable to the owner.

## Tests

- T1. No workflow declares a write permission or an environment.
- T2. `ci.yml` fails on a malformed `VERSION` and on a root entry outside the layer list.
- T2a. `Gate` is green when `Hooks` passes and red when it fails or is cancelled.
- T3. Tag push to `v*` outside the App is refused.
- T4. Package pulled by digest with a consumer's `GITHUB_TOKEN` matches the tree at the release commit.
- T5. `cosign verify` of the package passes with the `release` identity and fails with any other.
- `pre-commit run --all-files` passes.

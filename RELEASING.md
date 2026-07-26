# Releasing kube-claw

Releases are cut with `scripts/release.sh`. You don't hand-edit versions, create
tags, or touch the registry — the script does the git-side ritual and the
`build-push` GitHub Actions workflow does everything after the tag.

## TL;DR

```sh
./scripts/release.sh prepare 0.6.1   # bumps the chart, opens a PR
#   → review + merge the PR
./scripts/release.sh tag 0.6.1       # tags the merged commit → publishes
```

That's it. The version is plain semver (`X.Y.Z`, no leading `v`); the tag is `vX.Y.Z`.

## What each step does

**`prepare X.Y.Z`** — validates you're on a clean, up-to-date `main`; that `X.Y.Z`
is valid semver and strictly greater than the latest `v*` tag; and that the tag
doesn't already exist. Then it branches, bumps `charts/claw/Chart.yaml`
(`version` + `appVersion`), `helm lint`s, commits, pushes, and opens the release
PR. `main` is PR-protected, so the bump goes through review like any change.

**`tag X.Y.Z`** — run after the PR merges. Re-checks that merged `main` actually
carries chart version `X.Y.Z` (so you can't tag the wrong commit), prompts for
release notes, creates the **annotated** tag `vX.Y.Z` with those notes, and
pushes it.

## What the tag push triggers (automatic)

`.github/workflows/build-push.yml` fires on `v*` tags and:

1. builds + pushes all images to `docker.io/bitwavecode/kube-claw-*`, stamping
   `VERSION=vX.Y.Z` into the binaries (self-update semver comparison);
2. resolves them to **digests** and renders `manifest-stable.json`
   (digest-pinned — an approved upgrade runs byte-for-byte what was approved);
3. signs the manifest if `MANIFEST_SIGNING_KEY` is configured;
4. packages + pushes the Helm chart as an OCI artifact
   (`oci://registry-1.docker.io/bitwavecode/claw`, version `X.Y.Z`);
5. creates the GitHub release and attaches the manifest, signature, and chart
   `.tgz`.

Watch it:

```sh
gh run watch "$(gh run list --workflow=build-push.yml --limit 1 --json databaseId --jq '.[0].databaseId')"
```

## Why two phases (and not one command)

The release tag must point at the commit that bumped the chart version, and
`main` requires PRs — so a merge (with its own CI) necessarily sits between the
bump and the tag. Modeling it as `prepare` → merge → `tag` keeps the tag honest:
the `tag` step re-verifies the chart version before tagging, so a mismatched or
stale checkout can't produce a bad release.

## The version is the source of truth in two places

- the git tag `vX.Y.Z` — stamped into binaries; its **message** is the release
  notes shown in the Slack upgrade prompt and the management-channel announcement.
- `charts/claw/Chart.yaml` `version` + `appVersion` — must equal `X.Y.Z`.

`prepare` sets the chart; `tag` refuses to run unless the merged chart matches.
Keep them in step by always going through the script.

## Optional: per-release flags

A `release/flags.json` committed at the tagged commit can set
`requiresHelmUpgrade`, `containsMigration`, `minSupervisorVersion`, or a `notes`
override (a `notes` key there wins over the tag message). Absent file = no flags.

## Prerequisites

- `gh` authenticated with push rights to the repo (`gh auth status`).
- `helm` on PATH (for the lint check in `prepare`; optional but recommended).
- Repo secrets `DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN` (org push), and optionally
  `MANIFEST_SIGNING_KEY` (ed25519 PEM) for signed manifests.

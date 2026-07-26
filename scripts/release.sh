#!/usr/bin/env bash
# Cut a kube-claw release. Two phases, because main is PR-protected and the
# release tag must point at the merged chart-version bump:
#
#   ./scripts/release.sh prepare X.Y.Z   # bump Chart.yaml on a branch, open the PR
#   (review + merge the PR)
#   ./scripts/release.sh tag X.Y.Z       # tag the merged bump commit → publishes
#
# The tag push triggers .github/workflows/build-push.yml, which builds+pushes the
# images, renders+signs manifest-stable.json, packages+pushes the Helm chart, and
# creates the GitHub release. This script only does the git-side ritual a human
# drives; everything after the tag is CI.
#
# The version is the source of truth in TWO places that must agree:
#   - the annotated git tag  vX.Y.Z   (stamped into binaries via ldflags; the tag
#     MESSAGE becomes the release notes shown in the Slack upgrade prompt)
#   - charts/claw/Chart.yaml version + appVersion  (X.Y.Z)
# `prepare` sets the chart; `tag` re-verifies it before tagging.
set -euo pipefail

CHART=charts/claw/Chart.yaml
REMOTE=origin
MAIN=main

die() { echo "error: $*" >&2; exit 1; }
info() { echo "  $*" >&2; }

usage() {
  cat >&2 <<EOF
usage: $0 prepare X.Y.Z    bump the chart on a branch and open the release PR
       $0 tag X.Y.Z        after the PR merges, tag the bump commit (publishes)

X.Y.Z is plain semver (no leading v); the tag is vX.Y.Z.
EOF
  exit 2
}

# --- shared validation -------------------------------------------------------

# semver x.y.z, digits only (no pre-release/build metadata — releases are simple).
valid_semver() { [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; }

# latest_tag prints the highest vX.Y.Z tag (empty if none).
latest_tag() { git tag --list 'v*' --sort=-v:refname | head -n1; }

# greater_than: is X.Y.Z strictly greater than the current latest tag? Uses
# sort -V; equal or lower fails.
version_is_new() {
  local v="$1" last; last="$(latest_tag)"
  [[ -z "$last" ]] && return 0                 # no releases yet → anything goes
  [[ "v$v" == "$last" ]] && return 1            # exact match → not new
  # highest of {last, v$v} must be v$v, and they must differ
  [[ "$(printf '%s\nv%s\n' "$last" "$v" | sort -V | tail -n1)" == "v$v" ]]
}

chart_version() { sed -n 's/^version: *//p' "$CHART" | head -n1; }

require_clean_main_uptodate() {
  [[ "$(git rev-parse --abbrev-ref HEAD)" == "$MAIN" ]] || die "not on $MAIN (on $(git rev-parse --abbrev-ref HEAD)); switch first"
  git diff --quiet && git diff --cached --quiet || die "working tree is dirty; commit or stash first"
  git fetch --quiet "$REMOTE" "$MAIN" || die "git fetch failed"
  [[ "$(git rev-parse HEAD)" == "$(git rev-parse "$REMOTE/$MAIN")" ]] || die "$MAIN is not in sync with $REMOTE/$MAIN; pull/reset first"
}

check_version_arg() {
  local v="$1"
  [[ -n "$v" ]] || usage
  valid_semver "$v" || die "'$v' is not X.Y.Z semver"
  version_is_new "$v" || die "'$v' is not greater than the latest tag ($(latest_tag))"
  git rev-parse -q --verify "refs/tags/v$v" >/dev/null && die "tag v$v already exists"
  command -v gh >/dev/null || die "gh CLI not found (needed to open/verify the release)"
  gh auth status >/dev/null 2>&1 || die "gh is not authenticated (run: gh auth login)"
}

# --- prepare: bump chart, open PR --------------------------------------------

do_prepare() {
  local v="$1"
  require_clean_main_uptodate
  check_version_arg "$v"

  local branch="release/$v" last; last="$(latest_tag)"
  info "on $MAIN, clean, up to date with $REMOTE/$MAIN"
  info "$v > latest tag ${last:-none}"
  git rev-parse -q --verify "$branch" >/dev/null && die "branch $branch already exists; delete it or pick another version"

  git checkout -q -b "$branch"
  # Bump version + appVersion (both, so the committed chart matches the tag).
  sed -i.bak -E "s/^version: .*/version: $v/; s/^appVersion: .*/appVersion: \"$v\"/" "$CHART"
  rm -f "$CHART.bak"
  info "bumped $CHART → $v"

  command -v helm >/dev/null && { helm lint charts/claw >/dev/null || die "helm lint failed after bump"; info "helm lint ok"; }

  git add "$CHART"
  git commit -q -m "chart $v"
  git push -q -u "$REMOTE" "$branch"
  gh pr create --base "$MAIN" --head "$branch" \
    --title "chart $v" \
    --body "Release version bump to \`$v\`. Merge, then run \`./scripts/release.sh tag $v\` to publish.

🤖 Generated with [Claude Code](https://claude.com/claude-code)"
  git checkout -q "$MAIN"
  echo >&2
  info "PR opened. After it merges, run:  ./scripts/release.sh tag $v"
}

# --- tag: tag the merged bump commit, publish --------------------------------

do_tag() {
  local v="$1"
  require_clean_main_uptodate
  check_version_arg "$v"

  # The merged main MUST carry the bumped chart, or we'd tag the wrong commit.
  local cv; cv="$(chart_version)"
  [[ "$cv" == "$v" ]] || die "$CHART on $MAIN is '$cv', not '$v' — did the 'prepare' PR merge? Run prepare first, or merge it."

  echo >&2
  info "tagging v$v at $(git rev-parse --short HEAD) on $MAIN"
  echo "Enter the release notes (one or two lines — they show in the Slack upgrade prompt)." >&2
  echo "End with Ctrl-D:" >&2
  local notes; notes="$(cat)"
  [[ -n "$notes" ]] || die "release notes must not be empty (they become the manifest notes)"

  git tag -a "v$v" -m "$notes"
  git push -q "$REMOTE" "v$v"
  echo >&2
  info "pushed tag v$v — GitHub Actions (build-push) is now building images + publishing the release."
  info "watch:  gh run watch \$(gh run list --workflow=build-push.yml --limit 1 --json databaseId --jq '.[0].databaseId')"
}

# --- dispatch ----------------------------------------------------------------

[[ $# -eq 2 ]] || usage
case "$1" in
  prepare) do_prepare "$2" ;;
  tag)     do_tag "$2" ;;
  *)       usage ;;
esac

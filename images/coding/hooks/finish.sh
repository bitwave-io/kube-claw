#!/usr/bin/env bash
# Stop hook (Claude Code) for the kube-claw coding image.
#
# The pod's workspace is ephemeral: when the session scales to zero, anything
# that was not pushed is gone. So before the agent ends a turn, look for work it
# would lose — uncommitted changes, or commits that exist on no remote — and
# send it back once to push them (or to say why not).
#
# One reminder only: when stop_hook_active is set the agent is already answering
# this hook, and it is let through. Review-only runs with a clean tree never
# trigger it.
#
# The reply the agent had just written is not lost: blocking leaves a marker in
# $CLAW_INBOX_DIR, and claw-runner posts that reply together with whatever the
# agent adds after this reminder (or alone, if it answers NOTHING_TO_SAVE).
set -uo pipefail

input="$(cat)"
[ "$(printf '%s' "$input" | jq -r '.stop_hook_active // false')" = true ] && exit 0

roots="${CLAW_WORKSPACE:-${HOME:-/workspace}}"
hook_cwd="$(printf '%s' "$input" | jq -r '.cwd // empty')"
[ -n "$hook_cwd" ] && roots="$roots
$hook_cwd"

report=""
seen=""
while IFS= read -r gitdir; do
  [ -n "$gitdir" ] || continue
  repo="$(dirname "$gitdir")"
  case "$seen" in *"|$repo|"*) continue ;; esac
  seen="$seen|$repo|"
  git -C "$repo" rev-parse --is-inside-work-tree >/dev/null 2>&1 || continue

  dirty="$(git -C "$repo" status --porcelain 2>/dev/null | head -n 10)"
  # Commits reachable from a local branch but from no remote-tracking ref.
  unpushed="$(git -C "$repo" log --branches --not --remotes --oneline 2>/dev/null | head -n 10)"
  [ -n "$dirty" ] || [ -n "$unpushed" ] || continue

  branch="$(git -C "$repo" symbolic-ref --short -q HEAD 2>/dev/null || echo 'detached HEAD')"
  report="$report
$repo (on $branch)"
  [ -n "$dirty" ] && report="$report
  uncommitted changes:
$(printf '%s\n' "$dirty" | sed 's/^/    /')"
  [ -n "$unpushed" ] && report="$report
  commits not on any remote:
$(printf '%s\n' "$unpushed" | sed 's/^/    /')"
done <<EOF_ROOTS
$(printf '%s\n' "$roots" | while IFS= read -r root; do
  [ -d "$root" ] && find "$root" -maxdepth 4 -name .git -not -path '*/node_modules/*' -not -path '*/.claude/*' 2>/dev/null
done)
EOF_ROOTS

[ -n "$report" ] || exit 0

inbox="${CLAW_INBOX_DIR:-}"
[ -n "$inbox" ] && [ -d "$inbox" ] && : >"$inbox/.stop-blocked"

jq -n --arg r "[kube-claw] Before you finish: this workspace is ephemeral — it is deleted when the session ends, and nothing here is saved except what you push. Unsaved work:
$report

The reply you just wrote is kept and will be posted; whatever you write next is appended to it, so do not repeat it.
- If this is work you were asked to do: commit it, push it to a work branch (never a protected branch), then reply with only the branch name and any merge/pull request link.
- If none of it should be kept (build artefacts, experiments, a review nobody asked you to change code for): reply with exactly NOTHING_TO_SAVE and nothing else." \
  '{decision: "block", reason: $r}'

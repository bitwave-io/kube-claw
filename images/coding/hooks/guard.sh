#!/usr/bin/env bash
# PreToolUse hook (Claude Code) for the kube-claw coding image.
#
# Two jobs, both about what the agent may do now that it can commit and push:
#
#   1. Keep credentials out of the model's context. git/glab/gh/acli pick their
#      tokens up from the secrets dir by themselves; nothing the model runs
#      needs to read a token, so reads of that dir (and the commands that print
#      a stored token) are denied.
#   2. Keep pushes on a work branch. No force-push, no branch deletion, no push
#      to a protected branch (CLAW_PROTECTED_BRANCHES; default below).
#
# This is a guardrail, not a security boundary: it reads the command as text, so
# a sufficiently indirect command gets past it. The boundary is the token's own
# scope plus branch protection on the code host — set both.
#
# Contract: JSON on stdin; exit 2 with the reason on stderr = deny (the model
# sees the reason and adjusts); exit 0 = no opinion.
set -uo pipefail

input="$(cat)"
tool="$(printf '%s' "$input" | jq -r '.tool_name // empty')"
hook_cwd="$(printf '%s' "$input" | jq -r '.cwd // empty')"
secrets_dir="${CLAW_SECRETS_DIR:-/var/run/claw/secrets}"

deny() {
  printf 'Blocked by the kube-claw coding guard: %s\n' "$1" >&2
  exit 2
}

# ---- file tools: never read or write credential files ------------------------
if [ "$tool" != Bash ]; then
  path="$(printf '%s' "$input" | jq -r '.tool_input | (.file_path // .path // .notebook_path // empty)')"
  case "$path" in
    "$secrets_dir" | "$secrets_dir"/*)
      deny "credential files are off limits. git, glab, gh and acli use them automatically; run 'claw-auth-status' to see which are installed."
      ;;
  esac
  exit 0
fi

cmd="$(printf '%s' "$input" | jq -r '.tool_input.command // empty')"
[ -n "$cmd" ] || exit 0

# ---- 1. credentials ----------------------------------------------------------
case "$cmd" in
  *"$secrets_dir"* | *CLAW_SECRETS_DIR* | *_TOKEN_FILE* | *.config/acli*)
    deny "credential files are off limits. git, glab, gh and acli use them automatically; run 'claw-auth-status' to see which are installed."
    ;;
  *claw-cred* | *claw-git-credential* | *"credential fill"* | *GIT_TRACE_REDACT* | *GIT_ASKPASS*)
    deny "that would print a stored access token. Use git/glab/gh/acli normally — they authenticate on their own."
    ;;
esac

# ---- 2. git push rules -------------------------------------------------------
# Globs (space or comma separated); "none" disables branch protection.
protected="${CLAW_PROTECTED_BRANCHES-main master trunk develop production release/*}"
protected="${protected//,/ }"

is_protected() {
  local branch="${1#refs/heads/}" pat
  [ -n "$branch" ] || return 1
  [ "$protected" = none ] && return 1
  set -f
  for pat in $protected; do
    # shellcheck disable=SC2254 # pat is a glob on purpose
    case "$branch" in $pat) set +f; return 0 ;; esac
  done
  set +f
  return 1
}

# current_branch <dir> — the checked-out branch there, or nothing.
current_branch() { git -C "$1" symbolic-ref --short -q HEAD 2>/dev/null; }

resolve_dir() { # <base> <maybe-relative>
  case "$2" in
    /*) printf '%s' "$2" ;;
    "~"*) printf '%s' "${HOME:-/workspace}${2#\~}" ;;
    *) printf '%s' "$1/$2" ;;
  esac
}

check_push() { # <dir> <push args…>
  local dir="$1" arg dst positional=0 refspecs=0
  shift
  for arg in "$@"; do
    case "$arg" in
      # Allowed: refuses to overwrite work it has not seen. The destination is
      # still checked against the protected list below.
      --force-with-lease* | --force-if-includes) ;;
      --force | --mirror | --delete | --all | --prune)
        deny "'git push $arg' is not allowed. Push the one branch you worked on (use --force-with-lease if you rebased your own branch)."
        ;;
      --*) ;;
      -*)
        case "$arg" in
          *f* | *d*) deny "'git push $arg' is not allowed (force/delete). Use --force-with-lease on your own branch if you rebased it." ;;
        esac
        ;;
      *)
        positional=$((positional + 1))
        [ "$positional" -gt 1 ] || continue # first positional is the remote
        refspecs=$((refspecs + 1))
        case "$arg" in
          +*) deny "'+' refspecs force-push. Use --force-with-lease on your own branch instead." ;;
          :*) deny "deleting a remote branch is not allowed." ;;
        esac
        dst="${arg##*:}"
        case "$dst" in HEAD | @) dst="$(current_branch "$dir")" ;; esac
        if is_protected "$dst"; then
          deny "'${dst#refs/heads/}' is a protected branch. Push a work branch (git switch -c <name>; git push -u origin <name>) and open a merge/pull request."
        fi
        ;;
    esac
  done
  if [ "$refspecs" -eq 0 ]; then
    dst="$(current_branch "$dir")"
    if is_protected "$dst"; then
      deny "you are on '$dst', a protected branch. Move your commits to a work branch (git switch -c <name>), push that, and open a merge/pull request."
    fi
  fi
}

# Walk the command one simple command at a time, following `cd` so a push in
# `cd repo && git push` is judged against the right checkout.
dir="${hook_cwd:-$PWD}"
segments="$(printf '%s\n' "$cmd" | sed -E -e 's/(&&|\|\||;|\|)/\n/g')"
while IFS= read -r seg; do
  # Drop quotes, subshell/group punctuation and leading env assignments.
  seg="$(printf '%s' "$seg" | tr -d "\"'" | sed -E -e 's/^[[:space:](){]+//' -e 's/[[:space:])}]+$//')"
  set -f
  # shellcheck disable=SC2086 # word-splitting the command is the point
  set -- $seg
  set +f
  while [ $# -gt 0 ]; do
    case "$1" in
      *=* | sudo | command | exec | time | nohup | env) shift ;;
      *) break ;;
    esac
  done
  [ $# -gt 0 ] || continue
  case "$1" in
    cd)
      [ $# -ge 2 ] && dir="$(resolve_dir "$dir" "$2")"
      continue
      ;;
    git | */git) shift ;;
    *) continue ;;
  esac
  gitdir="$dir"
  while [ $# -gt 0 ]; do # git's own global options
    case "$1" in
      -C)
        [ $# -ge 2 ] && gitdir="$(resolve_dir "$gitdir" "$2")"
        shift
        [ $# -gt 0 ] && shift
        ;;
      -c | --git-dir | --work-tree | --namespace)
        shift
        [ $# -gt 0 ] && shift
        ;;
      -*) shift ;;
      *) break ;;
    esac
  done
  [ "${1:-}" = push ] || continue
  shift
  check_push "$gitdir" "$@"
done <<EOF_SEGMENTS
$segments
EOF_SEGMENTS

exit 0

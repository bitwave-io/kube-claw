# Shared by the glab/gh/acli wrappers (sourced, not executed).
#
# The wrappers exist so a CLI gets its token in ITS OWN process environment at
# exec time, read from the materialized secret file — the token is never in the
# agent's shell environment, so `env` shows nothing and no command the model
# writes carries it.

CLAW_BIN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

claw_cred() { "$CLAW_BIN_DIR/claw-cred" "$@" 2>/dev/null; }

# host_of <git-url> — the lowercase host[:port] of an https/ssh/scp-style remote.
host_of() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed -E \
    -e 's#^[a-z][a-z0-9+.-]*://##' \
    -e 's#^[^@/]*@##' \
    -e 's#[/:].*$##'
}

# remote_hosts — the host of every remote of the repository we are in (one per
# line; nothing outside a repository). Local-path remotes have no host.
remote_hosts() {
  local url
  git rev-parse --is-inside-work-tree >/dev/null 2>&1 || return 0
  while IFS= read -r url; do
    case "$url" in '' | /* | ./* | ../* | file:*) continue ;; esac
    host_of "$url"
    echo
  done < <(git config --get-regexp '^remote\..*\.url$' 2>/dev/null | cut -d' ' -f2-)
}

# arg_hosts [args…] — every host a command line names outright (one per line):
# a URL argument, bare or as --flag=URL, and the value of --hostname.
arg_hosts() {
  local a want_host=""
  for a in "$@"; do
    if [ -n "$want_host" ]; then
      want_host=""
      host_of "$a"
      echo
      continue
    fi
    case "$a" in
      --hostname) want_host=1 && continue ;;
      --hostname=*) host_of "${a#*=}" && echo && continue ;;
      -*=*) a="${a#*=}" ;; # --repo=https://… : look at the value
    esac
    case "$a" in
      http://* | https://* | ssh://* | git@*) host_of "$a" && echo ;;
    esac
  done
}

# gh_repo_hosts [args…] — gh also takes a repository as [HOST/]OWNER/REPO: in
# -R/--repo, in $GH_REPO, and as the argument of `gh repo <verb>`. Print the HOST
# of each three-part one. (Not for glab, where a/b/c is a nested group path, and
# not for other gh arguments: `gh api repos/o/r` is an endpoint, not a host.)
gh_repo_hosts() {
  local a want_repo="" in_repo_cmd=""
  [ "${1:-}" = repo ] && in_repo_cmd=1
  set -- "$@" --repo="${GH_REPO:-}"
  for a in "$@"; do
    if [ -n "$want_repo" ]; then
      want_repo=""
    else
      case "$a" in
        -R | --repo) want_repo=1 && continue ;;
        -R=* | --repo=*) a="${a#*=}" ;;
        -R?*) a="${a#-R}" ;;
        -*) continue ;;
        *) [ -n "$in_repo_cmd" ] || continue ;;
      esac
    fi
    case "$a" in
      *://* | git@* | /* | .* | '~'*) ;; # URLs are arg_hosts' job; paths are not repos
      */*/*) host_of "$a" && echo ;;
    esac
  done
}

# foreign_host <expected-host> [candidate-hosts on stdin] — print the first
# candidate that is NOT the expected host; empty when all of them are ours.
#
# glab and gh pick their API host from the repository they are run in, or from
# a flag, a URL or an environment variable, and send the token there. Without
# this check, running one inside a clone of some other host — or with
# `--hostname elsewhere` — would hand that host our token.
foreign_host() {
  local expected="${1%%:*}" h # compare hostnames; host_of drops ports too
  while IFS= read -r h; do
    if [ -n "$h" ] && [ "$h" != "$expected" ]; then
      printf '%s' "$h"
      return 0
    fi
  done
  return 0
}

# refuse_token_print <cli> <args…> — exit if the invocation would print the
# stored token to stdout (and so into the model's context).
refuse_token_print() {
  local cli="$1" joined
  shift
  joined=" $* "
  case "$joined" in
    *" auth token "* | *" --show-token "* | *" auth status -t "* | *" config get token "*)
      echo "claw: '$cli' commands that print the access token are blocked in this image." >&2
      exit 1
      ;;
  esac
}

# refuse_approve <cli> <args…> — exit if the invocation would approve a merge
# or pull request. The agent opens them and reviews them; a human approves.
#
# It lives in the wrapper, not the PreToolUse hook, because the wrapper sees the
# real argv however the shell command was put together, and it is the only place
# the token is attached. It is still a guardrail (a request body read from a
# file or stdin is not inspected): the boundary is an approval rule on the code
# host that does not count this account.
refuse_approve() {
  local cli="$1" a first="" api="" graphql="" hit=""
  shift
  for a in "$@"; do
    case "$a" in -*) continue ;; esac
    first="$a"
    break
  done
  case "$cli:$first" in
    glab:mr | glab:merge-request | glab:mergerequest)
      # `glab mr approve`, wherever the flags sit.
      for a in "$@"; do [ "$a" = approve ] && hit=1; done
      ;;
    gh:pr)
      # `gh pr review --approve` / `-a`, alone or leading a short-flag cluster.
      # Only for `review`: elsewhere -a is an assignee (`gh pr create -a @me`).
      local review=""
      for a in "$@"; do [ "$a" = review ] && review=1; done
      for a in "$@"; do
        [ -n "$review" ] || break
        case "$a" in --approve | --approve=* | -a* | -[cr]a* | -[cr][cr]a*) hit=1 ;; esac
      done
      ;;
    glab:api | gh:api) api=1 ;;
  esac
  if [ -n "$api" ]; then
    for a in "$@"; do [ "$a" = graphql ] && graphql=1; done
    for a in "$@"; do
      case "$cli" in
        glab)
          # POST …/merge_requests/:iid/approve (reads use …/approvals).
          case "$a" in */approve | */approve\?*) hit=1 ;; esac
          if [ -n "$graphql" ]; then
            case "$(printf '%s' "$a" | tr '[:upper:]' '[:lower:]')" in *mutation*approv*) hit=1 ;; esac
          fi
          ;;
        gh)
          # A review with event APPROVE, over REST or GraphQL. Not APPROVED:
          # that is the state a read filters on.
          printf '%s' "$a" | grep -q -E 'APPROVE($|[^D])' && hit=1
          ;;
      esac
    done
  fi
  if [ -n "$hit" ]; then
    echo "claw: approving a merge/pull request is blocked in this image. Report your findings instead; a person approves." >&2
    exit 1
  fi
}

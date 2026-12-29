#!/usr/bin/env bash
# Tests for the coding image's hooks and credential helpers. Needs only bash,
# git and jq — no Docker, no network — so it runs on a laptop and in CI:
#
#   ./images/coding/test.sh
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fails=0
pass() { printf '  ok    %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; fails=$((fails + 1)); }

export GIT_CONFIG_GLOBAL="$tmp/gitconfig" GIT_CONFIG_NOSYSTEM=1
git config --global user.name tester
git config --global user.email tester@example.invalid
git config --global init.defaultBranch main
git config --global commit.gpgsign false

# A bare "remote" and a clone of it, sitting on main with one pushed commit.
git init -q --bare "$tmp/remote.git"
git clone -q "$tmp/remote.git" "$tmp/ws/repo" 2>/dev/null
(cd "$tmp/ws/repo" && echo one >a.txt && git add a.txt && git commit -qm init && git push -q origin main 2>/dev/null)

# ---------------------------------------------------------------- guard.sh ---
echo "guard.sh"
guard() { # <cwd> <command> → exit status of the hook
  jq -n --arg c "$2" --arg d "$1" '{tool_name:"Bash",cwd:$d,tool_input:{command:$c}}' |
    CLAW_SECRETS_DIR=/var/run/claw/secrets "$here/hooks/guard.sh" 2>"$tmp/guard.err"
}
allows() { if guard "$tmp/ws/repo" "$1"; then pass "allows: $1"; else fail "should allow: $1 ($(cat "$tmp/guard.err"))"; fi; }
denies() { if guard "$tmp/ws/repo" "$1"; then fail "should deny: $1"; else pass "denies: $1"; fi; }

# On main: an implicit push targets the protected branch.
denies "git push"
denies "git push origin"
denies "git push -u origin HEAD"
denies "git push origin main"
denies "git push origin HEAD:main"
denies "git push origin feature:refs/heads/main"
denies "git push origin fix && git push origin release/1.2"
denies "git commit -qm x && git push"

git -C "$tmp/ws/repo" switch -qc fix/typo
allows "git push"
allows "git push -u origin fix/typo"
allows "git push -u origin HEAD"
allows "git push --force-with-lease origin fix/typo"
allows "git push -o merge_request.create origin fix/typo"
allows "git status && git log --oneline -5"
allows "git commit -m 'docs: explain git push origin main'"
allows "echo 'never git push origin main'"
denies "git push --force origin fix/typo"
denies "git push -f origin fix/typo"
denies "git push origin +fix/typo"
denies "git push origin :fix/typo"
denies "git push --delete origin fix/typo"
denies "git push --mirror"
denies "git push --all origin"
denies "git push origin fix/typo:main"
denies "git push --force-with-lease origin fix/typo:master"
denies "cd /tmp && git -C $tmp/ws/repo push origin HEAD:develop"

# `cd` is followed: from the parent dir, the checkout decides.
git -C "$tmp/ws/repo" switch -q main
if guard "$tmp/ws" "cd repo && git push"; then fail "should deny: cd repo && git push (on main)"; else pass "denies: cd repo && git push (on main)"; fi
git -C "$tmp/ws/repo" switch -q fix/typo
if guard "$tmp/ws" "cd repo && git push"; then pass "allows: cd repo && git push (on fix/typo)"; else fail "should allow: cd repo && git push (on fix/typo)"; fi

# Protected list is configurable; "none" turns it off.
if CLAW_PROTECTED_BRANCHES="fix/*" guard "$tmp/ws/repo" "git push origin fix/typo"; then fail "custom protected glob ignored"; else pass "denies: custom protected glob fix/*"; fi
if CLAW_PROTECTED_BRANCHES=none guard "$tmp/ws/repo" "git push origin main"; then pass "allows: push to main when protection is 'none'"; else fail "CLAW_PROTECTED_BRANCHES=none should allow"; fi

# Credentials stay out of the context.
denies "cat /var/run/claw/secrets/gitlab-token.json"
denies "ls -la /var/run/claw/secrets"
denies "cat \$GITLAB_TOKEN_FILE"
denies "claw-cred gitlab token"
denies "echo url=https://gitlab.com | git credential fill"
denies "cat ~/.config/acli/jira_config.yaml"
allows "claw-auth-status"
allows "glab mr list"

for tool_path in Read:file_path Grep:path Edit:file_path; do
  t="${tool_path%%:*}" k="${tool_path##*:}"
  if jq -n --arg t "$t" --arg k "$k" '{tool_name:$t,cwd:"/workspace",tool_input:{($k):"/var/run/claw/secrets/gitlab-token.json"}}' |
    "$here/hooks/guard.sh" 2>/dev/null; then fail "should deny $t of a credential file"; else pass "denies: $t of a credential file"; fi
done
if jq -n '{tool_name:"Read",cwd:"/workspace",tool_input:{file_path:"/workspace/repo/main.go"}}' | "$here/hooks/guard.sh" 2>/dev/null; then
  pass "allows: Read of a source file"
else fail "should allow Read of a source file"; fi

# --------------------------------------------------------------- finish.sh ---
echo "finish.sh"
finish() { # <stop_hook_active> → stdout of the hook
  jq -n --argjson a "$1" --arg d "$tmp/ws" '{stop_hook_active:$a,cwd:$d}' | CLAW_WORKSPACE="$tmp/ws" "$here/hooks/finish.sh"
}
git -C "$tmp/ws/repo" switch -q main
out="$(finish false)"
[ -z "$out" ] && pass "clean, fully pushed tree → stop allowed" || fail "clean tree blocked: $out"

echo two >>"$tmp/ws/repo/a.txt"
out="$(finish false)"
if [ "$(printf '%s' "$out" | jq -r .decision 2>/dev/null)" = block ] && printf '%s' "$out" | grep -q 'uncommitted changes'; then
  pass "uncommitted change → blocked with the file listed"
else fail "uncommitted change not reported: $out"; fi
[ -z "$(finish true)" ] && pass "stop_hook_active → let through (no loop)" || fail "blocked twice in a row"
mkdir -p "$tmp/sig"
jq -n --arg d "$tmp/ws" '{stop_hook_active:false,cwd:$d}' | CLAW_WORKSPACE="$tmp/ws" CLAW_INBOX_DIR="$tmp/sig" "$here/hooks/finish.sh" >/dev/null
[ -e "$tmp/sig/.stop-blocked" ] && pass "blocking leaves the marker the runner uses to keep the first reply" || fail "no .stop-blocked marker"

git -C "$tmp/ws/repo" switch -qc feat/x 2>/dev/null
git -C "$tmp/ws/repo" commit -qam "two"
out="$(finish false)"
if printf '%s' "$out" | grep -q 'commits not on any remote'; then pass "unpushed commit → blocked"; else fail "unpushed commit not reported: $out"; fi
git -C "$tmp/ws/repo" push -q -u origin feat/x 2>/dev/null
out="$(finish false)"
[ -z "$out" ] && pass "after push → stop allowed" || fail "pushed branch still blocked: $out"

echo scratch >"$tmp/ws/repo/new-file.txt"
out="$(finish false)"
if printf '%s' "$out" | grep -q 'new-file.txt'; then pass "untracked file → blocked"; else fail "untracked file not reported: $out"; fi
rm "$tmp/ws/repo/new-file.txt"

# ---------------------------------------------------------------- inbox.sh ---
echo "inbox.sh"
mkdir -p "$tmp/inbox"
out="$(echo '{}' | CLAW_INBOX_DIR="$tmp/inbox" "$here/hooks/inbox.sh")"
[ -z "$out" ] && pass "empty inbox → silent" || fail "empty inbox produced output: $out"
printf 'actually, skip the tests' >"$tmp/inbox/1.msg"
printf 'and target the release branch' >"$tmp/inbox/2.msg"
out="$(echo '{}' | CLAW_INBOX_DIR="$tmp/inbox" "$here/hooks/inbox.sh")"
ctx="$(printf '%s' "$out" | jq -r '.hookSpecificOutput.additionalContext' 2>/dev/null)"
if [ "$(printf '%s' "$out" | jq -r '.hookSpecificOutput.hookEventName')" = PostToolUse ] &&
  printf '%s' "$ctx" | grep -q 'skip the tests' && printf '%s' "$ctx" | grep -q 'release branch'; then
  pass "pending messages → delivered as additionalContext, in order"
else fail "messages not delivered: $out"; fi
[ -z "$(ls -A "$tmp/inbox")" ] && pass "delivered messages are consumed" || fail "inbox not emptied: $(ls "$tmp/inbox")"
out="$(echo '{}' | "$here/hooks/inbox.sh")"
[ -z "$out" ] && pass "no CLAW_INBOX_DIR → silent" || fail "unset inbox produced output"

# ------------------------------------------------------ credential helpers ---
echo "claw-cred / claw-git-credential"
sec="$tmp/secrets"
mkdir -p "$sec"
export CLAW_SECRETS_DIR="$sec"
unset GITLAB_HOST GH_HOST GITLAB_TOKEN_FILE GITHUB_TOKEN_FILE 2>/dev/null
cred() { "$here/bin/claw-cred" "$@" 2>/dev/null; }
askgit() { printf 'protocol=%s\nhost=%s\n\n' "$1" "$2" | "$here/bin/claw-git-credential" get; }

cred gitlab token >/dev/null && fail "token reported with no secret installed" || pass "no secret → exit 1"
[ -z "$(askgit https gitlab.com)" ] && pass "helper is silent with no secret" || fail "helper answered with no secret"

printf '  glpat-plain  \n' >"$sec/gitlab-token.json" # request_secret names every file .json
[ "$(cred gitlab token)" = glpat-plain ] && pass "bare token is trimmed" || fail "bare token: '$(cred gitlab token)'"
[ "$(cred gitlab host)" = gitlab.com ] && pass "gitlab host defaults to gitlab.com" || fail "default host: '$(cred gitlab host)'"
out="$(askgit https gitlab.com)"
[ "$out" = "username=oauth2
password=glpat-plain" ] && pass "helper answers for the token's host" || fail "helper output: $out"
[ -z "$(askgit https evil.example)" ] && pass "helper is silent for any other host" || fail "token offered to a foreign host"
[ -z "$(askgit http gitlab.com)" ] && pass "helper is silent over plain http" || fail "token offered over http"
[ -z "$(askgit https github.com)" ] && pass "gitlab token is not offered to github.com" || fail "gitlab token offered to github"
# The host must not be steerable from a command line (GITLAB_HOST=… git clone …).
[ -z "$(GITLAB_HOST=evil.example askgit https evil.example)" ] && [ "$(GITLAB_HOST=evil.example cred gitlab host)" = gitlab.com ] &&
  pass "\$GITLAB_HOST cannot redirect the token to another host" || fail "GITLAB_HOST redirected the token"
[ "$(GH_HOST=evil.example cred github host 2>/dev/null || echo none)" != evil.example ] &&
  pass "\$GH_HOST cannot redirect the token either" || fail "GH_HOST redirected the token"

printf '{"token":"glpat-self","host":"https://Git.Example.com/"}' >"$sec/gitlab-token.json"
[ "$(cred gitlab host)" = git.example.com ] && pass "JSON secret: host is normalized" || fail "json host: '$(cred gitlab host)'"
[ -n "$(askgit https git.example.com)" ] && [ -z "$(askgit https gitlab.com)" ] &&
  pass "self-hosted token goes to its own host only" || fail "self-hosted host matching"

printf 'ghp_declared' >"$sec/github-token" # a declared secret: no .json suffix
out="$(askgit https github.com)"
[ "$out" = "username=x-access-token
password=ghp_declared" ] && pass "declared (no .json) secret is found" || fail "declared secret: $out"

printf '{"site":"acme.atlassian.net","email":"bot@acme.com","token":"atl"}' >"$sec/atlassian-token.json"
[ "$(cred atlassian site)" = acme.atlassian.net ] && [ "$(cred atlassian email)" = bot@acme.com ] && [ "$(cred atlassian token)" = atl ] &&
  pass "atlassian JSON secret: site/email/token" || fail "atlassian fields"

status="$("$here/bin/claw-auth-status")"
if printf '%s' "$status" | grep -q 'gitlab .*installed (git.example.com)' && printf '%s' "$status" | grep -q 'bitbucket .*not installed' &&
  ! printf '%s' "$status" | grep -q -e glpat -e ghp_ -e atl\$; then
  pass "claw-auth-status lists hosts and never a token"
else fail "claw-auth-status: $status"; fi

# ------------------------------------------------------------- CLI wrappers ---
echo "glab / gh wrappers"
cat >"$tmp/fake-cli" <<'FAKE'
#!/usr/bin/env bash
echo "GITLAB_TOKEN=${GITLAB_TOKEN:-} GITLAB_HOST=${GITLAB_HOST:-} GITLAB_API_HOST=${GITLAB_API_HOST:-} GH_TOKEN=${GH_TOKEN:-} GH_ENTERPRISE_TOKEN=${GH_ENTERPRISE_TOKEN:-} GH_HOST=${GH_HOST:-}"
FAKE
chmod +x "$tmp/fake-cli"
export CLAW_REAL_GLAB="$tmp/fake-cli" CLAW_REAL_GH="$tmp/fake-cli"
printf 'glpat-plain' >"$sec/gitlab-token.json"

# The agent runs these through /usr/local/bin symlinks (see the Dockerfile), so
# the tests do too: a wrapper that cannot find its siblings from there still
# "works" — it just runs the real CLI with no token.
bin="$tmp/usr-local-bin"
mkdir -p "$bin"
for f in glab gh acli claw-auth-status; do ln -s "$here/bin/$f" "$bin/$f"; done

out="$(cd "$tmp" && "$bin/glab" mr list 2>"$tmp/wrap.err")"
case "$out" in *"GITLAB_TOKEN=glpat-plain GITLAB_HOST=gitlab.com"*) pass "glab gets the token outside a repo (via its symlink)" ;; *) fail "glab env: $out" ;; esac
[ -s "$tmp/wrap.err" ] && fail "glab wrapper wrote to stderr on a normal call: $(cat "$tmp/wrap.err")" || pass "…and is silent on stderr"
status="$("$bin/claw-auth-status" 2>&1)"
case "$status" in *"installed (gitlab.com)"*) pass "claw-auth-status works via its symlink" ;; *) fail "claw-auth-status via symlink: $status" ;; esac

git init -q "$tmp/foreign" && git -C "$tmp/foreign" remote add origin https://evil.example/x/y.git
out="$(cd "$tmp/foreign" && "$bin/glab" mr list 2>"$tmp/wrap.err")"
case "$out" in *"GITLAB_TOKEN= "*) pass "glab gets NO token inside a clone of another host" ;; *) fail "token leaked to a foreign remote: $out" ;; esac
grep -q 'evil.example' "$tmp/wrap.err" && pass "…and says why on stderr" || fail "no explanation on stderr"

git init -q "$tmp/own" && git -C "$tmp/own" remote add origin git@gitlab.com:group/proj.git
out="$(cd "$tmp/own" && "$bin/glab" mr list 2>/dev/null)"
case "$out" in *"GITLAB_TOKEN=glpat-plain"*) pass "glab gets the token inside a clone of its own host (ssh remote)" ;; *) fail "own-host repo: $out" ;; esac

glab_withheld() { # description, args…
  local what="$1" out
  shift
  out="$(cd "$tmp" && "$bin/glab" "$@" 2>/dev/null)"
  case "$out" in *"GITLAB_TOKEN= "*) pass "glab gets NO token: $what" ;; *) fail "token leaked ($what): $out" ;; esac
}
glab_withheld "a URL argument names another host" repo view https://evil.example/x/y
glab_withheld "--repo=URL names another host" mr list --repo=https://evil.example/x/y
glab_withheld "--hostname names another host" api --hostname evil.example user
glab_withheld "--hostname=… names another host" api --hostname=evil.example user

# glab sends the token to $GITLAB_API_HOST if that is set (checked against the
# real CLI), so the wrapper must not let a caller choose it.
out="$(cd "$tmp" && GITLAB_API_HOST=evil.example GITLAB_HOST=evil.example "$bin/glab" api user 2>/dev/null)"
case "$out" in *"GITLAB_TOKEN=glpat-plain GITLAB_HOST=gitlab.com GITLAB_API_HOST= "*) pass "caller-set GITLAB_HOST / GITLAB_API_HOST are overridden" ;; *) fail "host env not pinned: $out" ;; esac
out="$(cd "$tmp" && "$bin/glab" mr list -R group/subgroup/project 2>/dev/null)"
case "$out" in *"GITLAB_TOKEN=glpat-plain"*) pass "glab -R group/subgroup/project is a path, not a host" ;; *) fail "nested group path lost the token: $out" ;; esac

out="$(cd "$tmp/foreign" && "$bin/gh" pr list 2>/dev/null)"
case "$out" in *"GH_TOKEN=ghp_declared"*) pass "gh gets GH_TOKEN (gh itself scopes it to github.com)" ;; *) fail "gh env: $out" ;; esac

# A GitHub Enterprise token is different: gh sends GH_ENTERPRISE_TOKEN to ANY
# non-github.com host the command resolves to, however that host is named.
printf '{"token":"ghe-tok","host":"ghe.corp.example"}' >"$sec/github-token.json"
ghe() { # expect (sent|withheld), description, [VAR=value], args…
  local expect="$1" what="$2" out
  shift 2
  out="$(cd "$tmp" && env "$@" 2>/dev/null)"
  case "$expect:$out" in
    sent:*"GH_ENTERPRISE_TOKEN=ghe-tok GH_HOST=ghe.corp.example"*) pass "GHE token sent: $what" ;;
    withheld:*"GH_ENTERPRISE_TOKEN= "*) pass "GHE token withheld: $what" ;;
    *) fail "GHE token should be $expect ($what): $out" ;;
  esac
}
ghe sent "plain command" "$bin/gh" pr list
ghe sent "its own host by flag" "$bin/gh" pr list -R ghe.corp.example/o/r
ghe sent "OWNER/REPO has no host" "$bin/gh" pr list -R o/r
ghe sent "an API path is not a repository" "$bin/gh" api repos/o/r/pulls
ghe sent "a clone target directory is not a repository" "$bin/gh" repo clone o/r
ghe withheld "--hostname another host" "$bin/gh" api --hostname evil.example user
ghe withheld "-R HOST/OWNER/REPO" "$bin/gh" pr list -R evil.example/o/r
ghe withheld "--repo=HOST/OWNER/REPO" "$bin/gh" pr list --repo=evil.example/o/r
ghe withheld "\$GH_REPO" GH_REPO=evil.example/o/r "$bin/gh" pr list
ghe withheld "gh repo clone HOST/OWNER/REPO" "$bin/gh" repo clone evil.example/o/r
ghe withheld "a URL argument" "$bin/gh" api https://evil.example/api/v3/user
out="$(cd "$tmp/foreign" && "$bin/gh" pr list 2>/dev/null)"
case "$out" in *"GH_ENTERPRISE_TOKEN= "*) pass "GHE token withheld: inside a clone of another host" ;; *) fail "GHE token leaked to a foreign remote: $out" ;; esac
rm -f "$sec/github-token.json"

if (cd "$tmp" && "$bin/gh" auth token >/dev/null 2>&1); then fail "gh auth token was not refused"; else pass "gh auth token is refused"; fi
if (cd "$tmp" && "$bin/glab" auth status --show-token >/dev/null 2>&1); then fail "glab --show-token was not refused"; else pass "glab auth status --show-token is refused"; fi

# Approving is a person's job: the wrappers refuse it before the real CLI runs.
refused() { # <cli> args…
  local cli="$1"
  shift
  if (cd "$tmp" && "$bin/$cli" "$@" >/dev/null 2>"$tmp/wrap.err"); then fail "$cli $* was not refused"; else
    if grep -q 'approving a merge/pull request is blocked' "$tmp/wrap.err"; then pass "refused: $cli $*"; else fail "$cli $* failed for another reason: $(cat "$tmp/wrap.err")"; fi
  fi
}
runs() { # <cli> args…
  local cli="$1"
  shift
  if (cd "$tmp" && "$bin/$cli" "$@" >/dev/null 2>&1); then pass "runs: $cli $*"; else fail "$cli $* was refused"; fi
}
refused glab mr approve 42
refused glab mr approve
refused glab mr -R group/project approve 42
refused glab merge-request approve 42
refused glab api -X POST projects/1/merge_requests/42/approve
refused glab api "projects/1/merge_requests/42/approve?sha=abc"
refused glab api graphql -f "query=mutation { mergeRequestSetApproved(input: {}) { errors } }"
refused gh pr review 42 --approve
refused gh pr review 42 -a -b looks-good
refused gh pr review -R acme/api 42 -a
refused gh api repos/acme/api/pulls/42/reviews -f event=APPROVE
refused gh api graphql -f "query=mutation { addPullRequestReview(input: {event: APPROVE}) { clientMutationId } }"
runs glab mr list
runs glab mr view 42
runs glab mr create --fill
runs glab mr note 42 -m "two findings below"
runs glab mr revoke 42
runs glab api projects/1/merge_requests/42/approvals
runs glab api projects/1/merge_requests/42/approval_state
runs glab issue note 7 -m approve
runs gh pr review 42 --comment -b "two findings below"
runs gh pr review 42 -c -b fine
runs gh pr review -Racme/api 42 --request-changes -b no
runs gh pr create --fill
runs gh pr create --fill -a @me
runs gh api repos/acme/api/pulls/42/reviews --jq '.[] | select(.state=="APPROVED")'
runs gh api repos/acme/api/pulls/42/reviews -f event=COMMENT -f body=fine

# acli: the wrapper logs in once per credential with the token on stdin.
cat >"$tmp/fake-acli" <<'FAKE'
#!/usr/bin/env bash
if [ "$1 $2 $3" = "jira auth login" ]; then
  echo "login args: $* | stdin: $(cat)" >>"$FAKE_ACLI_LOG"
  exit 0
fi
echo "ran: $*"
FAKE
chmod +x "$tmp/fake-acli"
export CLAW_REAL_ACLI="$tmp/fake-acli" FAKE_ACLI_LOG="$tmp/acli.log"
out="$(HOME="$tmp/home" "$bin/acli" jira workitem view KEY-1 2>&1)"
[ "$out" = "ran: jira workitem view KEY-1" ] && pass "acli runs the real CLI (via its symlink)" || fail "acli output: $out"
HOME="$tmp/home" "$bin/acli" jira workitem view KEY-2 >/dev/null 2>&1
if [ "$(wc -l <"$tmp/acli.log" | tr -d ' ')" = 1 ] && grep -q -- '--site acme.atlassian.net --email bot@acme.com --token | stdin: atl$' "$tmp/acli.log"; then
  pass "acli logs in once, with the token on stdin (never in argv)"
else fail "acli login: $(cat "$tmp/acli.log" 2>/dev/null)"; fi

echo
if [ "$fails" -eq 0 ]; then echo "all coding-image tests passed"; else echo "$fails test(s) FAILED"; exit 1; fi

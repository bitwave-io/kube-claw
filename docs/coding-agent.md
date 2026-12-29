# The coding agent (Claude Code + git, glab, gh, acli)

kube-claw ships a **coding preset**: a base image called `coding` and an agent
called `coder` that runs on it. Ask it in Slack to review a merge request or to
make a change, and it clones the repository, does the work, commits, pushes a
branch and opens a merge/pull request.

It differs from every other agent in one way: its turns are run by
[Claude Code](https://code.claude.com/docs) instead of kube-claw's built-in tool
loop. Everything around the turn is unchanged — Slack routing, warm sessions,
progress updates, stop, secret requests and approvals, the audit log.

Both the base image and the agent are registered by the controller on startup,
like the `gcloud`/`aws`/`azure` presets. There is nothing to install.

## Using it

Talk to it like any other agent. The router sends code reviews and code changes
to `coder`; you can also assign `coder` to a channel or a workflow in the console.

> review https://gitlab.com/acme/api/-/merge_requests/42
>
> in acme/api, the retry loop in client.go never backs off — fix it and open an MR

The first time it needs a repository it has no credential for, it asks for one
with `request_secret`: you get a DM with a one-time intake link, paste the token
there, and the agent carries on. The token never appears in Slack or in the
model's context.

### Credentials

A credential is a kube-claw secret with a conventional name. The value is either
the bare token (for the public host) or a small JSON object.

| Secret name | Used by | Value |
|---|---|---|
| `gitlab-token` | `git`, `glab` | a token, or `{"token":"glpat-…","host":"gitlab.example.com"}` for a self-managed GitLab |
| `github-token` | `git`, `gh` | a token, or `{"token":"ghp_…","host":"ghe.example.com"}` for GitHub Enterprise Server |
| `bitbucket-token` | `git` | a repository/workspace access token, or `{"token":"…","user":"<username>"}` for an app password |
| `atlassian-token` | `acli` (Jira, Confluence) | `{"site":"acme.atlassian.net","email":"bot@acme.com","token":"<API token>"}` |

Give it the narrowest token that does the job — that, not the agent's good
behaviour, is what limits what it can do (see [Security](#security)). The
console has the step-by-step version, including the branch protection and CI
secret settings to pair it with: **Secrets → GitLab & GitHub tokens**
(`/ui/code-hosts`). In short:

- **GitLab** — a project or group access token with the *Developer* role and
  the `api` and `write_repository` scopes. Developers cannot push to protected
  branches by default.
- **GitHub** — a fine-grained personal access token limited to the repositories
  it should touch, with *Contents* and *Pull requests* read/write, on
  repositories that have a branch protection rule or ruleset for the default
  branch.

If a secret with that name already exists (Admin → Secrets in the console), the
agent's request goes to that secret's approvers instead of asking someone to
paste a token. To attach one to your own agent up front, declare it on the agent
with the delivery path `/var/run/claw/secrets/<name>`.

Inside the pod, `claw-auth-status` lists which hosts are set up — names and
hosts only, never a token.

### From a Streams queue

Bind a queue to `coder` (or to your own agent on `coding`) and each work item
runs as one autonomous turn in a fresh pod: clone, do the work, push, record the
result with `submit_result`, exit. Three things differ from chat:

- **There is nobody to ask for a token.** The credential must exist and be
  granted to the agent before the first item arrives — ask the agent for the
  repository once in Slack, or declare the secret on the agent. Otherwise a
  missing secret fails outright, an ungranted one waits on its approvers while
  the item ends without a result, and five such items in a row pause the
  binding.
- **The work item has to say what to do.** A task run does not ask questions and
  prefers read-only work unless told otherwise, so put the repository URL in the
  input and say whether you want a review or a pushed change with a merge
  request. Give the queue an output schema with the fields you want back
  (branch, merge request URL, findings).
- **The binding's timeout is the budget** (25 minutes by default, 180 at most),
  not the 20-minute chat turn. It covers the clone and the test run.

Items run two at a time by default, each in a pod of the size below.

## How a turn runs

```
Slack message
   │
   ▼
claw-runner ── claude -p --resume <session> --output-format stream-json ──▶ Claude Code
   │  ▲                                                                       │
   │  │  127.0.0.1 (loopback, in the runner)                                  │ Bash, Edit, Read, …
   │  ├── /v1/messages   model API proxy: adds the real API key ◀─────────────┤ in /workspace
   │  └── /mcp           kube-claw tools: request_secret, publish_document, … ◀┤
   │                                                                          │
   └── inbox directory ── messages that arrive mid-turn ──▶ PostToolUse hook ─┘
```

`claw-runner` still owns the session. For each message it starts `claude -p`,
resuming the same Claude Code session for the life of the pod, reads its event
stream for progress ("Running `go test ./...`…") and posts the result with the
usual token-usage footer. A stop from Slack interrupts Claude Code and
everything it started.

Three things cross that process boundary, each on purpose:

- **The model API key does not.** Claude Code is pointed at a loopback proxy in
  the runner, which adds the real key (from the model registry, or the install's
  `ANTHROPIC_API_KEY`). The agent's environment holds a placeholder, so no
  command it runs can read the key. The runner's session token is stripped the
  same way.
- **kube-claw's tools** reach Claude Code as MCP tools (`mcp__claw__request_secret`,
  `mcp__claw__publish_document`, `mcp__claw__create_schedule`, …; in a Streams
  task, `mcp__claw__submit_result`), served from the same loopback listener.
- **Messages that arrive mid-turn** are written to an inbox directory and shown
  to the model after its next tool call. One that arrives too late for that is
  replayed as a follow-up before anything is posted, so a reply is never stale.

Claude Code speaks the Anthropic API, so this agent needs an Anthropic model. If
a thread is switched to another provider's model it falls back to the install's
Anthropic key, and says so plainly if there is none.

### The hooks

Three hooks are baked into the image as Claude Code *managed settings*
(`/etc/claude-code/managed-settings.json`). The file is root-owned and the agent
runs as uid 65532, so it cannot edit them; `allowManagedHooksOnly` means hooks
in a cloned repository's own `.claude/settings.json` are ignored.

| Hook | When | What it does |
|---|---|---|
| `guard.sh` | before a tool call | Blocks pushes to a protected branch, force-pushes, remote branch deletions and `--mirror`/`--all` pushes; blocks reading the secrets directory or calling the credential helpers directly. The model is told why and carries on. |
| `inbox.sh` | after a tool call | Hands the model any Slack message that arrived while it was working. |
| `finish.sh` | when it tries to finish | If a repository in the workspace has uncommitted changes or unpushed commits, reminds it — once — that the workspace is deleted with the pod. It either pushes the work or answers that nothing needs saving; the reply it had already written is kept either way. |

Protected branches default to `main master trunk develop production release/*`.
Change the list with `CLAW_PROTECTED_BRANCHES` (space-separated globs; `none`
disables the check) in an image built `FROM` this one.

### Where the tokens live

A token is a file under `/var/run/claw/secrets` (memory-backed, wiped with the
pod) and nothing else. It is never an environment variable of the agent's shell:

- `git` gets it from a credential helper that answers only for HTTPS and only
  for that token's own host.
- `glab` and `gh` are thin wrappers that put the token into the environment of
  that one process, and refuse to when the command targets any other host — a
  clone of some other server, `--hostname`, `-R host/owner/repo`, a URL.
  They also refuse to approve a merge or pull request (`glab mr approve`,
  `gh pr review --approve`, and the same calls through `glab api` / `gh api`).
- `acli` is logged in from the file the first time it is used, token on stdin.

The host a token goes to comes only from the secret itself. It cannot be changed
by the repository being worked on or by an environment variable.

Use HTTPS remotes. There is no SSH key in the pod.

## Security

Be clear about what is a guardrail and what is a boundary.

**Guardrails** — the hooks and the wrappers. They stop the accidental and the
obvious: a push to `main`, a `cat` of the token, a token sent to the wrong host
because a README said to. They are pattern checks on commands an LLM wrote, and
the agent runs as the same user that git's credential helper does. A determined
or prompt-injected agent can get around them. Do not rely on them alone.

**Boundaries** — what actually limits the damage:

- **The token's scope and role.** The agent can do whatever its token can do.
- **Branch protection on the server.** The only real guarantee that nothing
  lands on `main` unreviewed.
- **The pod sandbox** — non-root, all capabilities dropped, no ingress,
  ephemeral — and, if you enable it, the agent egress policy
  (`CLAW_RESTRICT_AGENT_EGRESS=true`). A self-managed GitLab on a private
  address is blocked by that policy, since it denies private ranges.
- **Review.** The agent opens merge requests; it is told never to merge or
  approve them. Make its approval worthless on the server too: an approval rule
  that names the people who may approve, and does not include its account.

A repository the agent clones is untrusted input: its code, its README and its
issue text can all carry instructions. That is the reason for narrow tokens.

## Configuration

**Pod size.** Claude Code plus a project's builds and tests does not fit the
128Mi/256Mi default, so any agent on base image `coding` gets 500m CPU / 1Gi
requested, 2 CPU / 4Gi limit, and a 2-hour ceiling on one session pod. Override
per agent with annotations (they are annotations rather than spec fields so
that changing them does not invalidate secret grants):

```yaml
metadata:
  annotations:
    claw.run/resources: '{"requests":{"cpu":"1","memory":"2Gi"},"limits":{"cpu":"4","memory":"8Gi"}}'
    claw.run/max-session-duration: 4h
```

Both work on any agent, not only this one. Values you give are layered over the
defaults per resource.

**Timeouts.** One turn may run for 20 minutes (`CLAW_TURN_TIMEOUT` in the
image). The seeded agent stays warm for 15 minutes after a reply; when it goes
idle the workspace is gone, and a later message in the thread starts a fresh pod
with the conversation replayed as text.

**Your toolchain.** The image carries git, git-lfs, glab, gh, acli, jq, ripgrep,
make, curl and python3 — no compilers. Build your own image `FROM` it, register
it as a base image and point an agent at it; set the two annotations above on
that agent, since the size defaults are keyed on the base image name `coding`.

```dockerfile
FROM docker.io/bitwavecode/kube-claw-coding:0.7.3
USER root
RUN apt-get update && apt-get install -y --no-install-recommends golang nodejs npm && rm -rf /var/lib/apt/lists/*
USER 65532:65532
```

**Your own agent.** Create an agent with `baseImageRef: coding` and your own
prompt (a reviewer that never pushes, a dependency-bump bot driven by a Streams
queue, …). The harness, hooks and credential handling come with the image.

**Versions.** Claude Code, glab and gh are pinned by build arguments in
`images/coding/Dockerfile` (`CLAUDE_CODE_VERSION`, `GLAB_VERSION`,
`GH_VERSION`). Atlassian publishes `acli` only as "latest", so that one is
whatever was current when the image was built.

## Limits

- **The workspace is not persistent.** What is not pushed when the session goes
  idle is lost. The finish hook reminds the agent; it cannot make it push.
- **Nothing the agent starts outlives its reply.** Once the reply is in, a
  command still running — a dev server, a build left in the background — is
  stopped, and so is everything when a turn is stopped from Slack. The agent is
  told to wait for builds and tests before answering.
- **Anthropic models only**, as above.
- **HTTPS remotes only.**
- **`acli` has not been tested with a real Atlassian account**, only its failure
  paths. Atlassian has also announced that `acli` will be replaced by a new CLI.
- **Commits are authored as `kube-claw agent <agent@noreply.kube-claw.com>`.**
  If your server rejects commits whose author is not the token's user, tell the
  agent which identity to set in its prompt.
- Hooks in a cloned repository do not run, and neither do that repository's
  Claude Code project settings — the agent works from `/workspace`, one level
  above its clones.

## Developing it

```bash
make test-coding-image       # hooks + credential helpers: bash, git and jq only
go test ./cmd/claw-runner/   # the harness, against a scripted stand-in for the CLI
make coding-image            # build kube-claw-coding:dev
```

| Path | What |
|---|---|
| `images/coding/Dockerfile` | the image |
| `images/coding/hooks/` | `guard.sh`, `inbox.sh`, `finish.sh` |
| `images/coding/bin/` | `claw-cred`, the git credential helper, the `glab`/`gh`/`acli` wrappers, `claw-auth-status` |
| `images/coding/managed-settings.json` | wires the hooks into Claude Code |
| `cmd/claw-runner/harness.go` | drives `claude -p`, parses its event stream |
| `cmd/claw-runner/harness_local.go` | the loopback model proxy and MCP endpoint |
| `internal/workloads/job.go` | `BaseImageDefaults`, `ApplyAgentOverrides` |
| `internal/apihttp/dashboard_codehosts.go` | the console's "Code host access" guide |

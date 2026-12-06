package main

// The Claude Code harness: an agent image can ask claw-runner to run each turn
// with the `claude` CLI instead of the built-in tool loop (CLAW_HARNESS=
// claude-code, set by images/coding). claw-runner keeps everything that makes a
// run a kube-claw run — the warm session, claiming follow-up turns, progress
// heartbeats, stop, secret requests, the reply footer — and hands only the
// thinking-and-doing to Claude Code:
//
//	Slack turn ─▶ claw-runner ─▶ claude -p --resume <session> (stream-json)
//	                 ▲  ▲              │ Bash/Edit/… in /workspace
//	   mid-turn msgs │  │ MCP          │ hooks: guard · inbox · finish
//	   → inbox dir ──┘  └── request_secret, publish_document, … (harness_local.go)
//
// Three things cross the process boundary, all on purpose:
//
//   - The model key does NOT. Claude Code is pointed at a loopback proxy in this
//     process (ANTHROPIC_BASE_URL) that adds the real key, so no command the
//     agent runs can read it — the same guarantee toolEnv gives the bash tool.
//   - kube-claw's own tools reach it as MCP tools (mcp__claw__*), served by the
//     same loopback listener; the session token stays here.
//   - Messages that arrive mid-turn are written to an inbox directory that the
//     image's PostToolUse hook reads after each tool call.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	harnessClaudeCode = "claude-code"

	// stopBlockedMarker is left in the inbox dir by the image's Stop hook when it
	// sends the agent back to push its work (images/coding/hooks/finish.sh).
	stopBlockedMarker = ".stop-blocked"
	// nothingToSave is the agent's answer to that hook when there is nothing
	// worth keeping; the reply it wrote before the hook is then posted alone.
	nothingToSave = "NOTHING_TO_SAVE"

	// proxyPlaceholderKey is what Claude Code is given as its API key. The
	// loopback proxy replaces it with the real one; it is not a credential.
	proxyPlaceholderKey = "claw-local-proxy"

	// harnessMarkerEnv tags the harness process, and so everything it starts,
	// with this session's id — how sweep finds what a turn left running.
	harnessMarkerEnv = "CLAW_HARNESS_SESSION"
)

// lingerGrace is how long Claude Code may stay alive after printing its result.
// It normally exits at once; when it doesn't, it is waiting for a background
// task the agent left running (checked against the real CLI: it holds the
// process open until that task ends — forever, for a dev server — and then
// gives the model another turn).
var lingerGrace = 5 * time.Second

// harnessName is the harness the image asks for ("" = the built-in loop).
func harnessName() string { return strings.TrimSpace(os.Getenv("CLAW_HARNESS")) }

// claudeHarness drives the Claude Code CLI for one warm session.
type claudeHarness struct {
	bin       string // the claude binary
	workdir   string // its working directory (the workspace)
	stateDir  string // scratch dir for the inbox and the MCP config
	inboxDir  string // mid-turn messages, one <n>.msg file each
	mcpConfig string // --mcp-config file pointing at the loopback MCP endpoint
	baseURL   string // loopback listener: model proxy + MCP
	marker    string // this session's harnessMarkerEnv value

	sessionID string // Claude Code session to --resume ("" before the first turn)
	replayed  bool   // the cold-start thread history has been handed over
	inboxSeq  int

	mu          sync.Mutex // guards the upstream the model proxy forwards to
	upstreamURL string
	upstreamKey string
}

// enableHarness switches the session to the harness the image asks for. An
// image that names a harness it can't run is a broken image: fail loudly rather
// than fall back to the built-in loop, which has none of the harness's hooks.
func (s *agentSession) enableHarness() error {
	name := harnessName()
	if name == "" {
		return nil
	}
	if name != harnessClaudeCode {
		return fmt.Errorf("unknown CLAW_HARNESS %q (supported: %s)", name, harnessClaudeCode)
	}
	bin := os.Getenv("CLAW_CLAUDE_BIN")
	if bin == "" {
		bin = "claude"
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		return fmt.Errorf("CLAW_HARNESS=%s but the %q CLI is not in this image: %w", name, bin, err)
	}
	workdir := os.Getenv("CLAW_WORKDIR")
	if workdir == "" {
		workdir = "/workspace"
	}
	stateDir, err := os.MkdirTemp("", "claw-harness-")
	if err != nil {
		return fmt.Errorf("harness state dir: %w", err)
	}
	h := &claudeHarness{bin: path, workdir: workdir, stateDir: stateDir, inboxDir: filepath.Join(stateDir, "inbox"),
		marker: filepath.Base(stateDir)}
	if err := os.MkdirAll(h.inboxDir, 0o700); err != nil {
		return fmt.Errorf("harness inbox: %w", err)
	}
	if err := h.serve(s); err != nil {
		return err
	}
	cfg, _ := json.Marshal(map[string]any{"mcpServers": map[string]any{
		"claw": map[string]any{"type": "http", "url": h.baseURL + "/mcp"},
	}})
	h.mcpConfig = filepath.Join(stateDir, "mcp.json")
	if err := os.WriteFile(h.mcpConfig, cfg, 0o600); err != nil {
		return fmt.Errorf("harness mcp config: %w", err)
	}
	s.harness = h
	fmt.Printf("claw-runner: harness %s (%s), workspace %s\n", name, path, workdir)
	return nil
}

// harnessNotes replace the built-in loop's "you have a bash tool" note.
func harnessNotes() []string {
	notes := []string{
		"You are running as Claude Code inside an isolated, ephemeral Linux container, started for this conversation. Your working directory is an empty workspace at the start of a session and is DELETED when the session goes idle — the only things that outlive it are what you push to a remote or publish. If a later message refers to work you can no longer see on disk, it was either pushed (fetch the branch) or lost; say which.",
		"kube-claw's own tools are MCP tools named mcp__claw__<tool> (mcp__claw__request_secret, mcp__claw__publish_document, …). Wherever these notes name a kube-claw tool, that is the one to call.",
		"Nothing you start outlives your reply: a command still running when you finish — a build or test left in the background, a dev server — is stopped. Wait for builds and tests to complete and read their results before you answer.",
	}
	var hosts []string
	for _, c := range []struct{ cli, what string }{{"glab", "GitLab"}, {"gh", "GitHub"}, {"acli", "Jira/Confluence"}} {
		if haveCLI(c.cli) {
			hosts = append(hosts, "`"+c.cli+"` ("+c.what+")")
		}
	}
	if haveCLI("git") && len(hosts) > 0 {
		notes = append(notes,
			"Code hosts: `git` and "+strings.Join(hosts, ", ")+" are installed and authenticate BY THEMSELVES from credentials kube-claw installs — never ask for a token in chat, and never try to read, print or pass one. Use HTTPS remotes (not SSH). Run `claw-auth-status` to see which hosts are set up.",
			"If the host a task needs is not set up, call request_secret with the name `gitlab-token`, `github-token`, `bitbucket-token` or `atlassian-token`, and in `description` tell the person exactly what to paste: an access token that can read and write the repository (for a self-hosted host, JSON like {\"token\":\"…\",\"host\":\"gitlab.example.com\"}); for `atlassian-token`, JSON {\"site\":\"<name>.atlassian.net\",\"email\":\"<account email>\",\"token\":\"<API token>\"}. One request_secret call waits under a minute; if the value isn't there yet, say who was asked and call it again when they tell you it's done.",
			"Changing code: never commit to or push a protected branch (main, master, develop, release/*) — those pushes, force-pushes and branch deletions are blocked. Create a work branch, make focused commits with clear messages, push it, and open a merge/pull request when asked to deliver a change. Give the branch name and the request link in your reply. Unpushed work is lost with the container, so you will be reminded once before finishing if any is left.",
		)
	}
	return notes
}

// codeHostSecret reports whether name is one of the conventional credentials
// the coding image's git credential helper and CLI wrappers pick up by
// themselves (images/coding/bin/claw-cred).
func codeHostSecret(name string) bool {
	switch name {
	case "gitlab-token", "github-token", "bitbucket-token", "atlassian-token":
		return true
	}
	return false
}

// harnessTurn is turn() for a harnessed session: the same interrupt, stop,
// heartbeat and footer handling, with Claude Code doing the work in between.
func (s *agentSession) harnessTurn(ctx context.Context, userText string) (string, error) {
	h := s.harness
	s.turnInTokens, s.turnOutTokens = 0, 0
	s.refreshModelConfig(ctx)
	if problem := h.setUpstream(s); problem != "" {
		return problem, nil
	}

	// Same shape as turn(): everything runs under tctx so a user "stop" cancels
	// it at once, and the watcher (the turn's only claimer of queued messages)
	// has its own context so the settle path can quiesce it without cancelling.
	s.beginTurn()
	tctx, cancelTurn := context.WithCancel(ctx)
	defer cancelTurn()
	var cancelWatcher context.CancelFunc
	var watcherDone chan struct{}
	startWatcher := func() {
		var wctx context.Context
		wctx, cancelWatcher = context.WithCancel(tctx)
		done := make(chan struct{})
		watcherDone = done
		go func() { defer close(done); s.watchInterrupts(wctx, cancelTurn) }()
	}
	quiesce := func() { cancelWatcher(); <-watcherDone }
	startWatcher()
	defer func() { quiesce() }()

	s.resetActivity()
	go s.heartbeat(tctx)

	prompt := h.openingPrompt(s, userText)
	var answer string
	for {
		out, err := h.run(tctx, s, prompt)
		if s.isAborted() {
			return stopAck, nil
		}
		if err != nil {
			return "", err
		}
		if out != "" {
			answer = out
		}
		// The harness has exited, so nothing reads the inbox any more: whatever is
		// still there (or still buffered, or mid-claim) was never shown to the
		// model. Quiesce the watcher, then replay it as a follow-up turn — the
		// answer above may already be stale.
		quiesce()
		if s.isAborted() {
			return stopAck, nil
		}
		if missed := append(h.drainInbox(), s.takeInterrupts()...); len(missed) > 0 {
			prompt = "[A new Slack message arrived before your reply above was posted — it was NOT posted. Write a fresh reply that answers this first and keeps only the still-relevant parts.]\n" +
				strings.Join(missed, "\n\n")
			startWatcher()
			continue
		}
		if s.taskMode && !s.isTaskSubmitted() && !s.submitNudged {
			s.submitNudged = true
			prompt = submitNudge
			startWatcher()
			continue
		}
		break
	}
	if answer == "" {
		return "", fmt.Errorf("agent produced no text answer")
	}
	if isNoReply(answer) {
		return noReply, nil
	}
	return s.withUsageFooter(answer), nil
}

// stopAck is the reply to a turn the user cancelled.
const stopAck = "🛑 Stopped — I've cancelled what I was doing."

// setUpstream points the model proxy at this turn's model credentials and
// returns a user-facing message when the turn can't run. Claude Code speaks the
// Anthropic API only, so a thread switched to an OpenAI-wire model falls back
// to the install's Anthropic key — or, with none, says so plainly.
func (h *claudeHarness) setUpstream(s *agentSession) string {
	url, key := os.Getenv("ANTHROPIC_BASE_URL"), os.Getenv("ANTHROPIC_API_KEY")
	if s.modelProvider == "anthropic" && s.modelAPIKey != "" {
		url, key = s.modelBaseURL, s.modelAPIKey
	} else if key == "" {
		if s.modelName != "" && s.modelProvider != "anthropic" {
			return fmt.Sprintf("⚠️ This agent runs on Claude Code, which needs an Anthropic model, but this conversation is set to *%s* (%s). Ask me to switch to an Anthropic model, or have an admin register one under Models.", s.modelName, s.modelProvider)
		}
		return "⚠️ This agent runs on Claude Code, which needs an Anthropic API key, and none is configured for this install."
	}
	if url == "" {
		url = "https://api.anthropic.com"
	}
	h.mu.Lock()
	h.upstreamURL, h.upstreamKey = url, key
	h.mu.Unlock()
	return ""
}

func (h *claudeHarness) upstream() (url, key string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.upstreamURL, h.upstreamKey
}

// model is the model Claude Code is started with: the registry's Anthropic
// model for this thread, else the agent's CLAW_MODEL / the runner default.
func (h *claudeHarness) model(s *agentSession) string {
	if s.modelProvider == "anthropic" && s.modelID != "" {
		return s.modelID
	}
	return string(s.envModel)
}

// openingPrompt is the turn's first prompt. A pod that cold-starts into an
// existing thread has no Claude Code session to resume, so the thread so far
// (replayed from the store by loadHistory) rides along once, as context.
func (h *claudeHarness) openingPrompt(s *agentSession, userText string) string {
	if h.replayed || h.sessionID != "" {
		return userText
	}
	h.replayed = true
	var b strings.Builder
	for _, m := range s.messages {
		who := "User"
		if string(m.Role) == "assistant" {
			who = "You"
		}
		for _, block := range m.Content {
			if t := block.OfText; t != nil && strings.TrimSpace(t.Text) != "" {
				fmt.Fprintf(&b, "%s: %s\n\n", who, strings.TrimSpace(t.Text))
			}
		}
	}
	history := b.String()
	if history == "" {
		return userText
	}
	const maxReplay = 24000 // keep the recent end of a long thread
	if len(history) > maxReplay {
		history = "…(earlier messages trimmed)…\n\n" + history[len(history)-maxReplay:]
	}
	return "[kube-claw] You are picking up an existing Slack thread in a FRESH container: files, clones and uncommitted work from earlier in the thread are gone (branches you pushed are not). The conversation so far, oldest first:\n\n" +
		history + "[End of the earlier conversation. The new message follows.]\n\n" + userText
}

// env is the harness process's environment: the runner's, minus its own
// credentials (toolEnv), with the model endpoint redirected to the loopback
// proxy. Everything the agent runs inherits this, so it must hold no secret.
func (h *claudeHarness) env() []string {
	var env []string
	for _, kv := range toolEnv() {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "CLAW_INBOX_DIR", "CLAW_WORKSPACE", harnessMarkerEnv:
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"ANTHROPIC_BASE_URL="+h.baseURL,
		"ANTHROPIC_API_KEY="+proxyPlaceholderKey,
		"CLAW_INBOX_DIR="+h.inboxDir,
		"CLAW_WORKSPACE="+h.workdir,
		harnessMarkerEnv+"="+h.marker,
	)
}

// run executes one Claude Code invocation to its result and returns the reply
// text. A failed --resume (the session file is gone) is retried once as a new
// session rather than failing the turn.
func (h *claudeHarness) run(ctx context.Context, s *agentSession, prompt string) (string, error) {
	resumed := h.sessionID
	out, started, err := h.runOnce(ctx, s, prompt)
	if err != nil && !started && resumed != "" && ctx.Err() == nil {
		fmt.Fprintf(os.Stderr, "claw-runner: resuming Claude Code session %s failed (%v) — starting a new one\n", resumed, err)
		h.sessionID = ""
		out, _, err = h.runOnce(ctx, s, prompt)
	}
	return out, err
}

func (h *claudeHarness) runOnce(ctx context.Context, s *agentSession, prompt string) (answer string, started bool, err error) {
	args := []string{"-p", "--output-format", "stream-json", "--verbose",
		// Nobody is at a terminal to approve anything; the pod is the sandbox
		// and the image's managed hooks are the guardrails.
		"--permission-mode", "bypassPermissions",
		"--model", h.model(s),
		"--mcp-config", h.mcpConfig, "--strict-mcp-config",
		"--append-system-prompt", s.sys,
	}
	if h.sessionID != "" {
		args = append(args, "--resume", h.sessionID)
	}
	cmd := exec.Command(h.bin, args...)
	cmd.Dir = h.workdir
	cmd.Env = h.env()
	cmd.Stdin = strings.NewReader(prompt)
	// Its own process group, so a stop reaches the tools it started too.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stderr := &tailBuffer{max: 4096}
	cmd.Stderr = io.MultiWriter(os.Stderr, stderr)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", false, err
	}
	_ = os.Remove(filepath.Join(h.inboxDir, stopBlockedMarker))
	if err := cmd.Start(); err != nil {
		return "", false, fmt.Errorf("start claude: %w", err)
	}

	// While it runs: feed mid-turn messages to the inbox; end it on cancellation
	// (user stop, turn deadline), and once its result is in.
	exited := make(chan struct{})
	gotResult := make(chan struct{})
	helpers := make(chan struct{})
	go func() {
		defer close(helpers)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-exited:
				return
			case <-ctx.Done():
				h.terminate(cmd, exited)
				return
			case <-gotResult:
				// The reply is complete. If the CLI is still here after the grace
				// period it is waiting on a background task, which must neither
				// hold the reply back nor outlive it.
				select {
				case <-exited:
					return
				case <-ctx.Done():
				case <-time.After(lingerGrace):
				}
				h.terminate(cmd, exited)
				return
			case <-tick.C:
				h.deliver(s.takeInterrupts())
			}
		}
	}()

	var st streamState
	rd := bufio.NewReaderSize(stdout, 64<<10)
	for {
		line, rerr := rd.ReadBytes('\n') // tool results can be megabytes: no line cap
		if len(bytes.TrimSpace(line)) > 0 {
			seen := st.gotResult
			h.handleEvent(s, &st, line)
			if st.gotResult && !seen {
				close(gotResult)
			}
		}
		if rerr != nil {
			break
		}
	}
	werr := cmd.Wait()
	close(exited)
	<-helpers
	// Nothing the agent started outlives the turn: not a command that survived
	// a forced kill, not a job it detached. "Stopped" has to mean stopped.
	h.sweep()

	if st.sessionID != "" {
		h.sessionID = st.sessionID
	}
	s.turnInTokens += st.inTokens
	s.turnOutTokens += st.outTokens
	if ctx.Err() != nil {
		return "", st.started, ctx.Err()
	}
	if !st.gotResult {
		why := strings.TrimSpace(stderr.String())
		if why == "" && werr != nil {
			why = werr.Error()
		}
		return "", st.started, fmt.Errorf("claude code exited without a result: %s", firstLine([]byte(why)))
	}
	if st.isError {
		return "", st.started, fmt.Errorf("claude code: %s", firstLine([]byte(st.errText)))
	}
	return st.answer(), st.started, nil
}

// terminate ends a running Claude Code: an interrupt first — on SIGINT it stops
// the commands it is running and exits within a second or so — and a kill if
// that is ignored.
func (h *claudeHarness) terminate(cmd *exec.Cmd, exited <-chan struct{}) {
	select {
	case <-exited:
		return
	default:
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGINT)
	select {
	case <-exited:
		return
	case <-time.After(5 * time.Second):
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	// A killed CLI cannot clean up after itself, and a command it left behind
	// may still hold the pipe this turn is reading.
	h.sweep()
}

// sweep kills every process that still carries this session's marker in its
// environment — whatever the harness started that is still running. Signalling
// Claude Code's process group is not enough: it runs each shell command in a
// session of its own, so a command survives a kill of the CLI, and a job the
// agent detached (nohup … &) survives its normal exit. Reads /proc, so it does
// nothing off Linux (a laptop test run); the image is Linux.
func (h *claudeHarness) sweep() {
	entries, err := os.ReadDir("/proc")
	if err != nil || h.marker == "" {
		return
	}
	marker := []byte(harnessMarkerEnv + "=" + h.marker)
	self := os.Getpid()
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		environ, err := os.ReadFile(filepath.Join("/proc", e.Name(), "environ"))
		if err != nil {
			continue
		}
		for _, kv := range bytes.Split(environ, []byte{0}) {
			if bytes.Equal(kv, marker) {
				_ = syscall.Kill(pid, syscall.SIGKILL)
				break
			}
		}
	}
}

// streamState accumulates one invocation's stream-json events.
type streamState struct {
	sessionID string
	started   bool   // the model produced something (so a failure isn't a bad --resume)
	lastText  string // newest assistant text in the main conversation
	held      string // the reply written before the Stop hook sent the agent back
	result    string
	gotResult bool
	isError   bool
	errText   string
	inTokens  int64
	outTokens int64
}

// answer is the reply to post. When the Stop hook interrupted a finished reply
// to get work pushed, that reply is kept and what the agent wrote afterwards
// (the branch, the merge request link) is appended — or dropped, if it was only
// the "nothing to save" sentinel.
func (st *streamState) answer() string {
	final := strings.TrimSpace(st.result)
	held := strings.TrimSpace(st.held)
	switch {
	case held == "" || held == final:
		if strings.Contains(final, nothingToSave) {
			return strings.TrimSpace(strings.ReplaceAll(final, nothingToSave, ""))
		}
		return final
	case strings.Contains(final, nothingToSave) || final == "":
		return held
	default:
		return held + "\n\n" + final
	}
}

// streamEvent is the subset of a Claude Code stream-json line the runner reads.
type streamEvent struct {
	Type            string   `json:"type"`
	Subtype         string   `json:"subtype"`
	SessionID       string   `json:"session_id"`
	ParentToolUseID *string  `json:"parent_tool_use_id"`
	IsError         bool     `json:"is_error"`
	Result          string   `json:"result"`
	Errors          []string `json:"errors"`
	Message         struct {
		Model   string          `json:"model"`
		Content json.RawMessage `json:"content"`
	} `json:"message"`
	Usage struct {
		Input         int64 `json:"input_tokens"`
		CacheCreation int64 `json:"cache_creation_input_tokens"`
		CacheRead     int64 `json:"cache_read_input_tokens"`
		Output        int64 `json:"output_tokens"`
	} `json:"usage"`
}

type streamBlock struct {
	Type  string          `json:"type"`
	Text  string          `json:"text"`
	Name  string          `json:"name"`
	Input json.RawMessage `json:"input"`
}

func (h *claudeHarness) handleEvent(s *agentSession, st *streamState, line []byte) {
	var ev streamEvent
	if json.Unmarshal(line, &ev) != nil {
		return // not an event line (the CLI may print a notice) — ignore
	}
	if ev.SessionID != "" {
		st.sessionID = ev.SessionID
	}
	if st.gotResult && !st.isError {
		// The reply is in, and it is final. A CLI that lingers on a background
		// task keeps talking: when that task ends (or terminate ends it) the
		// model gets another turn and the CLI prints another result — "the dev
		// server stopped", or an interrupted-error. Neither may replace the reply.
		return
	}
	sub := ev.ParentToolUseID != nil && *ev.ParentToolUseID != "" // a subagent's message
	var blocks []streamBlock
	_ = json.Unmarshal(ev.Message.Content, &blocks) // content may be a bare string: no blocks

	switch ev.Type {
	case "assistant":
		st.started = true
		if ev.Message.Model != "" && !sub {
			s.servedModel = ev.Message.Model
		}
		for _, b := range blocks {
			switch b.Type {
			case "text":
				if t := strings.TrimSpace(b.Text); t != "" && !sub {
					st.lastText = t
					s.setStep(t) // narration is the live progress line
				}
			case "tool_use":
				if step := toolStep(b.Name, b.Input); step != "" {
					s.setStep(step)
				}
			}
		}
	case "user":
		// A user message that is not a tool result, mid-run, is a hook talking to
		// the model. If the Stop hook just blocked, the text before it was a
		// complete reply — keep it.
		marker := filepath.Join(h.inboxDir, stopBlockedMarker)
		if _, err := os.Stat(marker); err == nil && !sub {
			st.held = st.lastText
			_ = os.Remove(marker)
		}
	case "result":
		failed := ev.IsError || (ev.Subtype != "" && ev.Subtype != "success")
		st.gotResult = true
		st.isError = failed
		st.result = ev.Result
		st.inTokens = ev.Usage.Input + ev.Usage.CacheCreation + ev.Usage.CacheRead
		st.outTokens = ev.Usage.Output
		if failed {
			st.errText = ev.Result
			if st.errText == "" {
				st.errText = strings.Join(ev.Errors, "; ")
			}
			if st.errText == "" {
				st.errText = ev.Subtype
			}
		}
	}
}

// toolStep turns a Claude Code tool call into a progress line ("" = not worth
// reporting: reads and searches would crowd out the steps that matter).
func toolStep(name string, input json.RawMessage) string {
	var in struct {
		Command     string `json:"command"`
		FilePath    string `json:"file_path"`
		Description string `json:"description"`
		URL         string `json:"url"`
		Query       string `json:"query"`
	}
	_ = json.Unmarshal(input, &in)
	switch name {
	case "Bash":
		return "Running `" + firstLine([]byte(in.Command)) + "`…"
	case "Edit", "Write", "NotebookEdit", "MultiEdit":
		return "Editing `" + in.FilePath + "`…"
	case "Task", "Agent":
		if in.Description != "" {
			return "Delegating: " + in.Description + "…"
		}
		return "Delegating to a subagent…"
	case "WebFetch":
		return "Fetching " + in.URL + "…"
	case "WebSearch":
		return "Searching the web for \"" + in.Query + "\"…"
	}
	return "" // Read/Grep/Glob/TodoWrite/…; kube-claw's MCP tools set their own step
}

// deliver writes mid-turn messages to the inbox, one file each. The rename makes
// each file appear whole, so the hook never reads a half-written message.
func (h *claudeHarness) deliver(texts []string) {
	for _, t := range texts {
		h.inboxSeq++
		name := fmt.Sprintf("%06d.msg", h.inboxSeq)
		tmp := filepath.Join(h.inboxDir, name+".tmp")
		if err := os.WriteFile(tmp, []byte(t), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "claw-runner: inbox write: %v\n", err)
			continue
		}
		_ = os.Rename(tmp, filepath.Join(h.inboxDir, name))
	}
}

// inboxFiles lists the undelivered messages, oldest first.
func (h *claudeHarness) inboxFiles() []string {
	files, _ := filepath.Glob(filepath.Join(h.inboxDir, "*.msg"))
	sort.Strings(files)
	return files
}

func (h *claudeHarness) inboxPending() bool { return len(h.inboxFiles()) > 0 }

// drainInbox returns (and removes) the messages the hook never delivered. Only
// called once the harness process has exited, so nothing races it.
func (h *claudeHarness) drainInbox() []string {
	var out []string
	for _, f := range h.inboxFiles() {
		if b, err := os.ReadFile(f); err == nil && len(bytes.TrimSpace(b)) > 0 {
			out = append(out, string(b))
		}
		_ = os.Remove(f)
	}
	return out
}

// tailBuffer keeps the last max bytes written to it (the end of stderr is where
// the reason for a failure is).
type tailBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = t.buf[len(t.buf)-t.max:]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string { t.mu.Lock(); defer t.mu.Unlock(); return string(t.buf) }

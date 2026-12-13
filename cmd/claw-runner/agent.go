package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/anthropics/anthropic-sdk-go"
)

// noReply is the sentinel answer the agent returns when the latest message
// needs no response from it (e.g. two humans talking to each other). It flows
// through postOutput as a kind:"none" output — the run completes, the 👀
// marker clears, and nothing is posted to the thread.
const noReply = "NO_REPLY"

// agentSession is one warm Slack thread: a Claude tool-use loop (claude-opus-4-8,
// adaptive thinking, bash + request_secret tools) whose message history persists
// across turns in memory — so follow-ups continue the same conversation.
type agentSession struct {
	client anthropic.Client
	model  anthropic.Model

	// Registry-resolved provider config, refreshed from the controller each
	// turn (and after switch_model). Empty provider = legacy env config,
	// which is the Anthropic client built at session start.
	modelProvider  string
	modelName      string // registry handle users switch by, e.g. "gpt5"
	modelID        string
	modelBaseURL   string
	modelAPIKey    string
	modelMaxTokens int             // registry per-model output cap; 0 = provider default
	modelAvail     string          // formatted registry listing for switch_model
	oaTokenParam   string          // cap parameter the endpoint accepts ("" = not yet probed; see openaiStream)
	envModel       anthropic.Model // CLAW_MODEL fallback for when the registry stops resolving

	// holdThinking suppresses thinking for the rest of the turn after a
	// mid-turn model switch: the history's last assistant message then lacks
	// a thinking block (openai-synthesized) or carries one signed by the old
	// model, and Anthropic rejects such tool-use continuations with thinking on.
	holdThinking  bool
	sys           string
	tools         []anthropic.ToolUnionParam
	messages      []anthropic.MessageParam
	controllerURL string
	runID         string
	agentName     string // CLAW_AGENT_NAME — the agent picked to service this thread

	// servedModel is the model ID the API reported serving the last call; the
	// first reply this pod posts is tagged with it and the agent name (a fresh
	// tag mid-thread means the warm pod restarted — useful when diagnosing
	// stalls/evictions).
	servedModel string
	modelTagged bool

	// turnInTokens/turnOutTokens accumulate usage across the turn's model calls
	// (input includes cache reads and writes); the reply footer reads them out.
	// Reset at the start of each turn.
	turnInTokens  int64
	turnOutTokens int64

	// claimTurn (set for warm Slack sessions) claims the next queued follow-up
	// run. While a turn runs, watchInterrupts is the only claimer: it lets the
	// turn absorb messages that arrive WHILE it runs instead of answering them
	// one-by-one afterwards with stale context, and it hard-cancels the turn on
	// a stop command.
	claimTurn func() (runID, text string, ok bool)

	// Task mode (CLAW_TRIGGER=streams): an autonomous queue work item, not a
	// chat turn. taskSubmitted is set once submit_result succeeds (guarded by
	// mu: under the Claude Code harness the tool runs on an HTTP goroutine);
	// submitNudged marks the one reminder given if a turn ends without a result.
	taskMode      bool
	taskSubmitted bool
	taskLost      bool // the reservation is gone (lease lost): nothing can be submitted
	submitNudged  bool
	// thread is the work item's Streams discussion thread, when the run can
	// use it (see task.go); nil otherwise.
	thread *taskThread

	// harness, when set, runs each turn with an external coding harness (Claude
	// Code) instead of the built-in tool loop below. See harness.go.
	harness *claudeHarness

	mu   sync.Mutex // guards step + recent + the interrupt state below
	step string     // the agent's current narrated step, surfaced by the heartbeat
	// extraRuns holds run ids claimed mid-turn (the caller completes them — the
	// answer posts on the newest, older ones close silently); interrupts holds
	// their texts until the next model call injects them. aborted/stopText are
	// set by watchInterrupts when a user stop command cancels the turn.
	extraRuns  []string
	interrupts []string
	aborted    bool
	stopText   string // full text of the stop message (may carry a new instruction)
	// recent is a rolling log of the steps taken this turn (narration lines +
	// commands run), so the heartbeat can summarize what the agent has been
	// doing rather than only echoing the latest line. Reset at the start of a turn.
	recent []string
}

// setRunID switches the session's callback attribution to the given run. Each
// warm-loop turn serves a DIFFERENT run: progress updates, secret requests, and
// published artifacts must be stored and audited against the run that asked,
// not the pod's first run.
func (s *agentSession) setRunID(id string) { s.mu.Lock(); s.runID = id; s.mu.Unlock() }

func (s *agentSession) currentRunID() string { s.mu.Lock(); defer s.mu.Unlock(); return s.runID }

// setStep records the agent's current step and appends it to the turn's rolling
// activity log, so the heartbeat can show both what's happening now and a summary
// of what's already been done.
func (s *agentSession) setStep(t string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.step = t
	if t == "" {
		return
	}
	// Skip consecutive duplicates (e.g. re-narrating the same step).
	if n := len(s.recent); n > 0 && s.recent[n-1] == t {
		return
	}
	s.recent = append(s.recent, t)
	const maxRecent = 8 // keep the tail; the heartbeat shows the last few
	if len(s.recent) > maxRecent {
		s.recent = s.recent[len(s.recent)-maxRecent:]
	}
}

func (s *agentSession) getStep() string { s.mu.Lock(); defer s.mu.Unlock(); return s.step }

// resetActivity clears the rolling activity log at the start of a turn.
func (s *agentSession) resetActivity() { s.mu.Lock(); s.recent = nil; s.step = ""; s.mu.Unlock() }

// activitySummary returns the current step plus a short list of the recent steps
// taken this turn, for the heartbeat to report. done excludes the in-progress step.
func (s *agentSession) activitySummary() (current string, done []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current = s.step
	// The last entry in recent is usually the current step — omit it from "done".
	done = s.recent
	if n := len(done); n > 0 && done[n-1] == current {
		done = done[:n-1]
	}
	// Return a copy so callers can format without holding the lock.
	if len(done) > 4 {
		done = done[len(done)-4:] // show at most the last 4 completed steps
	}
	out := make([]string, len(done))
	copy(out, done)
	return current, out
}

// beginTurn resets the per-turn interrupt state.
func (s *agentSession) beginTurn() {
	s.mu.Lock()
	s.aborted, s.stopText, s.interrupts = false, "", nil
	s.mu.Unlock()
}

// takeInterrupts returns (and clears) the buffered mid-turn message texts.
func (s *agentSession) takeInterrupts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	texts := s.interrupts
	s.interrupts = nil
	return texts
}

// hasInterrupts reports whether a mid-turn message is waiting to be injected.
func (s *agentSession) hasInterrupts() bool {
	s.mu.Lock()
	n := len(s.interrupts)
	s.mu.Unlock()
	// Under the harness, buffered messages are moved to its inbox for the
	// PostToolUse hook to deliver — one waiting there is just as pending.
	return n > 0 || (s.harness != nil && s.harness.inboxPending())
}

func (s *agentSession) isTaskSubmitted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.taskSubmitted
}

func (s *agentSession) setTaskSubmitted() { s.mu.Lock(); s.taskSubmitted = true; s.mu.Unlock() }

// setTaskLost records that the work item's reservation is gone: no result can
// be recorded any more, so the agent isn't nudged to submit one.
func (s *agentSession) setTaskLost() { s.mu.Lock(); s.taskLost = true; s.mu.Unlock() }

// taskDone reports whether the work item needs no (further) submit_result.
func (s *agentSession) taskDone() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.taskSubmitted || s.taskLost
}

// takeExtraRuns returns (and clears) the runs claimed during the last turn.
func (s *agentSession) takeExtraRuns() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := s.extraRuns
	s.extraRuns = nil
	return ids
}

// isAborted reports whether the current turn was cancelled by a user stop.
func (s *agentSession) isAborted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.aborted
}

// takeStopFollowup returns the stop message's text when it carried more than
// the bare stop word ("stop, check prod-a instead") — the caller runs it as a
// fresh turn once the old work is cancelled. Empty for a plain "stop".
func (s *agentSession) takeStopFollowup() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.stopText
	s.stopText = ""
	if t == "" {
		return ""
	}
	if _, rest := stopCommand(t); rest == "" {
		return ""
	}
	return t
}

// watchInterrupts claims queued follow-up runs every few seconds WHILE a turn
// runs (it is the turn's only claimer). Ordinary messages are buffered for
// injection at the next loop iteration; a stop command cancels the turn's
// context immediately — killing the in-flight model call, bash command, or
// approval wait — instead of waiting politely for the model to finish. Runs
// claimed here are completed by the caller when the turn ends.
func (s *agentSession) watchInterrupts(ctx context.Context, cancelTurn context.CancelFunc) {
	if s.claimTurn == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
		for {
			if ctx.Err() != nil {
				return // turn ended — stop claiming so nothing is orphaned
			}
			id, text, ok := s.claimTurn()
			if !ok {
				break
			}
			stop, _ := stopCommand(text)
			s.mu.Lock()
			s.extraRuns = append(s.extraRuns, id)
			if stop {
				s.aborted, s.stopText = true, text
				s.mu.Unlock()
				cancelTurn()
				return
			}
			s.interrupts = append(s.interrupts, text)
			s.mu.Unlock()
		}
	}
}

// slackMention matches encoded Slack mentions (and the "<@U…>:" sender prefix)
// so stop detection sees the words, not the markup.
var slackMention = regexp.MustCompile(`<@[^>]+>:?`)

// stopCommand reports whether a message is a stop/cancel order for the agent,
// and returns any instruction that follows the stop word ("stop, check prod-a
// instead" → rest != ""; a bare "stop"/"please stop"/"cancel that" → ""). It is
// deliberately conservative: only messages that LEAD with a stop word count —
// "can you stop the dev cluster?" is a task, not an abort.
func stopCommand(text string) (isStop bool, rest string) {
	t := strings.ToLower(slackMention.ReplaceAllString(text, " "))
	fields := strings.FieldsFunc(t, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == ',' || r == '.' || r == '!' || r == ';' || r == ':'
	})
	i := 0
	for i < len(fields) && (fields[i] == "please" || fields[i] == "ok" || fields[i] == "okay" || fields[i] == "hey" || fields[i] == "no") {
		i++
	}
	if i >= len(fields) {
		return false, ""
	}
	switch fields[i] {
	case "stop", "cancel", "abort", "halt":
	default:
		return false, ""
	}
	after := fields[i+1:]
	for len(after) > 0 {
		switch after[0] {
		case "please", "that", "it", "now", "everything", "all", "working", "this":
			after = after[1:]
		default:
			return true, strings.Join(after, " ")
		}
	}
	return true, ""
}

func newAgentSession(systemPrompt string) *agentSession {
	sys := strings.TrimSpace(systemPrompt)
	if sys == "" {
		sys = "You are a cloud operations assistant."
	}
	// The Claude Code harness brings its own tools and limits, so the notes
	// about the built-in bash tool are swapped for harness ones (harness.go).
	harnessed := harnessName() != ""
	notes := []string{
		"You are running inside an isolated, ephemeral Linux container. You have a `bash` tool to run shell commands here.",
	}
	if harnessed {
		notes = harnessNotes()
	}
	notes = append(notes, "Today's date is "+time.Now().UTC().Format("Monday, January 2, 2006")+" (UTC).")
	for _, cli := range []string{"gcloud", "aws", "az"} {
		if haveCLI(cli) {
			notes = append(notes, "The `"+cli+"` CLI is installed and already authenticated via mounted credentials.")
		}
	}
	for _, d := range manifestDescriptions() {
		if d != "" {
			notes = append(notes, "Available secret: "+d)
		}
	}
	taskMode := taskTrigger() != ""
	if taskMode {
		notes = append(notes, taskNotes(!harnessed)...)
	} else {
		if !harnessed {
			notes = append(notes, bashLimitNote)
		}
		notes = append(notes, chatNotes()...)
		if !harnessed {
			notes = append(notes, readOnlyChatNote)
		}
	}
	sys = sys + "\n\n" + strings.Join(notes, "\n")
	return buildSession(sys, taskMode)
}

// bashLimitNote describes the built-in bash tool's limits (not the harness's).
const bashLimitNote = "Bash commands are killed after 90 seconds and long output is truncated — use non-interactive flags, and narrow output with grep/head/--format instead of dumping everything."

// readOnlyChatNote is the built-in loop's default caution. A harnessed coding
// agent is there to change things, so it gets its own guidance instead.
const readOnlyChatNote = "Prefer read-only commands. This is a chat thread — you may be asked follow-up questions."

// chatNotes are the Slack-conversation persona notes (every non-task run).
func chatNotes() []string {
	return []string{
		"Before each slow or significant command, say in one short sentence what you're about to do. That narration is shown to the user as live progress while they wait.",
		"You are chatting in Slack. Format replies as Slack mrkdwn: *single asterisks* for bold, _underscores_ for italic, `backticks` for code, ``` fenced blocks ``` for command output, and simple - bullets. NEVER use Markdown headers (#), **double asterisks**, or tables — they render as literal characters in Slack. Messages may arrive prefixed with the sender's Slack id (`<@U…>:`), and you can mention a user the same way.",
		"You are ONE PARTICIPANT in a team conversation, not its owner. The humans in the thread also talk to EACH OTHER: if the latest message is addressed to another person, is two people coordinating between themselves, or otherwise needs nothing from you, reply with exactly " + noReply + " (nothing else — no formatting, no token-usage line) and no message will be posted.",
		"SCOPE: do exactly what you were asked, then stop. An idea someone floats in passing (\"this could also help us consolidate X\") is context, NOT a task — do not start on it, do not draft a plan for it, and do not request credentials for it. If you think you could help with something nobody assigned you, offer it in ONE short sentence at most, and drop it unless someone explicitly says yes.",
		"Never begin multi-step work (inventories, audits, designs, migrations) on your own initiative. Say what you would do in a sentence or two and wait for an explicit go-ahead before doing any of it.",
		"Answer the specific question that was asked, concisely. Do not append capability menus, offers of other things you could look into, or plans for work beyond the question.",
		"If a message arrives mid-task (marked as a new Slack message in the tool results), deal with it FIRST — it may correct, narrow, or cancel what you're doing. A newer instruction always outranks your current plan.",
		"When a user says stop, your in-flight work is cancelled for you. Afterwards, acknowledge in ONE short line and wait for direction — do NOT resume or re-plan the cancelled work unless someone asks again.",
		"If a task you were asked to do needs a credential you don't have (a cloud key, an API token), DON'T give up — call the `request_secret` tool. It DMs the user a secure link to provide it, then writes it to a file in this container so you can use it.",
		"CREDENTIAL REQUESTS INTERRUPT HUMANS: request_secret DMs a user or pings the secret's approvers. Only call it when the credential is required for a task someone explicitly asked YOU to do — never speculatively, never \"in parallel\" for a side idea, and never just because a credential is listed as available.",
		"IMPORTANT: if you already requested a secret and the user now says they've added it / asks you to check, call `request_secret` AGAIN with the same name — that installs the value. Do NOT use bash to look for it; the value is only pulled into the container by request_secret.",
		"You CAN run recurring work, even though this container is ephemeral: kube-claw has a scheduler that re-invokes you at a cron time. When a user asks for something \"every day / weekly / on a schedule,\" call `create_schedule` — do NOT say you're unable to run scheduled work. The schedule you create is DISABLED until a human approves it (they get a DM + a dashboard link), so tell the user it needs their approval before it starts. Each scheduled run is a FRESH invocation with no memory of this thread, so write the schedule's `prompt` self-contained. Use `list_schedules` to see or check on your schedules. (You can propose and inspect schedules, but you cannot enable or delete them — that's a human/admin action.)",
		"When the user wants a document they can take OUT of Slack — a design doc to hand to a coding agent, a runbook, a spec — write it as full Markdown (headers/tables are fine there; the Slack-formatting rule applies only to chat replies) and call `publish_document`. It returns a time-bound share link. In your reply, always give the link, state plainly when it expires (the tool tells you), and mention that saying \"reshare\" here gets a fresh link. If the user asks to reshare a link, call `publish_document` again with that document's `artifact_id` — or, if you don't have the id (published before your pod started), pass the OLD share link from the thread as `share_url` (works even expired), or call `list_documents` to find the id by title. Published documents are stored durably and are ALWAYS recoverable one of these ways — never regenerate a published document from scratch, and never resend its content on a reshare.",
	}
}

// buildSession assembles the session's model, tools, and controller binding
// around a finished system prompt.
func buildSession(sys string, taskMode bool) *agentSession {
	model := anthropic.ModelClaudeOpus4_8
	if m := os.Getenv("CLAW_MODEL"); m != "" {
		model = anthropic.Model(m)
	}

	bashTool := anthropic.ToolParam{
		Name:        "bash",
		Description: anthropic.String("Run a shell command in the container; returns combined stdout+stderr. Commands are killed after 90s and output beyond ~8KB is truncated in the middle — narrow output with grep/head/--format. Prefer read-only commands; never run interactive ones."),
		InputSchema: anthropic.ToolInputSchemaParam{
			Properties: map[string]any{
				"command": map[string]any{"type": "string", "description": "The shell command to run"},
			},
			Required: []string{"command"},
		},
	}
	reqSecretTool := anthropic.ToolParam{
		Name: "request_secret",
		Description: anthropic.String("Request AND retrieve a credential. If the secret already exists but you're not " +
			"granted access, this opens an access request that the secret's approvers must approve in Slack (your `reason` " +
			"is shown to them). If it doesn't exist, the user is DMed a one-time link to provide it. Once approved/provided, " +
			"call this AGAIN with the same name to install it — the value is written to a file, the env var is set, and the " +
			"path is returned. This tool is the ONLY way to get the value into the container; do NOT bash-check for it. " +
			"Every request interrupts a human (a DM or an approver ping): only call it when the credential is required for " +
			"a task a user explicitly asked you to do, never speculatively."),
		InputSchema: anthropic.ToolInputSchemaParam{
			Properties: map[string]any{
				"name":        map[string]any{"type": "string", "description": "secret name (use the EXACT name if it's listed as available to you), e.g. gcp-billing-readonly"},
				"description": map[string]any{"type": "string", "description": "what the secret is and how you'll use it"},
				"reason":      map[string]any{"type": "string", "description": "WHY you need it for this task and WHO it's for — shown to the approver so they can make an informed call"},
				"env_var": map[string]any{"type": "string", "description": "OPTIONAL: the env var that should point at the credential file, " +
					"e.g. GOOGLE_APPLICATION_CREDENTIALS for a GCP service-account key, AWS_SHARED_CREDENTIALS_FILE for AWS. " +
					"Set GOOGLE_APPLICATION_CREDENTIALS for GCP keys and I'll also activate it for the gcloud CLI. Leave empty to just get the file path."},
			},
			Required: []string{"name", "description", "reason"},
		},
	}
	publishDocTool := anthropic.ToolParam{
		Name: "publish_document",
		Description: anthropic.String("Publish a Markdown document (a design doc, spec, runbook) and get back a TIME-BOUND " +
			"share link the user can hand to tools outside Slack (the URL serves the raw markdown). The result tells you the " +
			"exact expiry — always repeat the link AND its expiry in your reply, and note that the user can say \"reshare\" " +
			"in this thread for a fresh link. To reshare an expired/old link, call this again with NO markdown and either the " +
			"returned artifact_id or (when you don't have the id) the OLD share link as share_url — the stored document is " +
			"relinked as-is (documents are immutable; to change content, publish a new document instead). Published documents " +
			"are stored durably: use list_documents to find one, never regenerate it."),
		InputSchema: anthropic.ToolInputSchemaParam{
			Properties: map[string]any{
				"title":       map[string]any{"type": "string", "description": "short document title, e.g. \"Billing-alerts design\""},
				"markdown":    map[string]any{"type": "string", "description": "the full document as Markdown (omit when resharing)"},
				"artifact_id": map[string]any{"type": "string", "description": "OPTIONAL: id of a previously published document to mint a fresh link for (revokes its old links)"},
				"share_url": map[string]any{"type": "string", "description": "OPTIONAL: a previous share link for the document (even expired) — " +
					"reshare handle for when you don't have the artifact_id, e.g. a link quoted earlier in this thread"},
			},
			Required: []string{"title"},
		},
	}
	switchModelTool := anthropic.ToolParam{
		Name: "switch_model",
		Description: anthropic.String("Switch THIS conversation to another configured model, or list what's available. " +
			"Call with no arguments to see the registry (names, providers, notes). Call with {\"model\":\"<name>\"} to " +
			"switch — it takes effect immediately (the rest of this reply included), persists for this thread, and is " +
			"audited. Only models an operator registered in the admin UI are reachable. Use it when a user asks for a " +
			"different / smarter / cheaper / self-hosted model."),
		InputSchema: anthropic.ToolInputSchemaParam{
			Properties: map[string]any{
				"model": map[string]any{"type": "string", "description": "registered model name to switch to; omit to list the options"},
			},
		},
	}
	listDocsTool := anthropic.ToolParam{
		Name: "list_documents",
		Description: anthropic.String("List the documents published in THIS conversation (artifact_id, title, published date). " +
			"Documents are stored durably — even ones published before your pod started. Use this to find the artifact_id for a " +
			"publish_document reshare instead of regenerating a document you can't see."),
		InputSchema: anthropic.ToolInputSchemaParam{Properties: map[string]any{}},
	}
	registerSecretTool := anthropic.ToolParam{
		Name: "register_secret",
		Description: anthropic.String("Create a NEW named secret in kube-claw and get a ONE-TIME intake link where the user " +
			"pastes the value themselves — you and the chat never see it. The user you're talking to becomes the secret's " +
			"approver. Use when someone wants to hand kube-claw a credential to keep (API tokens, deploy keys). Reply with the " +
			"link and note it is one-time. (Distinct from request_secret, which asks to USE an existing secret in this run.)"),
		InputSchema: anthropic.ToolInputSchemaParam{
			Properties: map[string]any{
				"name":        map[string]any{"type": "string", "description": "secret name, e.g. gcp-billing-readonly (lowercase, dashes)"},
				"description": map[string]any{"type": "string", "description": "what the secret is and what it will be used for"},
			},
			Required: []string{"name"},
		},
	}
	announceChanTool := anthropic.ToolParam{
		Name: "set_release_announce_channel",
		Description: anthropic.String("Set (or clear) the management channel where kube-claw announces new releases and upgrade " +
			"events (available/applied/rolled back). Pass the Slack channel ID: when the user names a channel like #ops, the " +
			"message text carries it encoded as <#C0123ABCD|ops> — use the C… id inside. Pass an empty channel to stop " +
			"announcements. Only the upgrade admin may change this; remind the user the bot must be invited to the channel."),
		InputSchema: anthropic.ToolInputSchemaParam{
			Properties: map[string]any{
				"channel": map[string]any{"type": "string", "description": "Slack channel id (C…), or \"\" to stop announcing"},
			},
			Required: []string{"channel"},
		},
	}
	createScheduleTool := anthropic.ToolParam{
		Name: "create_schedule",
		Description: anthropic.String("PROPOSE a recurring run of yourself: at each cron occurrence you are re-invoked " +
			"with `prompt` as the message and your answer is posted to the current channel. Use this when a user asks you to " +
			"do something \"every day / weekly / on a schedule.\" The schedule is created DISABLED and the user is DM'd an " +
			"approval link — nothing runs until a human enables it in the dashboard. Tell the user it needs their approval to " +
			"start. `cron` is standard 5-field UTC (minute hour day month weekday), e.g. '0 13 * * *' = 13:00 UTC daily " +
			"(convert the user's local time to UTC yourself and state the UTC time back to them)."),
		InputSchema: anthropic.ToolInputSchemaParam{
			Properties: map[string]any{
				"cron":   map[string]any{"type": "string", "description": "standard 5-field cron in UTC, e.g. '0 13 * * *'"},
				"prompt": map[string]any{"type": "string", "description": "the instruction to run at each occurrence — write it self-contained, as if sent fresh (it won't have this conversation's context)"},
			},
			Required: []string{"cron", "prompt"},
		},
	}
	listSchedulesTool := anthropic.ToolParam{
		Name:        "list_schedules",
		Description: anthropic.String("List your own recurring schedules (cron, prompt, channel, and whether each is enabled or still awaiting approval). Read-only. Use it to answer \"what do I have scheduled?\" or to check whether a schedule you proposed has been approved."),
		InputSchema: anthropic.ToolInputSchemaParam{Properties: map[string]any{}},
	}
	tools := []anthropic.ToolUnionParam{{OfTool: &bashTool}, {OfTool: &reqSecretTool}, {OfTool: &publishDocTool},
		{OfTool: &listDocsTool}, {OfTool: &registerSecretTool}, {OfTool: &announceChanTool},
		{OfTool: &createScheduleTool}, {OfTool: &listSchedulesTool}, {OfTool: &switchModelTool}}
	if taskMode {
		tools = taskTools(tools)
	}
	return &agentSession{
		client:        anthropic.NewClient(), // reads ANTHROPIC_API_KEY
		model:         model,
		envModel:      model,
		sys:           sys,
		tools:         tools,
		taskMode:      taskMode,
		controllerURL: os.Getenv("CLAW_CONTROLLER_URL"),
		runID:         os.Getenv("CLAW_RUN_ID"),
		agentName:     os.Getenv("CLAW_AGENT_NAME"),
	}
}

// loadAvailableSecrets appends the secrets the agent can request/retrieve (names
// + descriptions, never values) to the system prompt, so it uses an existing key
// by name instead of asking the user for a new one.
func (s *agentSession) loadAvailableSecrets(ctx context.Context) {
	if s.controllerURL == "" || s.currentRunID() == "" || os.Getenv("CLAW_TOKEN") == "" {
		return
	}
	url := fmt.Sprintf("%s/v1/runs/%s/available-secrets", s.controllerURL, s.currentRunID())
	resp, err := authedDo(ctx, http.MethodGet, url, nil)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var out struct {
		Secrets []struct{ Name, Description, Type string }
	}
	if json.NewDecoder(resp.Body).Decode(&out) != nil || len(out.Secrets) == 0 {
		return
	}
	var b strings.Builder
	b.WriteString("\n\nCredentials already registered and available to you — call request_secret with the EXACT name to install and use one (if the value was already provided, it installs instantly with no user prompt):\n")
	fed := false
	for _, sc := range out.Secrets {
		switch sc.Type {
		case kindGCP:
			fed = true
			fmt.Fprintf(&b, "- %s [Google Cloud, keyless]: %s\n", sc.Name, sc.Description)
		case "oidc-token":
			fed = true
			fmt.Fprintf(&b, "- %s [federated token]: %s\n", sc.Name, sc.Description)
		default:
			fmt.Fprintf(&b, "- %s: %s\n", sc.Name, sc.Description)
		}
	}
	if fed {
		b.WriteString("Credentials marked keyless/federated are short-lived tokens, not keys: prefer them over a key for the same cloud, leave env_var empty (they set their own env and sign gcloud in), and never ask the user to paste a key for them.\n")
	}
	s.sys += b.String()
}

// loadHistory seeds the session with the thread's prior turns from the controller
// so a cold-start pod (warm pod idled out) still remembers the conversation. A
// no-op for a brand-new thread. Called once at pod start, before the first turn.
func (s *agentSession) loadHistory(ctx context.Context, sessionID string) {
	if s.controllerURL == "" || sessionID == "" || os.Getenv("CLAW_TOKEN") == "" {
		return
	}
	url := fmt.Sprintf("%s/v1/sessions/%s/history", s.controllerURL, sessionID)
	resp, err := authedDo(ctx, http.MethodGet, url, nil)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var out struct {
		Turns []struct{ Input, Output string }
	}
	if json.NewDecoder(resp.Body).Decode(&out) != nil {
		return
	}
	// Turns with an empty output are messages that never got their own reply
	// (coalesced into a later answer, or judged to need none). The API requires
	// user/assistant alternation, so fold each unanswered input into the NEXT
	// answered turn's user message — mirroring how the live turn saw them.
	var pending []string
	for _, t := range out.Turns {
		// Stored outputs carry the Slack usage footer; strip it so the replayed
		// conversation matches what a warm pod's history looks like — and so the
		// model doesn't learn to append footers (or worse, one to its NO_REPLY).
		ans := stripUsageFooter(t.Output)
		if ans == "" {
			pending = append(pending, t.Input)
			continue
		}
		in := t.Input
		if len(pending) > 0 {
			in = strings.Join(append(pending, in), "\n\n")
			pending = nil
		}
		s.messages = append(s.messages,
			anthropic.NewUserMessage(anthropic.NewTextBlock(in)),
			anthropic.NewAssistantMessage(anthropic.NewTextBlock(ans)))
	}
	// Trailing unanswered messages have no answered turn to ride with; a
	// synthetic ack keeps the alternation valid without inventing an answer.
	if len(pending) > 0 {
		s.messages = append(s.messages,
			anthropic.NewUserMessage(anthropic.NewTextBlock(strings.Join(pending, "\n\n"))),
			anthropic.NewAssistantMessage(anthropic.NewTextBlock("(These messages were acknowledged without a direct reply.)")))
	}
	if len(out.Turns) > 0 {
		fmt.Printf("claw-runner: replayed %d prior turn(s) for session %s\n", len(out.Turns), sessionID)
	}
}

// turn runs one user message to a final answer, executing bash tool calls along
// the way. History accumulates on the session for the next turn.
func (s *agentSession) turn(ctx context.Context, userText string) (string, error) {
	if s.harness != nil {
		return s.harnessTurn(ctx, userText)
	}
	s.compactHistory()
	s.messages = append(s.messages, anthropic.NewUserMessage(anthropic.NewTextBlock(userText)))
	s.turnInTokens, s.turnOutTokens = 0, 0
	s.holdThinking = false // a fresh turn's history ends on a user message — thinking is safe again
	s.refreshModelConfig(ctx)
	adaptive := anthropic.ThinkingConfigAdaptiveParam{}

	// Everything in this turn — model calls, bash, approval waits, heartbeat —
	// runs under tctx so a user "stop" cancels it all at once. The watcher is
	// the turn's only claimer of queued messages. It runs under its OWN child
	// context so the settle path can quiesce it — stop it and WAIT for any
	// in-flight claim to finish — without cancelling the turn: a cancelled
	// claim HTTP request could commit server-side and orphan the run, and a
	// claim that lands after the final interrupt drain must re-enter the loop,
	// not ride out silently with a stale answer.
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

	// Heartbeat: for turns that run long, post in-thread progress on a backoff
	// schedule summarizing what the agent has been doing, so a slow operation
	// isn't silent — and isn't a black box.
	s.resetActivity()
	go s.heartbeat(tctx)

	var final []string
	for { // the turn's ctx deadline (see main.go) bounds the agentic loop
		markCacheBreakpoint(s.messages)
		params := anthropic.MessageNewParams{
			Model:     s.model,
			MaxTokens: s.maxOutputTokens(),
			System: []anthropic.TextBlockParam{
				// Breakpoint here caches the tools + system prefix across calls.
				{Text: s.sys, CacheControl: anthropic.NewCacheControlEphemeralParam()},
			},
			Tools:    s.tools,
			Messages: s.messages,
		}
		if !s.holdThinking {
			params.Thinking = anthropic.ThinkingConfigParamUnion{OfAdaptive: &adaptive}
		}
		resp, err := s.callModel(tctx, params)
		if err != nil {
			// A user stop cancelled tctx mid-call: close the turn cleanly with a
			// short acknowledgement instead of surfacing a cancellation error.
			if s.isAborted() {
				return s.finishAbort(), nil
			}
			return "", err
		}
		s.servedModel = string(resp.Model)
		s.turnInTokens += resp.Usage.InputTokens + resp.Usage.CacheCreationInputTokens + resp.Usage.CacheReadInputTokens
		s.turnOutTokens += resp.Usage.OutputTokens
		s.messages = append(s.messages, resp.ToParam())

		var turn []string
		var toolResults []anthropic.ContentBlockParamUnion
		for _, block := range resp.Content {
			switch v := block.AsAny().(type) {
			case anthropic.TextBlock:
				if t := strings.TrimSpace(v.Text); t != "" {
					turn = append(turn, t)
				}
			case anthropic.ToolUseBlock:
				result := s.dispatchTool(tctx, v.Name, []byte(v.JSON.Input.Raw()))
				toolResults = append(toolResults, anthropic.NewToolResultBlock(block.ID, result, false))
			}
		}
		if len(turn) > 0 {
			final = turn
			// Between tool calls the newest narration is the best progress signal.
			if len(toolResults) > 0 {
				s.setStep(turn[len(turn)-1])
			}
		}
		if resp.StopReason == anthropic.StopReasonToolUse {
			// Messages that arrived while tools ran ride along with the results, so
			// a correction ("actually, skip that") lands before more work happens.
			for _, t := range s.takeInterrupts() {
				toolResults = append(toolResults, anthropic.NewTextBlock(
					"[A new Slack message arrived while you were working — handle it before continuing; it may change or cancel the current task]\n"+t))
			}
			s.messages = append(s.messages, anthropic.NewUserMessage(toolResults...))
			continue
		}
		if resp.StopReason == anthropic.StopReasonMaxTokens {
			// Cut off by the output limit — don't present a truncated reply as the
			// answer. Completed tool calls (if any) still ran; feed their results
			// back, otherwise nudge the model to pick up where it stopped.
			if len(toolResults) > 0 {
				s.messages = append(s.messages, anthropic.NewUserMessage(toolResults...))
			} else {
				s.messages = append(s.messages, anthropic.NewUserMessage(anthropic.NewTextBlock(
					"(Your reply was cut off by the output limit — continue where you left off, and keep it brief.)")))
			}
			continue
		}
		// The model finished — but if messages arrived in the meantime, this
		// answer may already be stale ("don't worry about that"). Hold it back,
		// show the model what just came in, and let it reply once, current.
		// (The draft stays in history, so nothing it found is lost.)
		injectStale := func(texts []string) {
			blocks := make([]anthropic.ContentBlockParamUnion, 0, len(texts))
			for _, t := range texts {
				blocks = append(blocks, anthropic.NewTextBlock(
					"[A new Slack message arrived before your reply above was posted — it was NOT posted. Write a fresh reply that answers this first and keeps only the still-relevant parts.]\n"+t))
			}
			s.messages = append(s.messages, anthropic.NewUserMessage(blocks...))
		}
		if texts := s.takeInterrupts(); len(texts) > 0 {
			injectStale(texts)
			continue
		}
		// Nothing pending — but the watcher may be MID-CLAIM right now, and a
		// message it lands after the drain above must not settle unseen.
		// Quiesce it, then re-check; only a drained-and-quiet turn may finish.
		quiesce()
		if s.isAborted() {
			return s.finishAbort(), nil
		}
		if texts := s.takeInterrupts(); len(texts) > 0 {
			injectStale(texts)
			startWatcher()
			continue
		}
		// A queue task that ends without recording a result gets ONE reminder;
		// after that the controller settles it (retry or route to a human).
		if s.taskMode && !s.taskDone() && !s.submitNudged {
			s.submitNudged = true
			s.messages = append(s.messages, anthropic.NewUserMessage(anthropic.NewTextBlock(submitNudge)))
			startWatcher()
			continue
		}
		break
	}
	answer := strings.Join(final, "\n\n")
	if answer == "" {
		return "", fmt.Errorf("agent produced no text answer")
	}
	// The agent judged the message wasn't for it — suppress the reply entirely
	// (the sentinel is the whole answer; ignore any narration before it).
	if isNoReply(final[len(final)-1]) {
		return noReply, nil
	}
	return s.withUsageFooter(answer), nil
}

// isNoReply reports whether a final text is the NO_REPLY sentinel. The model
// sometimes decorates the sentinel — a mimicked usage footer (learned from
// replayed history), italics — so compare after stripping those, or the literal
// sentinel ends up posted to the thread.
func isNoReply(text string) bool {
	return strings.Trim(strings.TrimSpace(stripUsageFooter(text)), "*_` ") == noReply
}

// withUsageFooter tags a reply with the turn's token usage. The pod's first
// reply also carries the agent picked to service this thread and the model
// actually served (per the API response, not the requested constant) — those
// re-appearing mid-thread = pod restart.
func (s *agentSession) withUsageFooter(answer string) string {
	usage := fmt.Sprintf("tokens: %s in · %s out", fmtTokens(s.turnInTokens), fmtTokens(s.turnOutTokens))
	if !s.modelTagged && s.servedModel != "" {
		if s.agentName != "" {
			answer += fmt.Sprintf("\n\n_agent: %s · model: %s · %s_", s.agentName, s.servedModel, usage)
		} else {
			answer += fmt.Sprintf("\n\n_model: %s · %s_", s.servedModel, usage)
		}
		s.modelTagged = true
	} else {
		answer += fmt.Sprintf("\n\n_%s_", usage)
	}
	return answer
}

// dispatchTool runs one tool call by name and returns its result text. The
// built-in loop calls it for every tool_use block; the Claude Code harness
// reaches the same kube-claw tools through the local MCP endpoint (which never
// offers bash — the harness has its own shell). An unknown name is bash, as it
// always was here.
func (s *agentSession) dispatchTool(ctx context.Context, name string, raw []byte) string {
	switch name {
	case "request_secret":
		var in struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			Reason      string `json:"reason"`
			EnvVar      string `json:"env_var"`
		}
		_ = json.Unmarshal(raw, &in)
		s.setStep("Requesting credential " + in.Name + "…")
		return s.requestSecret(ctx, in.Name, in.Description, in.Reason, in.EnvVar)
	case "switch_model":
		var in struct {
			Model string `json:"model"`
		}
		_ = json.Unmarshal(raw, &in)
		return s.switchModel(ctx, in.Model)
	case "publish_document":
		var in struct {
			Title      string `json:"title"`
			Markdown   string `json:"markdown"`
			ArtifactID string `json:"artifact_id"`
			ShareURL   string `json:"share_url"`
		}
		_ = json.Unmarshal(raw, &in)
		s.setStep("Publishing document \"" + in.Title + "\"…")
		return s.publishDocument(ctx, in.Title, in.Markdown, in.ArtifactID, in.ShareURL)
	case "list_documents":
		s.setStep("Listing published documents…")
		return s.listDocuments(ctx)
	case "register_secret":
		var in struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		}
		_ = json.Unmarshal(raw, &in)
		s.setStep("Creating secret " + in.Name + "…")
		return s.registerSecret(ctx, in.Name, in.Description)
	case "set_release_announce_channel":
		var in struct {
			Channel string `json:"channel"`
		}
		_ = json.Unmarshal(raw, &in)
		s.setStep("Updating the release announcement channel…")
		return s.setAnnounceChannel(ctx, in.Channel)
	case "create_schedule":
		var in struct {
			Cron   string `json:"cron"`
			Prompt string `json:"prompt"`
		}
		_ = json.Unmarshal(raw, &in)
		s.setStep("Proposing a schedule (" + in.Cron + " UTC)…")
		return s.createSchedule(ctx, in.Cron, in.Prompt)
	case "list_schedules":
		s.setStep("Listing schedules…")
		return s.listSchedules(ctx)
	case "submit_result":
		var in struct {
			Output  json.RawMessage `json:"output"`
			Outcome string          `json:"outcome"`
		}
		_ = json.Unmarshal(raw, &in)
		s.setStep("Submitting the result to Streams…")
		return s.submitResult(ctx, in.Output, in.Outcome)
	case "post_update":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(raw, &in)
		s.setStep("Posting an update to the work item's thread…")
		return s.postUpdate(ctx, in.Text)
	case "ask_question":
		var in struct {
			Question string `json:"question"`
		}
		_ = json.Unmarshal(raw, &in)
		s.setStep("Asking in the work item's thread and waiting for a reply…")
		return s.askQuestion(ctx, in.Question)
	case "read_thread":
		s.setStep("Reading the work item's thread…")
		return s.readThread(ctx)
	default: // bash
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(raw, &in)
		// The running command is what the heartbeat reports — it's always
		// current, unlike narration text (which may be a conclusion).
		s.setStep("Running `" + firstLine([]byte(in.Command)) + "`…")
		// The run's own short-lived Streams token (if any) is refreshed here and
		// exists only in this subprocess's environment.
		return runBash(ctx, in.Command, s.streamsEnv(ctx)...)
	}
}

// finishAbort closes out a turn cancelled by a user stop. The history may end
// with tool calls whose results never arrived — the API rejects a conversation
// with dangling tool_use blocks, so each one gets a synthetic "(cancelled)"
// result — and a short acknowledgement becomes both the turn's answer and the
// assistant's last message, keeping history and Slack consistent.
func (s *agentSession) finishAbort() string {
	if n := len(s.messages); n > 0 && s.messages[n-1].Role == anthropic.MessageParamRoleAssistant {
		var results []anthropic.ContentBlockParamUnion
		for _, block := range s.messages[n-1].Content {
			if tu := block.OfToolUse; tu != nil {
				results = append(results, anthropic.NewToolResultBlock(tu.ID, "(cancelled — the user said stop)", false))
			}
		}
		if len(results) > 0 {
			s.messages = append(s.messages, anthropic.NewUserMessage(results...))
		}
	}
	const ack = "🛑 Stopped — I've cancelled what I was doing."
	s.messages = append(s.messages, anthropic.NewAssistantMessage(anthropic.NewTextBlock(ack)))
	return ack
}

// markCacheBreakpoint keeps exactly one ephemeral cache breakpoint on the newest
// cacheable content block, clearing older ones, so each model call reuses the
// previous call's cached prefix instead of re-reading the whole conversation.
// (The system prompt carries its own breakpoint; the API allows four total.)
func markCacheBreakpoint(messages []anthropic.MessageParam) {
	newest := true
	for i := len(messages) - 1; i >= 0; i-- {
		for j := len(messages[i].Content) - 1; j >= 0; j-- {
			cc := messages[i].Content[j].GetCacheControl()
			if cc == nil {
				continue // block type without cache_control (e.g. thinking)
			}
			if newest {
				*cc = anthropic.NewCacheControlEphemeralParam()
				newest = false
			} else {
				*cc = anthropic.CacheControlEphemeralParam{}
			}
		}
	}
}

// compactHistory trims bulky tool results in older turns so a long-lived warm
// session doesn't grow without bound. The recent tail stays intact; old tool
// output is rarely needed verbatim and each turn's text answer survives in full.
func (s *agentSession) compactHistory() {
	const keepRecent = 16     // messages left untouched at the tail
	const keepPerResult = 500 // bytes retained of each older tool result
	if len(s.messages) <= keepRecent {
		return
	}
	for i := range s.messages[:len(s.messages)-keepRecent] {
		for _, block := range s.messages[i].Content {
			tr := block.OfToolResult
			if tr == nil {
				continue
			}
			for k := range tr.Content {
				if txt := tr.Content[k].OfText; txt != nil && len(txt.Text) > keepPerResult {
					txt.Text = txt.Text[:keepPerResult] + "\n…(older tool output trimmed)"
				}
			}
		}
	}
}

// maxOutputTokens is the per-call output cap: the registry's per-model value
// when set, else the 32k Anthropic default. The OpenAI adapter reads the
// registry value directly and omits the cap entirely when unset (openai.go).
func (s *agentSession) maxOutputTokens() int64 {
	if s.modelMaxTokens > 0 {
		return int64(s.modelMaxTokens)
	}
	return 32000
}

// callModel calls Claude with visible retry-with-backoff: on a (usually transient,
// e.g. network/DNS) failure it posts "…retrying in Xs…" to the thread and waits,
// up to a few attempts, before giving up so the caller can report a clean failure.
func (s *agentSession) callModel(ctx context.Context, params anthropic.MessageNewParams) (*anthropic.Message, error) {
	backoffs := []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second}
	var lastErr error
	for attempt := 0; ; attempt++ {
		resp, err := s.streamModel(ctx, params)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		// The turn itself was cancelled (user stop / deadline) — not a model
		// failure. Bail without retries or a spurious "retrying…" post.
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		fmt.Fprintf(os.Stderr, "claw-runner: model call attempt %d failed: %v\n", attempt+1, err)
		// Only transient failures are worth retrying. A 400/401/403 is permanent —
		// retrying spams the thread with "retrying…" for a request that can't succeed.
		var apiErr *anthropic.Error
		if errors.As(err, &apiErr) && !retryableStatus(apiErr.StatusCode) {
			return nil, lastErr
		}
		var provErr *httpStatusError
		if errors.As(err, &provErr) && !retryableStatus(provErr.code) {
			return nil, lastErr
		}
		if attempt >= len(backoffs) {
			return nil, lastErr
		}
		wait := backoffs[attempt]
		s.postProgress(ctx, fmt.Sprintf("⚠️ That request to the model failed (%s) — retrying in %ds… (attempt %d of %d)",
			shortErr(err), int(wait.Seconds()), attempt+2, len(backoffs)+1))
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

// streamModel makes one model call over a stream and accumulates the events
// into a complete Message (text, tool_use, and thinking blocks included).
// Streaming is REQUIRED at our max_tokens: the API rejects non-streaming
// requests that could outlive its 10-minute generation cap ("streaming is
// required for operations that may take longer than 10 minutes").
func (s *agentSession) streamModel(ctx context.Context, params anthropic.MessageNewParams) (*anthropic.Message, error) {
	if s.modelProvider == "openai" {
		return s.openaiStream(ctx, params)
	}
	stream := s.client.Messages.NewStreaming(ctx, params)
	msg := anthropic.Message{}
	for stream.Next() {
		if err := msg.Accumulate(stream.Current()); err != nil {
			return nil, err
		}
	}
	if err := stream.Err(); err != nil {
		return nil, err
	}
	return &msg, nil
}

// fmtTokens renders a token count compactly for the reply footer (837, 45.2k, 1.3M).
// usageFooterLine matches one usage-footer line — the `_tokens: 15.9k in · 8
// out_` / `_agent: general · model: … · tokens: …_` tail that turn() appends to
// every posted reply, with the markup optional so it also catches a model
// MIMICKING the footer after seeing it in replayed history.
var usageFooterLine = regexp.MustCompile(`^_?(agent: [^·\n]+ · )?(model: [^·\n]+ · )?tokens: [\d.,]+[kM]? in · [\d.,]+[kM]? out_?$`)

// stripUsageFooter removes trailing usage-footer lines from an answer. Used on
// replayed history (the footer is Slack presentation, not conversation — left
// in, the model learns to imitate it) and on the noReply sentinel check (a
// mimicked footer must not turn a NO_REPLY into a posted message).
func stripUsageFooter(s string) string {
	for {
		s = strings.TrimRight(s, " \t\n")
		i := strings.LastIndex(s, "\n")
		if !usageFooterLine.MatchString(strings.TrimSpace(s[i+1:])) {
			return s
		}
		if i < 0 {
			return ""
		}
		s = s[:i]
	}
}

func fmtTokens(n int64) string {
	switch {
	case n >= 1_000_000:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(n)/1_000_000), ".0") + "M"
	case n >= 1_000:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(n)/1_000), ".0") + "k"
	default:
		return fmt.Sprintf("%d", n)
	}
}

// retryableStatus reports whether an API error status is worth retrying
// (timeouts, rate limits, server-side errors — not client errors like 400/401).
func retryableStatus(code int) bool {
	switch code {
	case 408, 429, 500, 502, 503, 504, 529:
		return true
	}
	return false
}

// shortErr maps a raw error to a short, human phrase for status messages.
func shortErr(err error) string {
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "no such host"), strings.Contains(s, "dial tcp"), strings.Contains(s, "lookup "):
		return "network/DNS issue"
	case strings.Contains(s, "deadline"), strings.Contains(s, "timeout"):
		return "timeout"
	case strings.Contains(s, "connection refused"), strings.Contains(s, "connection reset"):
		return "connection dropped"
	case strings.Contains(s, "429"), strings.Contains(s, "rate"), strings.Contains(s, "overloaded"), strings.Contains(s, "529"):
		return "rate-limited/overloaded"
	default:
		return "temporary error"
	}
}

// progressMessage builds the heartbeat text: what the agent is doing right now,
// plus a short recap of the steps it already took this turn — so a long task
// reads as a summary of work rather than a single opaque line.
func (s *agentSession) progressMessage() string {
	current, done := s.activitySummary()
	clip := func(t string) string {
		if len(t) > 200 {
			return t[:200] + "…"
		}
		return t
	}
	var b strings.Builder
	if current != "" {
		b.WriteString("⏳ " + clip(current))
	} else {
		b.WriteString("⏳ Still working on it…")
	}
	if len(done) > 0 {
		b.WriteString("\n_So far:_")
		for _, d := range done {
			b.WriteString("\n• " + clip(d))
		}
	}
	return b.String()
}

// heartbeat posts an in-thread progress update on an exponential-backoff schedule
// while a turn runs long, so slow operations report what they're doing instead of
// going silent — without spamming the thread on a genuinely long task. Intervals
// double from 1m: posts land at 1m, 2m, 4m, then every 4m after. The first post is
// at ~60s, so quick turns stay clean.
func (s *agentSession) heartbeat(ctx context.Context) {
	if s.controllerURL == "" || s.currentRunID() == "" {
		return
	}
	const (
		firstInterval = 60 * time.Second
		maxInterval   = 4 * time.Minute
	)
	interval := firstInterval
	lastPosted := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
			// Never post the same update twice in a row: when nothing has changed
			// (e.g. a long wait on an approval), a repeated "On it. Let me…" reads
			// like the agent re-announcing the same work every minute.
			if msg := s.progressMessage(); msg != lastPosted {
				s.postProgress(ctx, msg)
				lastPosted = msg
			}
			if interval < maxInterval {
				if interval *= 2; interval > maxInterval {
					interval = maxInterval
				}
			}
		}
	}
}

// postProgress sends an intermediate, in-thread status message (best-effort).
func (s *agentSession) postProgress(ctx context.Context, text string) {
	body, _ := json.Marshal(map[string]string{"text": text})
	url := fmt.Sprintf("%s/v1/runs/%s/progress", s.controllerURL, s.currentRunID())
	if resp, e := authedDo(ctx, http.MethodPost, url, body); e == nil {
		resp.Body.Close()
	}
}

// requestSecret asks the controller to collect a credential on demand: it DMs
// the user an intake link, then polls until the value is provided, writes it to
// the tmpfs secrets dir, and points $GOOGLE_APPLICATION_CREDENTIALS at it.
func (s *agentSession) requestSecret(ctx context.Context, name, description, reason, envVar string) string {
	if s.controllerURL == "" || s.currentRunID() == "" || os.Getenv("CLAW_TOKEN") == "" {
		return "request_secret is unavailable in this run (no controller binding)."
	}
	// Retrieve-first: if access is already granted + the value is present, install
	// it immediately. (Makes re-calling to "fetch" idempotent.)
	if f, ok := s.fetchRequested(ctx, name); ok {
		return s.install(ctx, name, f, envVar)
	}
	// Otherwise ask the controller: it provisions (DMs a link) or opens an access
	// request to the secret's approvers, depending on whether it exists/is granted.
	body, _ := json.Marshal(map[string]string{"name": name, "description": description, "reason": reason})
	resp, err := authedDo(ctx, http.MethodPost, fmt.Sprintf("%s/v1/runs/%s/request-secret", s.controllerURL, s.currentRunID()), body)
	if err != nil {
		return "Couldn't request the secret: " + err.Error()
	}
	// The controller reports who it actually DM'd ("notified") so the wait and
	// the timeout message below can say so — "waiting" with no visible ping
	// reads as a hang, and once meant the request had died silently.
	var out struct {
		Status   string   `json:"status"`
		Notified []string `json:"notified"`
		Granters []string `json:"granters"`
		Pending  bool     `json:"pending"`
	}
	if resp.StatusCode >= 300 {
		resp.Body.Close()
		return fmt.Sprintf("Couldn't request the secret: controller returned %s", resp.Status)
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()

	pinged := mentions(out.Notified)
	switch {
	case out.Status == "granted":
		s.setStep("Access to *" + name + "* is granted — fetching the value…")
	case out.Status == "provisioning" && len(out.Notified) > 0:
		s.setStep("Sent " + pinged + " a one-time link to provide *" + name + "* — waiting for the value…")
	case len(out.Notified) > 0:
		s.setStep("Asked " + pinged + " to approve access to *" + name + "* — waiting…")
	case out.Pending:
		s.setStep("An earlier access request for *" + name + "* is still pending with " + mentions(out.Granters) + " — waiting…")
	default:
		s.setStep("Waiting for access to *" + name + "*… (:warning: no Slack ping was sent)")
	}
	// Poll briefly in case it's approved/provided right away.
	deadline := time.Now().Add(s.secretWait())
	for time.Now().Before(deadline) {
		if f, ok := s.fetchRequested(ctx, name); ok {
			return s.install(ctx, name, f, envVar)
		}
		// A new message outranks the wait: stop early so the model sees it now
		// instead of after the full poll (it may cancel this whole task).
		if s.hasInterrupts() {
			return fmt.Sprintf("Stopped waiting for *%s* early — a new Slack message just arrived (it follows this result); handle it first. The request is still open: call request_secret again with name=%q once it's approved/provided.", name, name)
		}
		select {
		case <-ctx.Done():
			return fmt.Sprintf("The wait for *%s* was interrupted — call request_secret again with name=%q to retry.", name, name)
		case <-time.After(5 * time.Second):
		}
	}
	// Timed out: say what actually happened — who was pinged, or that nobody
	// was — so the model relays the truth instead of implying a DM went out.
	retry := fmt.Sprintf(" Once they have, call request_secret again with name=%q to install it (do NOT bash-check — only this tool installs the value).", name)
	switch {
	case out.Status == "provisioning" && len(out.Notified) > 0:
		return fmt.Sprintf("No value for *%s* yet — %s was DM'd a one-time intake link and hasn't used it. Tell the user who was pinged.%s", name, pinged, retry)
	case out.Status == "provisioning":
		return fmt.Sprintf("*%s* still has no value, and NOBODY was notified (Slack DM failed or Slack is off — see controller logs). The user must add the value another way (dashboard/operator); tell them no ping went out.%s", name, retry)
	case out.Status == "access_requested" && out.Pending:
		return fmt.Sprintf("Access to *%s* isn't granted yet — an EARLIER request is still pending with granter(s) %s, so no new ping was sent. Suggest the user nudge them.%s", name, mentions(out.Granters), retry)
	case out.Status == "access_requested" && len(out.Notified) > 0:
		return fmt.Sprintf("Access to *%s* isn't granted yet — %s got an Approve/Deny request and hasn't acted on it.%s", name, pinged, retry)
	case out.Status == "access_requested":
		return fmt.Sprintf("Access to *%s* isn't granted yet, and notifying its granter(s) %s FAILED (see controller logs) — they do NOT know about the request; tell the user.%s", name, mentions(out.Granters), retry)
	}
	return fmt.Sprintf("Access to *%s* isn't granted yet — either an approver needs to approve the request, or the user needs to provide the value.%s", name, retry)
}

// secretWait is how long one request_secret call polls for the value. The
// Claude Code harness reaches this tool over HTTP MCP, where a single request
// is capped at 60s by the client — so it waits less and the model calls again.
func (s *agentSession) secretWait() time.Duration {
	if s.harness != nil {
		return 45 * time.Second
	}
	return 2 * time.Minute
}

// mentions renders Slack ids as @-mentions ("<@U1>, <@U2>"); "someone" when
// empty (defensive: an older controller that doesn't report who it pinged).
func mentions(ids []string) string {
	if len(ids) == 0 {
		return "someone"
	}
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = "<@" + id + ">"
	}
	return strings.Join(out, ", ")
}

// install writes a fetched secret into the pod and wires it up for the request's
// tooling (generic env var; gcloud activation only for a GCP key).
func (s *agentSession) install(ctx context.Context, name string, f fetchedSecret, envVar string) string {
	if f.Kind != "" {
		return s.installFederated(ctx, name, f)
	}
	path, content := f.Path, f.value
	if err := os.MkdirAll("/var/run/claw/secrets", 0o700); err != nil {
		return "Received the secret but couldn't prepare the secrets dir: " + err.Error()
	}
	if err := os.WriteFile(path, content, 0o400); err != nil {
		return "Received the secret but failed to write it to disk: " + err.Error()
	}
	extra := ""
	if envVar != "" {
		_ = os.Setenv(envVar, path)
		extra = fmt.Sprintf(" $%s points to it.", envVar)
		if s.harness != nil {
			// The harness process is already running with its own copy of the
			// environment; it picks the variable up when the next message starts it.
			extra = fmt.Sprintf(" Use that path directly for now — $%s is set from your next message on.", envVar)
		}
	}
	if envVar == "GOOGLE_APPLICATION_CREDENTIALS" && haveCLI("gcloud") {
		actx, cancel := context.WithTimeout(ctx, 60*time.Second)
		out, aerr := exec.CommandContext(actx, "gcloud", "auth", "activate-service-account", "--key-file="+path).CombinedOutput()
		cancel()
		if aerr == nil {
			extra += " I've also activated it for the gcloud CLI."
		} else {
			extra += " (gcloud activate-service-account said: " + firstLine(out) + ")"
		}
	}
	return s.installedMessage(name, path, extra)
}

// installedMessage is what the model is told once a secret is in the pod.
func (s *agentSession) installedMessage(name, path, extra string) string {
	if s.harness != nil && codeHostSecret(name) {
		// On the coding image git and the code-host CLIs find this credential by
		// its name. Pointing the model at the file would only invite it to read
		// the token, which the image's guard hook then blocks.
		return fmt.Sprintf("Got it — *%s* is installed. git and the code-host CLIs now use it by themselves: do not read, print or pass the token. Run `claw-auth-status` to confirm, then retry your task.", name)
	}
	return fmt.Sprintf("Got it — *%s* is now installed at %s.%s Retry your task now.", name, path, extra)
}

// publishDocument stores a markdown document via the controller and returns a
// tool-result string carrying the share URL and its exact expiry, so the agent
// can (and is instructed to) relay both to the user. An artifactID or shareURL
// (a previous link, even expired) reshares an already-published document under
// a fresh link, revoking the old ones.
func (s *agentSession) publishDocument(ctx context.Context, title, markdown, artifactID, shareURL string) string {
	if s.controllerURL == "" || s.currentRunID() == "" || os.Getenv("CLAW_TOKEN") == "" {
		return "publish_document is unavailable in this run (no controller binding)."
	}
	body, _ := json.Marshal(map[string]string{"title": title, "content": markdown, "artifactId": artifactID, "shareUrl": shareURL})
	url := fmt.Sprintf("%s/v1/runs/%s/artifacts", s.controllerURL, s.currentRunID())
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := authedDo(rctx, http.MethodPost, url, body)
	if err != nil {
		return "Couldn't publish the document: " + err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound && (artifactID != "" || shareURL != "") {
		return "That artifact_id/share link doesn't match any document published in this conversation. " +
			"Call list_documents to see this conversation's published documents and reshare with the right artifact_id. " +
			"Do NOT regenerate the document — if list_documents doesn't show it either, tell the user plainly that you can't locate it and ask how to proceed."
	}
	if resp.StatusCode >= 300 {
		return "Couldn't publish the document: controller returned " + resp.Status
	}
	var out struct{ ArtifactID, URL, ExpiresAt string }
	if json.NewDecoder(resp.Body).Decode(&out) != nil || out.URL == "" {
		return "Couldn't publish the document: unexpected controller response."
	}
	expiry := out.ExpiresAt
	if t, e := time.Parse(time.RFC3339, out.ExpiresAt); e == nil {
		expiry = fmt.Sprintf("%s (in %s)", t.UTC().Format("Mon Jan 2, 15:04 MST"), time.Until(t).Round(time.Minute))
	}
	return fmt.Sprintf("Published %q.\nShare link: %s\nLink expires: %s\nartifact_id: %s (keep for resharing)\n"+
		"Give the user the link, tell them exactly when it expires, and that saying \"reshare\" here mints a fresh link.",
		title, out.URL, expiry, out.ArtifactID)
}

// listDocuments returns the conversation's published documents (id + title +
// date, never content) as a tool-result string — the recovery path for
// resharing a document whose artifact_id died with a previous pod.
func (s *agentSession) listDocuments(ctx context.Context) string {
	if s.controllerURL == "" || s.currentRunID() == "" || os.Getenv("CLAW_TOKEN") == "" {
		return "list_documents is unavailable in this run (no controller binding)."
	}
	url := fmt.Sprintf("%s/v1/runs/%s/artifacts", s.controllerURL, s.currentRunID())
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := authedDo(rctx, http.MethodGet, url, nil)
	if err != nil {
		return "Couldn't list documents: " + err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "Couldn't list documents: controller returned " + resp.Status
	}
	var out struct {
		Documents []struct{ ArtifactID, Title, CreatedAt string }
	}
	if json.NewDecoder(resp.Body).Decode(&out) != nil {
		return "Couldn't list documents: unexpected controller response."
	}
	if len(out.Documents) == 0 {
		return "No documents have been published in this conversation."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d document(s) published in this conversation (reshare any of them by calling publish_document with its artifact_id):\n", len(out.Documents))
	for _, d := range out.Documents {
		fmt.Fprintf(&b, "- %s — %q (published %s)\n", d.ArtifactID, d.Title, d.CreatedAt)
	}
	return b.String()
}

// registerSecret creates a named secret with the conversation's user as
// granter and returns the one-time intake link (register_secret tool).
func (s *agentSession) registerSecret(ctx context.Context, name, description string) string {
	if s.controllerURL == "" || s.currentRunID() == "" || os.Getenv("CLAW_TOKEN") == "" {
		return "register_secret is unavailable in this run (no controller binding)."
	}
	body, _ := json.Marshal(map[string]string{"name": name, "description": description})
	url := fmt.Sprintf("%s/v1/runs/%s/register-secret", s.controllerURL, s.currentRunID())
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := authedDo(rctx, http.MethodPost, url, body)
	if err != nil {
		return "Couldn't register the secret: " + err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "Couldn't register the secret: " + readAPIError(resp)
	}
	var out struct{ Name, Granter, URL string }
	if json.NewDecoder(resp.Body).Decode(&out) != nil || out.URL == "" {
		return "Couldn't register the secret: unexpected controller response."
	}
	return fmt.Sprintf("Secret %q created — <@%s> is its approver.\nOne-time intake link (open it and paste the value; the link dies after one use):\n%s",
		out.Name, out.Granter, out.URL)
}

// setAnnounceChannel points release/upgrade announcements at a channel
// (set_release_announce_channel tool). "" clears it.
func (s *agentSession) setAnnounceChannel(ctx context.Context, channel string) string {
	if s.controllerURL == "" || s.currentRunID() == "" || os.Getenv("CLAW_TOKEN") == "" {
		return "set_release_announce_channel is unavailable in this run (no controller binding)."
	}
	body, _ := json.Marshal(map[string]string{"channel": channel})
	url := fmt.Sprintf("%s/v1/runs/%s/announce-channel", s.controllerURL, s.currentRunID())
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := authedDo(rctx, http.MethodPost, url, body)
	if err != nil {
		return "Couldn't update the announcement channel: " + err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "Couldn't update the announcement channel: " + readAPIError(resp)
	}
	if channel == "" {
		return "Release announcements to a channel are now OFF (upgrade prompts still go to the upgrade admin)."
	}
	return fmt.Sprintf("Done — new kube-claw releases and upgrade events will be announced in <#%s>. Remind the user the bot must be a member of that channel (/invite) or the posts will fail.", channel)
}

// createSchedule proposes a recurring invocation of this agent (create_schedule
// tool). The controller creates it DISABLED and DMs the run's user an approval
// link; nothing fires until a human enables it. The agent supplies only cron +
// prompt — the controller fixes the agent/namespace/channel from the run.
func (s *agentSession) createSchedule(ctx context.Context, cronExpr, prompt string) string {
	if s.controllerURL == "" || s.currentRunID() == "" || os.Getenv("CLAW_TOKEN") == "" {
		return "create_schedule is unavailable in this run (no controller binding)."
	}
	body, _ := json.Marshal(map[string]string{"cron": cronExpr, "prompt": prompt})
	url := fmt.Sprintf("%s/v1/runs/%s/request-schedule", s.controllerURL, s.currentRunID())
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := authedDo(rctx, http.MethodPost, url, body)
	if err != nil {
		return "Couldn't create the schedule: " + err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "Couldn't create the schedule: " + readAPIError(resp)
	}
	var out struct {
		ID       string `json:"id"`
		Notified bool   `json:"notified"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out.Notified {
		return fmt.Sprintf("Proposed a schedule (`%s` UTC) — it's created but OFF until approved. I've DM'd the user an approval link; it won't run until they enable it in the dashboard. Tell them to expect that DM.", cronExpr)
	}
	return fmt.Sprintf("Proposed a schedule (`%s` UTC) — it's created but OFF until approved. NOBODY was DM'd (Slack is off or the send failed), so tell the user to enable it themselves in the dashboard at /ui/schedules. It will NOT run until enabled.", cronExpr)
}

// listSchedules returns this agent's schedules (list_schedules tool), read-only.
func (s *agentSession) listSchedules(ctx context.Context) string {
	if s.controllerURL == "" || s.currentRunID() == "" || os.Getenv("CLAW_TOKEN") == "" {
		return "list_schedules is unavailable in this run (no controller binding)."
	}
	url := fmt.Sprintf("%s/v1/runs/%s/schedules", s.controllerURL, s.currentRunID())
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := authedDo(rctx, http.MethodGet, url, nil)
	if err != nil {
		return "Couldn't list schedules: " + err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "Couldn't list schedules: " + readAPIError(resp)
	}
	var scheds []struct {
		Cron, Prompt, NextRunAt string
		Enabled                 bool
	}
	if json.NewDecoder(resp.Body).Decode(&scheds) != nil {
		return "Couldn't list schedules: unexpected controller response."
	}
	if len(scheds) == 0 {
		return "You have no schedules."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "You have %d schedule(s):\n", len(scheds))
	for _, sc := range scheds {
		state := "awaiting approval (OFF)"
		if sc.Enabled {
			state = "enabled"
		}
		next := sc.NextRunAt
		if next == "" {
			next = "—"
		}
		fmt.Fprintf(&b, "- `%s` UTC [%s], next: %s — %s\n", sc.Cron, state, next, sc.Prompt)
	}
	return b.String()
}

// readAPIError extracts the controller's error message for a tool result.
func readAPIError(resp *http.Response) string {
	var out struct {
		Error string `json:"error"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&out) == nil && out.Error != "" {
		return out.Error
	}
	return "controller returned " + resp.Status
}

// fetchRequested returns the requested secret once it is granted + provided:
// an ordinary value (decoded into f.value) or a federated credential (f.Kind).
func (s *agentSession) fetchRequested(ctx context.Context, name string) (fetchedSecret, bool) {
	var f fetchedSecret
	url := fmt.Sprintf("%s/v1/runs/%s/requested-secret?name=%s", s.controllerURL, s.currentRunID(), name)
	resp, err := authedDo(ctx, http.MethodGet, url, nil)
	if err != nil {
		return f, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return f, false // 204 = not provided yet
	}
	if json.NewDecoder(resp.Body).Decode(&f) != nil {
		return f, false
	}
	if f.Content != "" {
		val, err := base64.StdEncoding.DecodeString(f.Content)
		if err != nil {
			return f, false
		}
		f.value = val
	}
	if f.Kind != "" {
		return f, f.Token != "" && f.TokenPath != ""
	}
	return f, len(f.value) > 0 || f.Content == ""
}

// runBash executes one shell command in the writable /workspace, with a timeout
// and a bounded output. The container's read-only rootfs + dropped caps + tmpfs
// secrets are the sandbox; this is not a second security boundary.
// toolCredDenylist are the runner's OWN credentials — never exposed to agent
// code run via the bash tool (review Finding #4). A prompt injection could
// otherwise `env` these out, use CLAW_TOKEN to pull decrypted provider keys, or
// exfiltrate the platform model key / refresh token. Everything else passes
// through: the agent's MATERIALIZED secrets are delivered as env vars (bootstrap)
// and cloud CLIs read their own config from the environment, so a blanket
// allowlist would break legitimate tool use — we deny the known-sensitive set
// instead.
var toolCredDenylist = map[string]bool{
	"ANTHROPIC_API_KEY":     true, // platform model key (not the agent's to use directly)
	"CLAW_TOKEN":            true, // run session token (can call privileged controller APIs)
	"CLAW_REFRESH_TOKEN":    true, // mints fresh session tokens
	"CLAW_TOKEN_EXPIRES_AT": true, // paired with the above; harmless but goes with them
}

// toolEnv returns the process environment with the runner's own credentials
// removed, for subprocesses running untrusted agent-directed commands.
func toolEnv() []string {
	all := os.Environ()
	out := make([]string, 0, len(all))
	for _, kv := range all {
		name := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			name = kv[:i]
		}
		if toolCredDenylist[name] {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func runBash(parent context.Context, cmd string, extraEnv ...string) string {
	if strings.TrimSpace(cmd) == "" {
		return "(empty command)"
	}
	ctx, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "bash", "-lc", cmd)
	c.Dir = "/workspace"
	// Strip the runner's own credentials before running agent code; extraEnv
	// (appended last, so it wins) carries per-run values such as STREAMS_TOKEN.
	c.Env = append(toolEnv(), extraEnv...)
	out, err := c.CombinedOutput()
	s := strings.TrimSpace(string(out))
	// Truncate in the middle, keeping the tail — for a failed cloud CLI command
	// the error is usually at the end, and a head-only cut hides it.
	const headKeep, tailKeep = 6000, 2000
	if len(s) > headKeep+tailKeep+200 {
		s = s[:headKeep] +
			fmt.Sprintf("\n…(%d bytes omitted — narrow the output with grep/head/--format)…\n", len(s)-headKeep-tailKeep) +
			s[len(s)-tailKeep:]
	}
	// Distinguish a command that genuinely printed nothing from one that never
	// ran. If bash itself can't be started (e.g. missing from a minimal image),
	// CombinedOutput returns an exec error with no output — surface that instead
	// of a bare "(no output)", which reads like a wedged shell and sends the
	// agent down a dead end.
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			// The command ran and exited non-zero. Its stderr is in out; include
			// the exit status so the agent can react to failures.
			status := fmt.Sprintf("(exit status %d)", ee.ExitCode())
			if s == "" {
				return status
			}
			return s + "\n" + status
		}
		// bash never launched (not found, timeout, etc.) — a real tooling problem.
		return fmt.Sprintf("(command could not be run: %v)", err)
	}
	if s == "" {
		s = "(no output)"
	}
	return s
}

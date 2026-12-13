package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/anthropics/anthropic-sdk-go"
)

// Task mode (DESIGN.md §25): a run launched for a Streams work item rather
// than a chat message. No human is in the loop while it runs, so the agent
// gets a task persona instead of the Slack one, a submit_result tool (the
// controller — which holds the Streams credential and lease — performs the
// actual submit), and the chat-only tools are dropped. When the work item has
// a discussion thread the controller can use, the agent also gets
// post_update / ask_question / read_thread, and the persona allows a question.

// taskTrigger reports the run's trigger when it is an autonomous queue task
// ("" for chat runs).
func taskTrigger() string {
	if t := os.Getenv("CLAW_TRIGGER"); t == "streams" {
		return t
	}
	return ""
}

// taskNotes replace the Slack chat notes for an autonomous task run. The
// built-in bash tool's limits are included only when that tool is in use (a
// harnessed run has its own shell with its own limits).
func taskNotes(builtinBash bool) []string {
	notes := []string{taskNoThreadNote}
	if builtinBash {
		notes = append(notes, bashLimitNote)
	}
	return append(notes,
		"Work methodically: inspect the input, do the work with your tools, verify the result, then call `submit_result` exactly once with the final JSON output. The output must satisfy the queue's output schema when one is given; if Streams rejects it, the tool tells you why — fix the output and call it again.",
		"`submit_result` is the ONLY way your work is recorded. Your final text reply is just a short log line for operators (what you did, any assumptions) — keep it to a few sentences of plain text.",
		"If the task truly cannot be completed (bad input, missing access, out of scope), call `submit_result` with outcome \"failed\" and an output that explains why, if the schema allows it. Otherwise end with a one-line reason and the item will be retried or routed to a human.",
		"Use the optional `outcome` only for a meaningful classification of the result (e.g. \"failed\", \"needs_review\") — the queue may route outcomes to human review. Leave it empty for a normal result.",
		"Credentials: use the ones already provided to you. `request_secret` can install a credential you're granted; asking for one you are NOT granted goes to a human approver and may take hours — only do that if the task cannot be done without it.",
		"Prefer read-only commands unless the task explicitly calls for changes, and never take actions beyond the scope of this one work item.",
	)
}

// taskNoThreadNote opens the task persona when nobody can be asked anything;
// loadTaskThread swaps it for taskThreadNote when the item has a thread.
const taskNoThreadNote = "You are processing ONE work item from a Streams work queue, autonomously. No human is watching this run or can answer questions mid-task: do not ask for clarification — make reasonable, clearly stated assumptions and finish the job."

const taskThreadNote = "You are processing ONE work item from a Streams work queue, autonomously. The item has a discussion thread in Streams that people can read and write: call `read_thread` once at the start (it may hold context or instructions), use `post_update` for a short note at meaningful milestones (not every step), and if you are truly blocked on a decision only a person can make, use `ask_question` — it posts the question and waits a few minutes for a reply. Replies may be slow or never come: prefer reasonable, clearly stated assumptions, and never let a question stop you from finishing."

// submitResultTool is the task-mode result tool.
func submitResultTool() anthropic.ToolParam {
	return anthropic.ToolParam{
		Name: "submit_result",
		Description: anthropic.String("Record your result for this work item in Streams. Call it once when the work is done, " +
			"with `output` as the result JSON (an object/array/value — NOT a JSON-encoded string) matching the queue's output " +
			"schema if one was given. Streams validates it: on a validation error you get the reason back — fix the output and " +
			"call again. After a successful submit, finish with a short plain-text summary."),
		InputSchema: anthropic.ToolInputSchemaParam{
			Properties: map[string]any{
				"output":  map[string]any{"description": "the result as JSON (object, array, or value) — must match the output schema"},
				"outcome": map[string]any{"type": "string", "description": "OPTIONAL classification, e.g. \"failed\" when the task cannot be completed; empty for a normal result"},
			},
			Required: []string{"output"},
		},
	}
}

// taskTools picks the tools available in task mode: the chat-only ones
// (schedules, secret registration, announce channel, per-thread model switch)
// are dropped and submit_result is added.
func taskTools(all []anthropic.ToolUnionParam) []anthropic.ToolUnionParam {
	keep := map[string]bool{"bash": true, "request_secret": true, "publish_document": true, "list_documents": true}
	out := make([]anthropic.ToolUnionParam, 0, len(all)+1)
	for _, t := range all {
		if t.OfTool != nil && keep[t.OfTool.Name] {
			out = append(out, t)
		}
	}
	st := submitResultTool()
	return append(out, anthropic.ToolUnionParam{OfTool: &st})
}

// normalizeOutput unwraps a result the model passed as a JSON-encoded string
// ("{\"a\":1}") into the JSON value it encodes, when that value is an object
// or array. A plain string result stays a string.
func normalizeOutput(raw json.RawMessage) json.RawMessage {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return json.RawMessage("null")
	}
	if raw[0] != '"' {
		return raw
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return raw
	}
	inner := strings.TrimSpace(s)
	if (strings.HasPrefix(inner, "{") || strings.HasPrefix(inner, "[")) && json.Valid([]byte(inner)) {
		return json.RawMessage(inner)
	}
	return raw
}

// submitResult posts the result to the controller, which submits it to
// Streams with the lease it holds.
func (s *agentSession) submitResult(ctx context.Context, output json.RawMessage, outcome string) string {
	if s.controllerURL == "" || s.currentRunID() == "" || os.Getenv("CLAW_TOKEN") == "" {
		return "submit_result is unavailable in this run (no controller binding)."
	}
	if s.isTaskSubmitted() {
		return "A result was already submitted for this work item — don't submit again. Finish with a short summary."
	}
	if s.taskDone() {
		return "This work item's reservation is gone, so no result can be recorded. Stop and end with a one-line summary."
	}
	body, err := json.Marshal(map[string]any{"output": normalizeOutput(output), "outcome": strings.TrimSpace(outcome)})
	if err != nil {
		return "submit_result failed: the output is not valid JSON: " + err.Error()
	}
	url := fmt.Sprintf("%s/v1/runs/%s/task/submit", s.controllerURL, s.currentRunID())
	post := func() (*http.Response, context.CancelFunc, error) {
		rctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		resp, err := authedDo(rctx, http.MethodPost, url, body)
		if err != nil {
			cancel()
		}
		return resp, cancel, err
	}
	resp, cancel, err := post()
	if err != nil {
		return "submit_result failed (network): " + err.Error() + " — call submit_result again with the same output."
	}
	// Streams rate limits are short: wait one out here and resend the same
	// body (same idempotency key on the controller side) before involving
	// the model.
	if resp.StatusCode == http.StatusTooManyRequests {
		e := readTaskError(resp)
		resp.Body.Close()
		cancel()
		if !s.sleepFor(ctx, e.wait(s.maxAutoWait())) {
			return fmt.Sprintf("Streams is rate limiting submissions. Wait %d seconds, then call submit_result again with exactly the same output and outcome — don't change them.", e.RetryAfter)
		}
		if resp, cancel, err = post(); err != nil {
			return "submit_result failed (network): " + err.Error() + " — call submit_result again with the same output."
		}
	}
	defer cancel()
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		e := readTaskError(resp)
		switch {
		case resp.StatusCode == http.StatusConflict:
			s.setTaskSubmitted()
			return "A result was already recorded for this work item. Finish with a short summary."
		case resp.StatusCode == http.StatusGone || e.Code == "reservation_lost":
			s.setTaskLost()
			return "This work item's reservation in Streams is gone (its lease expired or another worker took it over), so NO result can be recorded. Stop working on it: don't call submit_result again, and end with a one-line summary of what you did."
		case resp.StatusCode == http.StatusTooManyRequests:
			return fmt.Sprintf("Streams is still rate limiting submissions. Wait %d seconds, then call submit_result again with exactly the same output and outcome — don't change them.", e.RetryAfter)
		case resp.StatusCode == http.StatusUnprocessableEntity:
			return "Streams did NOT accept the result: " + e.Error + "\nFix the output (check it against the output schema) and call submit_result again."
		}
		return "Streams did not record the result: " + e.Error + "\nThis is not a problem with your output. Call submit_result again with the same output; if it fails again, end with a one-line summary and the item will be retried."
	}
	var out struct {
		ItemStatus string `json:"itemStatus"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	s.setTaskSubmitted()
	switch out.ItemStatus {
	case "pending_review":
		return "Result submitted — it's waiting for human review in Streams. Finish with a short plain-text summary of what you did."
	case "":
		return "Result submitted. Finish with a short plain-text summary of what you did."
	default:
		return "Result submitted (item is now " + out.ItemStatus + "). Finish with a short plain-text summary of what you did."
	}
}

// taskError is the controller's task-callback error body.
type taskError struct {
	Error      string `json:"error"`
	Code       string `json:"code"`
	RetryAfter int    `json:"retryAfter"`
}

func readTaskError(resp *http.Response) taskError {
	var e taskError
	_ = json.NewDecoder(io.LimitReader(resp.Body, 8<<10)).Decode(&e)
	if e.Error == "" {
		e.Error = "controller returned " + resp.Status
	}
	if e.RetryAfter <= 0 {
		if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n > 0 {
			e.RetryAfter = n
		} else {
			e.RetryAfter = 30
		}
	}
	return e
}

// wait is how long to wait before retrying, or 0 when it is longer than max.
func (e taskError) wait(max time.Duration) time.Duration {
	d := time.Duration(e.RetryAfter) * time.Second
	if d > max {
		return 0
	}
	return d
}

// maxAutoWait caps how long a tool waits out a rate limit by itself. A Claude
// Code harness reaches tools over HTTP MCP, which caps a request at 60s.
func (s *agentSession) maxAutoWait() time.Duration {
	if s.harness != nil {
		return 20 * time.Second
	}
	return 60 * time.Second
}

// sleepFor waits d (false if d is 0 or ctx ends first).
func (s *agentSession) sleepFor(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return false
	}
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// --- the work item's discussion thread ---

// taskThread is the run's view of its work item's Streams thread. All
// traffic goes through the controller (it holds the Streams credential).
type taskThread struct {
	mu     sync.Mutex
	cursor int // read position: messages up to here were already shown
	// asked is the open ask_question, so a repeated call keeps waiting for
	// the same question instead of posting it again.
	asked     string // question text
	askedID   string // its message id
	askedSeen bool   // the read position has passed the question
}

// threadMsg is a message as the controller returns it (Streams' shape).
type threadMsg struct {
	ID        string `json:"id"`
	Body      string `json:"body"`
	CreatedAt string `json:"createdAt"`
	Sender    struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"sender"`
}

// loadTaskThread asks the controller whether this work item has a thread the
// run can use. If so it adds the thread tools and relaxes the persona's
// no-questions rule; if not, the run works exactly as before.
func (s *agentSession) loadTaskThread(ctx context.Context) {
	if !s.taskMode || s.controllerURL == "" || s.currentRunID() == "" {
		return
	}
	resp, err := authedDo(ctx, http.MethodGet, fmt.Sprintf("%s/v1/runs/%s/task", s.controllerURL, s.currentRunID()), nil)
	if err != nil {
		fmt.Printf("claw-runner: task thread unavailable: %v\n", err)
		return
	}
	defer resp.Body.Close()
	var tc struct {
		Thread struct {
			Available bool   `json:"available"`
			Reason    string `json:"reason"`
		} `json:"thread"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&tc) != nil {
		fmt.Printf("claw-runner: task thread unavailable: controller returned %s\n", resp.Status)
		return
	}
	if !tc.Thread.Available {
		fmt.Printf("claw-runner: task thread unavailable: %s — working without it\n", tc.Thread.Reason)
		return
	}
	s.thread = &taskThread{}
	s.sys = strings.Replace(s.sys, taskNoThreadNote, taskThreadNote, 1)
	for _, t := range threadTools() {
		t := t
		s.tools = append(s.tools, anthropic.ToolUnionParam{OfTool: &t})
	}
}

// threadTools are offered only when the work item has a usable thread.
func threadTools() []anthropic.ToolParam {
	return []anthropic.ToolParam{
		{
			Name: "post_update",
			Description: anthropic.String("Post a short progress note to this work item's discussion thread in Streams, where people " +
				"following the item read it. Use it at meaningful milestones (what you found, what you're doing next), not for every step. Plain text."),
			InputSchema: anthropic.ToolInputSchemaParam{
				Properties: map[string]any{"text": map[string]any{"type": "string", "description": "the update, a sentence or two"}},
				Required:   []string{"text"},
			},
		},
		{
			Name: "ask_question",
			Description: anthropic.String("Ask the people following this work item a question in its Streams thread, then wait a few " +
				"minutes for a person's reply, which is returned. Only for a decision you can't reasonably make yourself. If nobody " +
				"answers in time, carry on with a stated assumption — or call ask_question again with the EXACT same question to keep " +
				"waiting (it is not posted twice)."),
			InputSchema: anthropic.ToolInputSchemaParam{
				Properties: map[string]any{"question": map[string]any{"type": "string", "description": "one clear, self-contained question"}},
				Required:   []string{"question"},
			},
		},
		{
			Name:        "read_thread",
			Description: anthropic.String("Read new messages in this work item's Streams discussion thread (everything since you last read it; the first call reads it all)."),
			InputSchema: anthropic.ToolInputSchemaParam{Properties: map[string]any{}},
		},
	}
}

// threadKey is the idempotency key for a post: the same text from the same
// tool is the same message, so a retry never posts twice.
func threadKey(kind, text string) string {
	sum := sha256.Sum256([]byte(kind + "\x00" + text))
	return kind + "-" + hex.EncodeToString(sum[:8])
}

// postThread posts via the controller; "" + id on success, or the message for the model.
func (s *agentSession) postThread(ctx context.Context, kind, text string) (string, string) {
	body, _ := json.Marshal(map[string]string{"body": text, "key": threadKey(kind, text)})
	url := fmt.Sprintf("%s/v1/runs/%s/task/thread", s.controllerURL, s.currentRunID())
	for attempt := 0; ; attempt++ {
		pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		resp, err := authedDo(pctx, http.MethodPost, url, body)
		if err != nil {
			cancel()
			return "", "Couldn't reach the controller to post to the thread (" + err.Error() + "). Try again shortly with the same text."
		}
		if resp.StatusCode == http.StatusOK {
			var out struct {
				ID string `json:"id"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&out)
			resp.Body.Close()
			cancel()
			return out.ID, ""
		}
		e := readTaskError(resp)
		resp.Body.Close()
		cancel()
		if resp.StatusCode == http.StatusTooManyRequests && attempt == 0 && s.sleepFor(ctx, e.wait(s.maxAutoWait())) {
			continue // same body, same key
		}
		switch {
		case resp.StatusCode == http.StatusTooManyRequests:
			return "", fmt.Sprintf("Streams is rate limiting thread messages. Wait %d seconds and call again with exactly the same text (it won't be posted twice), or carry on without posting.", e.RetryAfter)
		case e.Code == "thread_unavailable" || e.Code == "no_thread":
			return "", "The thread can't be used in this run (" + e.Error + "). Carry on without it."
		case e.Code == "reservation_lost":
			s.setTaskLost()
			return "", "This work item's reservation is gone, so nothing more can be posted or submitted for it. Stop and end with a one-line summary."
		}
		return "", "Posting to the thread failed: " + e.Error
	}
}

// readNew reads the thread from the saved cursor to the end.
func (s *agentSession) readNew(ctx context.Context) ([]threadMsg, string) {
	th := s.thread
	var all []threadMsg
	for page := 0; page < 20; page++ {
		th.mu.Lock()
		after := th.cursor
		th.mu.Unlock()
		url := fmt.Sprintf("%s/v1/runs/%s/task/thread?after=%d", s.controllerURL, s.currentRunID(), after)
		rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		resp, err := authedDo(rctx, http.MethodGet, url, nil)
		if err != nil {
			cancel()
			return all, "Couldn't read the thread: " + err.Error()
		}
		if resp.StatusCode != http.StatusOK {
			e := readTaskError(resp)
			resp.Body.Close()
			cancel()
			return all, "Couldn't read the thread: " + e.Error
		}
		var out struct {
			Messages   []threadMsg `json:"messages"`
			NextCursor int         `json:"nextCursor"`
			HasMore    bool        `json:"hasMore"`
		}
		err = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		cancel()
		if err != nil {
			return all, "Couldn't read the thread: " + err.Error()
		}
		all = append(all, out.Messages...)
		th.mu.Lock()
		if out.NextCursor > th.cursor {
			th.cursor = out.NextCursor
		}
		th.mu.Unlock()
		if !out.HasMore || out.NextCursor <= after {
			break
		}
	}
	return all, ""
}

func formatThread(msgs []threadMsg) string {
	var b strings.Builder
	for _, m := range msgs {
		who := m.Sender.Name
		if who == "" {
			who = "someone"
		}
		if m.Sender.Kind == "agent" {
			who += " (agent)"
		}
		fmt.Fprintf(&b, "\n[%s] %s: %s", m.CreatedAt, who, m.Body)
	}
	return b.String()
}

func (s *agentSession) threadOff() string {
	return "This work item has no discussion thread you can use. Carry on without it."
}

// postUpdate is the post_update tool.
func (s *agentSession) postUpdate(ctx context.Context, text string) string {
	if s.thread == nil {
		return s.threadOff()
	}
	if strings.TrimSpace(text) == "" {
		return "post_update needs some text."
	}
	if _, msg := s.postThread(ctx, "update", text); msg != "" {
		return msg
	}
	return "Posted to the thread."
}

// readThread is the read_thread tool.
func (s *agentSession) readThread(ctx context.Context) string {
	if s.thread == nil {
		return s.threadOff()
	}
	msgs, problem := s.readNew(ctx)
	if len(msgs) == 0 {
		if problem != "" {
			return problem
		}
		return "No new messages in the thread."
	}
	return "New messages in the work item's thread (oldest first):" + formatThread(msgs) + "\n" + problem
}

// askQuestion is the ask_question tool: post (once per distinct question),
// then poll the thread for a person's reply, like request_secret's wait.
func (s *agentSession) askQuestion(ctx context.Context, question string) string {
	if s.thread == nil {
		return s.threadOff()
	}
	question = strings.TrimSpace(question)
	if question == "" {
		return "ask_question needs a question."
	}
	th := s.thread
	th.mu.Lock()
	same := th.asked == question && th.askedID != ""
	th.mu.Unlock()
	var earlier []threadMsg
	if !same {
		// Catch up first, so only messages after the question count as replies.
		earlier, _ = s.readNew(ctx)
		id, msg := s.postThread(ctx, "question", question)
		if msg != "" {
			return msg
		}
		th.mu.Lock()
		th.asked, th.askedID, th.askedSeen = question, id, false
		th.mu.Unlock()
	}
	deadline := time.Now().Add(s.secretWait())
	var replies []threadMsg
	for {
		msgs, _ := s.readNew(ctx)
		th.mu.Lock()
		for _, m := range msgs {
			switch {
			case m.ID == th.askedID:
				th.askedSeen = true
			case th.askedSeen && m.Sender.Kind != "agent":
				replies = append(replies, m)
			}
		}
		th.mu.Unlock()
		if len(replies) > 0 {
			th.mu.Lock()
			th.asked, th.askedID = "", ""
			th.mu.Unlock()
			out := "Reply in the thread:" + formatThread(replies)
			if len(earlier) > 0 {
				out = "Earlier messages:" + formatThread(earlier) + "\n\n" + out
			}
			return out
		}
		if !time.Now().Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return "The wait for a reply was interrupted. Call ask_question again with the exact same question to keep waiting."
		case <-time.After(5 * time.Second):
		}
	}
	out := "No reply yet. The question is posted in the work item's thread. Carry on with a clearly stated assumption if you can; to keep waiting, call ask_question again with the EXACT same question (it won't be posted twice). Your time on this item is limited."
	if len(earlier) > 0 {
		out = "Earlier messages:" + formatThread(earlier) + "\n\n" + out
	}
	return out
}

// submitNudge is shown once if a task turn ends without a submitted result.
const submitNudge = "[kube-claw] You finished without calling submit_result, so NO result was recorded for this work item. " +
	"If the work is done, call submit_result now with the JSON result. If it truly can't be completed, call submit_result " +
	"with outcome \"failed\" (and an explanatory output if the schema allows), or reply with a one-line reason and the " +
	"item will be retried."

// turnTimeout is the agent's time budget for one turn: CLAW_TURN_TIMEOUT
// (set for queue tasks), else the chat default.
func turnTimeout() time.Duration {
	return parseDurationOr(os.Getenv("CLAW_TURN_TIMEOUT"), 8*time.Minute)
}

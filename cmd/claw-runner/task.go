package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go"
)

// Task mode (DESIGN.md §25): a run launched for a Streams work item rather
// than a chat message. No human is in the loop while it runs, so the agent
// gets a task persona instead of the Slack one, a submit_result tool (the
// controller — which holds the Streams credential and lease — performs the
// actual submit), and the chat-only tools are dropped.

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
	notes := []string{
		"You are processing ONE work item from a Streams work queue, autonomously. No human is watching this run or can answer questions mid-task: do not ask for clarification — make reasonable, clearly stated assumptions and finish the job.",
	}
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
	body, err := json.Marshal(map[string]any{"output": normalizeOutput(output), "outcome": strings.TrimSpace(outcome)})
	if err != nil {
		return "submit_result failed: the output is not valid JSON: " + err.Error()
	}
	url := fmt.Sprintf("%s/v1/runs/%s/task/submit", s.controllerURL, s.currentRunID())
	rctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	resp, err := authedDo(rctx, http.MethodPost, url, body)
	if err != nil {
		return "submit_result failed (network): " + err.Error() + " — try again."
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusConflict {
		s.setTaskSubmitted()
		return "A result was already recorded for this work item. Finish with a short summary."
	}
	if resp.StatusCode >= 300 {
		return "Streams did NOT accept the result: " + readAPIError(resp) + "\nFix the output (check it against the output schema) and call submit_result again."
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

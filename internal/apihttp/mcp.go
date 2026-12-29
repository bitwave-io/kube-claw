package apihttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/apihttp/adminauth"
	"github.com/traego/kube-claw/internal/store"
)

// The MCP endpoint (docs/mcp-api.md): kube-claw as a tool for another agent.
//
// POST /mcp on the admin listener speaks MCP over streamable HTTP — one JSON-RPC
// message (or a batch) per POST, answered with plain JSON, no server-initiated
// stream. A client such as Claude Code connects with a per-account API token
// and gets four tools: list the agents, send a message to one (starting a
// session or continuing it), wait for a run, and read a session back.
//
// What it adds over POST /v1/runs:
//
//   - Sessions. Messages that share a session id share the agent, the history
//     and the warm pod, exactly like a Slack thread. A session id is a name,
//     not a secret: anyone who can call the endpoint can continue or read any
//     session started here. That is the point — a team shares one.
//   - The caller's identity reaches the agent. The run records who sent it
//     (Source "by", which is also what the private-secret check reads), and
//     when the caller is known by an email address the message tells the agent
//     to credit them as co-author of what it commits.
//
// It is gated like every other admin-listener route (withAdmin) and is on the
// member allowlist: members run agents. It only ever reads runs that were
// started here, so it is not a second way into Slack conversations.

const (
	mcpSessionPrefix   = "mcp:"
	mcpAgentNamespace  = "claw-agents"
	mcpMaxText         = 64 << 10
	mcpDefaultWait     = 25 * time.Second // under the common 30s proxy timeout
	mcpMaxWait         = 50 * time.Second
	mcpPollInterval    = 500 * time.Millisecond
	mcpSessionRunLimit = 50
)

var mcpSessionIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type mcpRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpRPCError    `json:"error,omitempty"`
}

type mcpRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// mcpSource is the Source of a run started here. Trigger is "cli" on purpose:
// that is the trigger the private-secret check already understands as "this
// person's own API call" (agentsecrets.ownerTriggered reads By).
type mcpSource struct {
	Trigger string `json:"trigger"`
	By      string `json:"by"`
	Via     string `json:"via"`
	Email   string `json:"email,omitempty"`
}

func mcpTools() []mcpTool {
	str := func(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
	obj := func(required []string, props map[string]any) map[string]any {
		return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
	}
	return []mcpTool{
		{
			Name:        "list_agents",
			Description: "List the kube-claw agents you can send work to, with what each one is for.",
			InputSchema: obj([]string{}, map[string]any{}),
		},
		{
			Name: "send_message",
			Description: "Send a message to a kube-claw agent. Without session_id this starts a new session; with one it continues that " +
				"session (same agent, same history, same workspace while its pod is warm), like replying in a thread. Sessions are shared: " +
				"anyone on the team can continue one by its id. Returns the run id — call get_run to wait for the answer.",
			InputSchema: obj([]string{"text"}, map[string]any{
				"text":       str("What you want the agent to do. Say which repository and branch when the work is about code."),
				"session_id": str("Continue this session. Omit to start a new one; you may also name a new one (letters, digits, . _ -)."),
				"agent":      str("Which agent, by name from list_agents. Only used when starting a session."),
			}),
		},
		{
			Name: "get_run",
			Description: "Get a run's status and output. Waits up to wait_seconds for it to finish (default 25, max 50). A run that is " +
				"still going comes back with its progress so far — call get_run again.",
			InputSchema: obj([]string{"run_id"}, map[string]any{
				"run_id":       str("The run id send_message returned."),
				"wait_seconds": map[string]any{"type": "integer", "description": "How long to wait for the run to finish. 0 returns at once."},
			}),
		},
		{
			Name:        "get_session",
			Description: "Read a session back: every message sent to it, who sent it, and the agent's answers, oldest first.",
			InputSchema: obj([]string{"session_id"}, map[string]any{"session_id": str("The session id.")}),
		},
	}
}

// serveMCP is the MCP endpoint. The admin gate has already authenticated the
// caller; this only speaks the protocol.
func (s *Server) serveMCP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	body = bytes.TrimSpace(body)
	var reqs []mcpRPCRequest
	batch := len(body) > 0 && body[0] == '['
	if batch {
		err = json.Unmarshal(body, &reqs)
	} else {
		var one mcpRPCRequest
		err = json.Unmarshal(body, &one)
		reqs = []mcpRPCRequest{one}
	}
	if err != nil {
		writeJSON(w, http.StatusOK, mcpRPCResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &mcpRPCError{Code: -32700, Message: "parse error"}})
		return
	}
	var resps []mcpRPCResponse
	for _, req := range reqs {
		if len(req.ID) == 0 {
			continue // a notification (notifications/initialized): no reply
		}
		resps = append(resps, s.mcpHandle(r, req))
	}
	switch {
	case len(resps) == 0:
		w.WriteHeader(http.StatusAccepted)
	case batch:
		writeJSON(w, http.StatusOK, resps)
	default:
		writeJSON(w, http.StatusOK, resps[0])
	}
}

// mcpNoStream declines the optional GET stream and session DELETE: there are no
// server-initiated messages and no protocol-level session to end.
func (s *Server) mcpNoStream(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Allow", http.MethodPost)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func (s *Server) mcpHandle(r *http.Request, req mcpRPCRequest) mcpRPCResponse {
	resp := mcpRPCResponse{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		if p.ProtocolVersion == "" {
			p.ProtocolVersion = "2025-06-18"
		}
		resp.Result = map[string]any{
			"protocolVersion": p.ProtocolVersion, // nothing here is version-specific
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "kube-claw", "version": "1"},
			"instructions": "kube-claw runs agents in sandboxed pods. list_agents shows them; send_message starts or continues a shared " +
				"session; get_run waits for the answer. A coding agent clones, changes, tests and pushes on its own, and opens the " +
				"merge request when asked.",
		}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		resp.Result = map[string]any{"tools": mcpTools()}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		_ = json.Unmarshal(req.Params, &p)
		if len(p.Arguments) == 0 {
			p.Arguments = json.RawMessage("{}")
		}
		var text string
		var err error
		switch p.Name {
		case "list_agents":
			text, err = s.mcpListAgents(r.Context())
		case "send_message":
			text, err = s.mcpSendMessage(r, p.Arguments)
		case "get_run":
			text, err = s.mcpGetRun(r.Context(), p.Arguments)
		case "get_session":
			text, err = s.mcpGetSession(r.Context(), p.Arguments)
		default:
			resp.Error = &mcpRPCError{Code: -32602, Message: "unknown tool: " + p.Name}
			return resp
		}
		if err != nil {
			text = err.Error()
		}
		resp.Result = map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
			"isError": err != nil,
		}
	default:
		resp.Error = &mcpRPCError{Code: -32601, Message: "method not found: " + req.Method}
	}
	return resp
}

// mcpCaller is who is calling: the stable principal recorded on the run, and
// the email address to credit them by, when the principal is one.
func mcpCaller(r *http.Request) (by, email string) {
	by = principal(r)
	if id, ok := adminauth.IdentityFrom(r.Context()); ok && id != nil && looksLikeEmail(id.Email) {
		return by, strings.ToLower(strings.TrimSpace(id.Email))
	}
	if looksLikeEmail(by) {
		return by, strings.ToLower(by)
	}
	return by, ""
}

// looksLikeEmail is deliberately strict: the address goes into a commit trailer
// and into the agent's prompt, so nothing but a plain addr-spec gets through.
var emailRe = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,200}\.[A-Za-z]{2,24}$`)

func looksLikeEmail(s string) bool { return emailRe.MatchString(strings.TrimSpace(s)) }

// mcpPreface is the line put in front of a message so the agent knows who asked.
// It is built only from the authenticated identity, never from the request body.
func mcpPreface(by, email string) string {
	switch {
	case email != "":
		name := email[:strings.IndexByte(email, '@')]
		return fmt.Sprintf("[Sent through the kube-claw API by %s. If you commit anything for this request, end each commit message with this trailer on its own line:\nCo-authored-by: %s <%s>]\n\n", email, name, email)
	case by != "":
		return fmt.Sprintf("[Sent through the kube-claw API by %s.]\n\n", by)
	}
	return ""
}

func (s *Server) mcpListAgents(ctx context.Context) (string, error) {
	var list clawv1alpha1.AgentList
	if err := s.Reader.List(ctx, &list, client.InNamespace(mcpAgentNamespace)); err != nil {
		return "", errors.New("could not list agents")
	}
	type row struct {
		Name string `json:"name"`
		For  string `json:"for,omitempty"`
	}
	rows := []row{}
	for i := range list.Items {
		a := &list.Items[i]
		if a.IsDisabled() {
			continue
		}
		what := ""
		if a.Spec.Model != nil {
			what = mcpFirstLine(a.Spec.Model.SystemPrompt, 200)
		}
		rows = append(rows, row{Name: a.Name, For: what})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
	return mustJSON(map[string]any{"agents": rows, "default": s.DefaultAgent}), nil
}

func mcpFirstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) > max {
		s = strings.TrimSpace(s[:max]) + "…"
	}
	return s
}

func (s *Server) mcpSendMessage(r *http.Request, args json.RawMessage) (string, error) {
	var in struct {
		Text      string `json:"text"`
		SessionID string `json:"session_id"`
		Agent     string `json:"agent"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return "", errors.New("invalid arguments")
	}
	in.Text = strings.TrimSpace(in.Text)
	if in.Text == "" {
		return "", errors.New("text is required")
	}
	if len(in.Text) > mcpMaxText {
		return "", fmt.Errorf("text is too long (%d bytes; the limit is %d)", len(in.Text), mcpMaxText)
	}
	sid := strings.TrimSpace(in.SessionID)
	if sid == "" {
		sid = "s-" + strings.TrimPrefix(newRunID(), "run-")
	} else if !mcpSessionIDRe.MatchString(sid) {
		return "", errors.New("session_id may only contain letters, digits, '.', '_' and '-' (64 at most)")
	}
	key := mcpSessionPrefix + sid

	// A session keeps the agent it started with, like a thread.
	agentName, continued := "", false
	if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		runs, e := tx.ListRunsBySession(key, 1)
		if e == nil && len(runs) > 0 {
			agentName, continued = runs[0].AgentName, true
		}
		return e
	}); err != nil {
		return "", errors.New("could not read the session")
	}
	if !continued {
		agentName = strings.TrimSpace(in.Agent)
		if agentName == "" {
			agentName = s.DefaultAgent
		}
		if agentName == "" {
			return "", errors.New("agent is required to start a session: pick one from list_agents")
		}
	}
	var agent clawv1alpha1.Agent
	if err := s.Reader.Get(r.Context(), client.ObjectKey{Namespace: mcpAgentNamespace, Name: agentName}, &agent); err != nil {
		return "", fmt.Errorf("no agent named %q: see list_agents", agentName)
	}
	if agent.IsDisabled() {
		return "", fmt.Errorf("agent %q is disabled", agentName)
	}

	by, email := mcpCaller(r)
	run := store.Run{
		ID:             newRunID(),
		AgentNamespace: mcpAgentNamespace,
		AgentName:      agentName,
		SessionID:      key,
		Phase:          "Pending",
		Input:          mustJSON(map[string]string{"text": mcpPreface(by, email) + in.Text}),
		Source:         mustJSON(mcpSource{Trigger: "cli", By: by, Via: "mcp", Email: email}),
		CreatedAt:      store.NowRFC3339(),
	}
	if err := s.Store.Tx(r.Context(), func(tx store.Tx) error {
		if err := tx.CreateRun(run); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "agentrun.created", RunID: run.ID, Actor: "mcp",
			Detail: map[string]any{"agent": agentName, "namespace": mcpAgentNamespace, "session": sid, "by": by}})
	}); err != nil {
		return "", errors.New("could not create the run")
	}
	out := map[string]any{"run_id": run.ID, "session_id": sid, "agent": agentName, "phase": run.Phase,
		"next": "call get_run with this run_id to wait for the answer"}
	if continued && in.Agent != "" && in.Agent != agentName {
		out["note"] = fmt.Sprintf("this session belongs to agent %q; the agent argument was ignored", agentName)
	}
	if email == "" {
		out["co_author"] = "not set: this account's name is not an email address, so the agent was not told to add a Co-authored-by trailer"
	} else {
		out["co_author"] = email
	}
	return mustJSON(out), nil
}

// mcpRun loads a run and its outputs, but only a run that was started here.
func (s *Server) mcpRun(ctx context.Context, id string) (store.Run, []store.Output, error) {
	var run store.Run
	var outs []store.Output
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		got, e := tx.GetRun(id)
		if e != nil {
			return e
		}
		run = got
		outs, e = tx.ListOutputs(id)
		return e
	})
	if err != nil || !isMCPRun(run) {
		// One answer for "no such run" and "not yours to read": no probing.
		return store.Run{}, nil, fmt.Errorf("no run %q was started through this API", id)
	}
	return run, outs, nil
}

func isMCPRun(run store.Run) bool {
	var src mcpSource
	return strings.HasPrefix(run.SessionID, mcpSessionPrefix) &&
		json.Unmarshal([]byte(run.Source), &src) == nil && src.Via == "mcp"
}

func runDone(phase string) bool { return phase == "Succeeded" || phase == "Failed" }

func (s *Server) mcpGetRun(ctx context.Context, args json.RawMessage) (string, error) {
	var in struct {
		RunID       string `json:"run_id"`
		WaitSeconds *int   `json:"wait_seconds"`
	}
	if err := json.Unmarshal(args, &in); err != nil || strings.TrimSpace(in.RunID) == "" {
		return "", errors.New("run_id is required")
	}
	wait := mcpDefaultWait
	if in.WaitSeconds != nil {
		wait = time.Duration(*in.WaitSeconds) * time.Second
	}
	if wait < 0 {
		wait = 0
	}
	if wait > mcpMaxWait {
		wait = mcpMaxWait
	}
	deadline := time.Now().Add(wait)
	for {
		run, outs, err := s.mcpRun(ctx, in.RunID)
		if err != nil {
			return "", err
		}
		if runDone(run.Phase) || !time.Now().Before(deadline) {
			return mustJSON(mcpRunView(run, outs)), nil
		}
		select {
		case <-ctx.Done():
			return mustJSON(mcpRunView(run, outs)), nil
		case <-time.After(mcpPollInterval):
		}
	}
}

// mcpRunView is what a caller sees of a run: the answer apart from the progress
// lines, and what to do next when there is no answer yet.
func mcpRunView(run store.Run, outs []store.Output) map[string]any {
	var answer, progress []string
	for _, o := range outs {
		if o.Kind == "progress" {
			progress = append(progress, o.Content)
		} else {
			answer = append(answer, o.Content)
		}
	}
	if len(progress) > 10 {
		progress = progress[len(progress)-10:]
	}
	v := map[string]any{
		"run_id":     run.ID,
		"session_id": strings.TrimPrefix(run.SessionID, mcpSessionPrefix),
		"agent":      run.AgentName,
		"phase":      run.Phase,
		"done":       runDone(run.Phase),
	}
	if len(answer) > 0 {
		v["answer"] = strings.Join(answer, "\n\n")
	}
	if len(progress) > 0 && !runDone(run.Phase) {
		v["progress"] = progress
	}
	switch run.Phase {
	case "Blocked":
		v["next"] = "the run is waiting for a secret to be approved in kube-claw (Slack or the console); call get_run again once it is"
	case "Succeeded", "Failed":
	default:
		v["next"] = "still running: call get_run again"
	}
	return v
}

func (s *Server) mcpGetSession(ctx context.Context, args json.RawMessage) (string, error) {
	var in struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(args, &in); err != nil || !mcpSessionIDRe.MatchString(strings.TrimSpace(in.SessionID)) {
		return "", errors.New("session_id is required")
	}
	sid := strings.TrimSpace(in.SessionID)
	type turn struct {
		RunID  string `json:"run_id"`
		By     string `json:"by,omitempty"`
		At     string `json:"at"`
		Phase  string `json:"phase"`
		Text   string `json:"text"`
		Answer string `json:"answer,omitempty"`
	}
	turns := []turn{}
	agentName := ""
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		runs, e := tx.ListRunsBySession(mcpSessionPrefix+sid, mcpSessionRunLimit)
		if e != nil {
			return e
		}
		for _, run := range runs {
			if !isMCPRun(run) {
				continue
			}
			agentName = run.AgentName
			var src mcpSource
			_ = json.Unmarshal([]byte(run.Source), &src)
			var input struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal([]byte(run.Input), &input)
			t := turn{RunID: run.ID, By: src.By, At: run.CreatedAt, Phase: run.Phase,
				Text: strings.TrimPrefix(input.Text, mcpPreface(src.By, src.Email))}
			outs, e := tx.ListOutputs(run.ID)
			if e != nil {
				return e
			}
			var answer []string
			for _, o := range outs {
				if o.Kind != "progress" {
					answer = append(answer, o.Content)
				}
			}
			t.Answer = strings.Join(answer, "\n\n")
			turns = append(turns, t)
		}
		return nil
	})
	if err != nil {
		return "", errors.New("could not read the session")
	}
	if len(turns) == 0 {
		return "", fmt.Errorf("no session %q was started through this API", sid)
	}
	sort.SliceStable(turns, func(i, j int) bool { return turns[i].At < turns[j].At })
	return mustJSON(map[string]any{"session_id": sid, "agent": agentName, "turns": turns}), nil
}

package main

// The loopback listener a harnessed session runs for its Claude Code child:
//
//	/mcp   kube-claw's tools, as a minimal MCP server (streamable HTTP, JSON
//	       responses). The tools are the ones the built-in loop offers, minus
//	       bash (the harness has its own shell) and switch_model.
//	/…     a reverse proxy to the model API that adds the real API key.
//
// It listens on 127.0.0.1 only. Anything in the pod can reach it — including
// the agent's own shell commands — and that is fine by construction: it offers
// nothing the agent isn't already allowed to do (call its tools, call its
// model), and it never hands out the key or the session token it uses.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"

	"github.com/anthropics/anthropic-sdk-go"
)

// serve starts the loopback listener and records its base URL.
func (h *claudeHarness) serve(s *agentSession) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("harness loopback listener: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", s.serveMCP)
	mux.Handle("/", h.modelProxy())
	h.baseURL = "http://" + ln.Addr().String()
	go func() {
		if err := http.Serve(ln, mux); err != nil {
			fmt.Fprintf(os.Stderr, "claw-runner: harness loopback listener stopped: %v\n", err)
		}
	}()
	return nil
}

// modelProxy forwards model API calls to the turn's upstream with the real key.
// The inbound credential (Claude Code's placeholder) is always dropped, so the
// proxy can't be used to smuggle a different key through to the upstream.
func (h *claudeHarness) modelProxy() http.Handler {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			base, key := h.upstream()
			target, err := url.Parse(base)
			if err != nil || target.Host == "" {
				target = &url.URL{Scheme: "https", Host: "api.anthropic.com"}
			}
			pr.SetURL(target)
			pr.Out.Host = target.Host
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Del("X-Api-Key")
			if key != "" {
				pr.Out.Header.Set("X-Api-Key", key)
			}
		},
		FlushInterval: -1, // streamed responses (SSE) must not be buffered
	}
}

// mcpToolsHidden are built-in-loop tools the harness does not get over MCP.
var mcpToolsHidden = map[string]bool{
	"bash":         true, // Claude Code has its own shell
	"switch_model": true, // the harness is started on one model per turn
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// mcpTools is the session's tool list in MCP form.
func (s *agentSession) mcpTools() []mcpTool {
	var out []mcpTool
	for _, t := range s.tools {
		p := t.OfTool
		if p == nil || mcpToolsHidden[p.Name] {
			continue
		}
		schema := map[string]any{"type": "object", "properties": map[string]any{}}
		if props, ok := p.InputSchema.Properties.(map[string]any); ok && props != nil {
			schema["properties"] = props
		}
		if len(p.InputSchema.Required) > 0 {
			schema["required"] = p.InputSchema.Required
		}
		out = append(out, mcpTool{Name: p.Name, Description: toolDescription(p), InputSchema: schema})
	}
	return out
}

func toolDescription(p *anthropic.ToolParam) string {
	if p.Description.Valid() {
		return p.Description.Value
	}
	return ""
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// serveMCP answers MCP over streamable HTTP: one JSON-RPC message (or a batch)
// per POST, answered with plain JSON. There are no server-initiated messages,
// so the optional GET stream is declined.
func (s *agentSession) serveMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	body = bytes.TrimSpace(body)
	var reqs []rpcRequest
	batch := len(body) > 0 && body[0] == '['
	if batch {
		err = json.Unmarshal(body, &reqs)
	} else {
		var one rpcRequest
		err = json.Unmarshal(body, &one)
		reqs = []rpcRequest{one}
	}
	if err != nil {
		writeRPC(w, rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32700, Message: "parse error"}})
		return
	}
	var resps []rpcResponse
	for _, req := range reqs {
		if len(req.ID) == 0 {
			continue // a notification (e.g. notifications/initialized): no reply
		}
		resps = append(resps, s.handleRPC(r, req))
	}
	switch {
	case len(resps) == 0:
		w.WriteHeader(http.StatusAccepted)
	case batch:
		writeRPC(w, resps)
	default:
		writeRPC(w, resps[0])
	}
}

func writeRPC(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (s *agentSession) handleRPC(r *http.Request, req rpcRequest) rpcResponse {
	resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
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
			"protocolVersion": p.ProtocolVersion, // we use nothing version-specific
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "kube-claw", "version": "1"},
		}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		resp.Result = map[string]any{"tools": s.mcpTools()}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		_ = json.Unmarshal(req.Params, &p)
		known := false
		for _, t := range s.mcpTools() {
			known = known || t.Name == p.Name
		}
		if !known {
			// Never fall through to dispatchTool's default (bash) for a name the
			// harness was not offered.
			resp.Error = &rpcError{Code: -32602, Message: "unknown tool: " + p.Name}
			break
		}
		if len(p.Arguments) == 0 {
			p.Arguments = json.RawMessage("{}")
		}
		// The request context ends when Claude Code goes away (turn finished or
		// stopped), which is what should cancel a tool that is waiting on a human.
		text := s.dispatchTool(r.Context(), p.Name, p.Arguments)
		resp.Result = map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}
	default:
		resp.Error = &rpcError{Code: -32601, Message: "method not found: " + req.Method}
	}
	return resp
}

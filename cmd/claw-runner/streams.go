package main

// Streams access for the agent's shell (DESIGN.md §30.5). When the install is
// connected to Streams and this run's agent is linked there, the controller
// hands the run its own agent's short-lived Streams token. The runner keeps it
// in memory, refreshes it before it expires, and exports it into the bash
// tool's environment. The runner never sees any longer-lived Streams
// credential: the controller does the token exchange.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// streamsRefreshBefore: fetch a fresh token when less than this remains
	// (the controller re-mints once under five minutes remain).
	streamsRefreshBefore = 4 * time.Minute
	// streamsNoAccessBackoff: after the controller says this run has no
	// Streams access, don't ask again for this long.
	streamsNoAccessBackoff = 2 * time.Minute
	// streamsErrorBackoff: after a transient failure.
	streamsErrorBackoff = 30 * time.Second
)

// streamsToken is the controller's answer to POST /v1/runs/{id}/streams/token.
type streamsToken struct {
	Token       string   `json:"token"`
	ExpiresAt   int64    `json:"expiresAt"`
	BaseURL     string   `json:"baseUrl"`
	WorkspaceID string   `json:"workspaceId"`
	AgentID     string   `json:"agentId"`
	Scopes      []string `json:"scopes"`
}

// streamsCreds caches the current run's Streams token.
type streamsCreds struct {
	mu         sync.Mutex
	runID      string
	tok        *streamsToken
	retryAfter time.Time
	now        func() time.Time
	// fetch asks the controller (overridden in tests).
	fetch func(ctx context.Context, controllerURL, runID string) (*streamsToken, int, error)
}

var streamsState = &streamsCreds{}

func (c *streamsCreds) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// current returns a token for runID with comfortable lifetime left, asking
// the controller when needed. nil = this run has no Streams access right now.
func (c *streamsCreds) current(ctx context.Context, controllerURL, runID string) *streamsToken {
	if controllerURL == "" || runID == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock()
	if c.runID != runID {
		// A warm pod moved on to another run: its token is that run's own.
		c.runID, c.tok, c.retryAfter = runID, nil, time.Time{}
	}
	if c.tok != nil && time.Unix(c.tok.ExpiresAt, 0).Sub(now) >= streamsRefreshBefore {
		return c.tok
	}
	if now.Before(c.retryAfter) {
		return c.usable(now)
	}
	fetch := c.fetch
	if fetch == nil {
		fetch = fetchStreamsToken
	}
	fctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	tok, status, err := fetch(fctx, controllerURL, runID)
	cancel()
	switch {
	case err == nil && status == http.StatusOK && tok != nil && tok.Token != "":
		c.tok, c.retryAfter = tok, time.Time{}
	case err == nil && status == http.StatusNotFound:
		// No connection, agent not linked, disabled on either side, or opted
		// out: drop anything we held.
		c.tok, c.retryAfter = nil, now.Add(streamsNoAccessBackoff)
	default:
		c.retryAfter = now.Add(streamsErrorBackoff)
	}
	return c.usable(now)
}

// usable returns the held token only while it has not expired.
func (c *streamsCreds) usable(now time.Time) *streamsToken {
	if c.tok != nil && time.Unix(c.tok.ExpiresAt, 0).After(now) {
		return c.tok
	}
	return nil
}

func fetchStreamsToken(ctx context.Context, controllerURL, runID string) (*streamsToken, int, error) {
	if os.Getenv("CLAW_TOKEN") == "" {
		return nil, http.StatusNotFound, nil
	}
	resp, err := authedDo(ctx, http.MethodPost, fmt.Sprintf("%s/v1/runs/%s/streams/token", controllerURL, runID), nil)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, nil
	}
	var tok streamsToken
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil {
		return nil, 0, err
	}
	return &tok, http.StatusOK, nil
}

// streamsEnvOf is the environment a token contributes to the bash tool.
func streamsEnvOf(tok *streamsToken) []string {
	if tok == nil {
		return nil
	}
	return []string{
		"STREAMS_URL=" + tok.BaseURL,
		"STREAMS_TOKEN=" + tok.Token,
		"STREAMS_WORKSPACE_ID=" + tok.WorkspaceID,
		"STREAMS_AGENT_ID=" + tok.AgentID,
	}
}

// streamsEnv returns the STREAMS_* variables for the session's current run,
// refreshed as needed; nil when the run has no Streams access.
func (s *agentSession) streamsEnv(ctx context.Context) []string {
	return streamsEnvOf(streamsState.current(ctx, s.controllerURL, s.currentRunID()))
}

// loadStreamsAccess tells the agent (once, at pod start) that it can act in
// Streams as itself. Nothing is added when the run has no access. The token
// itself never enters the prompt.
func (s *agentSession) loadStreamsAccess(ctx context.Context) {
	// A harnessed agent (Claude Code) runs its own commands, so the runner has
	// no per-command environment to put a fresh token in, and the coding image
	// keeps tokens out of the agent's shell altogether. Until that image has a
	// Streams wrapper, such an agent is given no pod token and is not told it
	// has one (DESIGN.md §30.7).
	if s.harness != nil {
		return
	}
	tok := streamsState.current(ctx, s.controllerURL, s.currentRunID())
	if tok == nil {
		return
	}
	s.sys += "\n\n" + streamsNote(tok)
}

func streamsNote(tok *streamsToken) string {
	return "You have your own identity in Streams (" + tok.BaseURL + "). In bash, STREAMS_URL, STREAMS_TOKEN, STREAMS_WORKSPACE_ID and STREAMS_AGENT_ID are set: " +
		"call the Streams API as yourself with `curl -H \"Authorization: Bearer $STREAMS_TOKEN\" \"$STREAMS_URL/api/...\"`. " +
		"The token is short-lived and replaced automatically, so read it from the environment in every command; never print, save, or share it. " +
		"It allows: " + strings.Join(tok.Scopes, ", ") + ". You only reach streams and chats you have been added to in Streams."
}

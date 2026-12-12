package streamstest

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// These tests pin the fake's token verification, so tests that use it really
// do exercise the contract (issuer discovery + JWKS, iss, aud, sub, lifetime).

func post(t *testing.T, u, bearer, contentType, body string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, u, strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestFakeVerifiesRuntimeTokens(t *testing.T) {
	iss, err := StartIssuer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer iss.Close()
	other, _ := StartIssuer("127.0.0.1:0")
	defer other.Close()
	s := NewServer()
	defer s.Close()
	aud := s.AddRuntime(iss.Issuer(), "rt", []Workspace{{ID: "ws", Name: "WS"}}, []string{"work:read"})
	ctx := context.Background()
	sync := func(tok string) int {
		return post(t, s.URL+"/api/agent-runtime/sync", tok, "application/json", `{"runtime":{"kind":"t"},"full":false,"agents":[]}`)
	}
	mint := func(i *Issuer, sub, audience string, ttl time.Duration) string {
		tok, _, err := i.Mint(ctx, sub, audience, nil, ttl)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	good := mint(iss, "system:controller", aud, 5*time.Minute)
	if code := sync(good); code != http.StatusOK {
		t.Fatalf("a valid control token should sync, got %d", code)
	}
	// Not single-use: a bearer token is valid until it expires.
	if code := sync(good); code != http.StatusOK {
		t.Fatalf("runtime tokens are not single-use, got %d", code)
	}
	cases := map[string]string{
		"wrong audience":      mint(iss, "system:controller", s.URL+"/api/agent-runtimes/app_999", time.Minute),
		"another RP audience": mint(iss, "system:controller", "https://sts.example.com", time.Minute),
		"another issuer":      mint(other, "system:controller", aud, time.Minute),
		"tampered":            good[:len(good)-4] + "AAAA",
		"garbage":             "not.a.jwt",
	}
	for name, tok := range cases {
		if code := sync(tok); code != http.StatusUnauthorized {
			t.Errorf("%s: expected 401, got %d", name, code)
		}
	}
	// Expired (beyond the 60s allowance).
	iss.Now = func() time.Time { return time.Now().Add(-20 * time.Minute) }
	if code := sync(mint(iss, "system:controller", aud, 5*time.Minute)); code != http.StatusUnauthorized {
		t.Errorf("expired: expected 401, got %d", code)
	}
	iss.Now = nil
	// An agent's token cannot sync (valid, but not the control subject).
	if code := sync(mint(iss, "agent:ns:a", aud, time.Minute)); code != http.StatusForbidden {
		t.Errorf("agent subject on sync: expected 403, got %d", code)
	}

	exchange := func(tok, ws, scope string) int {
		form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {tok},
			"workspace_id": {ws}, "scope": {scope}}
		return post(t, s.URL+"/api/agents/oauth/token", "", "application/x-www-form-urlencoded", form.Encode())
	}
	// Register one agent, then exchange as it.
	body := `{"runtime":{"kind":"t"},"full":true,"agents":[{"externalId":"ns/a","subject":"agent:ns:a","name":"A","disabled":false}]}`
	if code := post(t, s.URL+"/api/agent-runtime/sync", good, "application/json", body); code != http.StatusOK {
		t.Fatalf("sync with an agent: %d", code)
	}
	agentTok := mint(iss, "agent:ns:a", aud, 5*time.Minute)
	if code := exchange(agentTok, "ws", "work:read"); code != http.StatusOK {
		t.Fatalf("exchange for the agent's own token: %d", code)
	}
	for name, code := range map[string]int{
		"control subject cannot exchange": exchange(good, "ws", "work:read"),
		"unknown subject":                 exchange(mint(iss, "agent:ns:b", aud, time.Minute), "ws", "work:read"),
		"scope outside approved":          exchange(agentTok, "ws", "work:claim"),
		"workspace not allowed":           exchange(agentTok, "elsewhere", "work:read"),
		"another issuer":                  exchange(mint(other, "agent:ns:a", aud, time.Minute), "ws", "work:read"),
	} {
		if code == http.StatusOK {
			t.Errorf("%s: must be refused", name)
		}
	}
	if s.TokenCount() != 1 {
		t.Fatalf("exactly one agent token should have been issued, got %d", s.TokenCount())
	}
	s.SetAgentDisabled("ns/a", true)
	if code := exchange(agentTok, "ws", "work:read"); code == http.StatusOK {
		t.Error("a Streams-disabled agent must not get a token")
	}
}

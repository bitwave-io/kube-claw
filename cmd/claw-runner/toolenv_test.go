package main

import (
	"strings"
	"testing"
)

// TestToolEnvStripsCredentials verifies the bash tool's environment excludes the
// runner's own credentials (Finding #4) while preserving the agent's materialized
// secret env and ordinary process env (PATH, cloud config, etc.).
func TestToolEnvStripsCredentials(t *testing.T) {
	t.Setenv("CLAW_TOKEN", "sess-tok")
	t.Setenv("CLAW_REFRESH_TOKEN", "refresh-tok")
	t.Setenv("CLAW_TOKEN_EXPIRES_AT", "123")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
	// A materialized secret (delivered as env) and cloud config must survive.
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "/secrets/gcp.json")
	t.Setenv("MY_AGENT_SECRET", "keep-me")

	got := map[string]string{}
	for _, kv := range toolEnv() {
		if i := strings.IndexByte(kv, '='); i >= 0 {
			got[kv[:i]] = kv[i+1:]
		}
	}

	for _, denied := range []string{"CLAW_TOKEN", "CLAW_REFRESH_TOKEN", "CLAW_TOKEN_EXPIRES_AT", "ANTHROPIC_API_KEY"} {
		if _, ok := got[denied]; ok {
			t.Errorf("%s must NOT be in the tool environment", denied)
		}
	}
	for _, kept := range []string{"GOOGLE_APPLICATION_CREDENTIALS", "MY_AGENT_SECRET", "PATH"} {
		if _, ok := got[kept]; !ok {
			t.Errorf("%s must be passed through to the tool environment", kept)
		}
	}
	if got["MY_AGENT_SECRET"] != "keep-me" {
		t.Errorf("materialized secret value mangled: %q", got["MY_AGENT_SECRET"])
	}
}

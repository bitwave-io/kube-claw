// Package secretscan checks text an agent sends out of its pod for secrets,
// removes them, and reports what it found so the caller can flag it
// (DESIGN.md §8.4).
//
// It looks for two things:
//
//  1. Values kube-claw itself holds — every shared secret, every agent's
//     private secret, every model and provider API key — in the forms an echo
//     usually takes: verbatim, JSON-escaped, base64, hex, and (for a key file
//     or a multi-line value) its sensitive parts on their own. Any agent's
//     output is checked against all of them, not just the ones that agent was
//     given: a value turning up where it shouldn't is exactly the case to catch.
//  2. Text shaped like a credential nobody registered here: private-key blocks
//     and a short list of provider token formats with distinctive prefixes.
//     The list is deliberately narrow — a format that also appears in ordinary
//     operational output (an AWS access key ID in an IAM listing) is left alone.
//
// Honest bound: this stops an echo, not an adversary. An agent that splits,
// re-encodes or encrypts a value gets it past any output filter, and an agent
// with a shell and a network doesn't need its reply to move data. Masking is a
// tripwire and a cleanup, not a boundary.
package secretscan

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"github.com/traego/kube-claw/internal/agentsecrets"
	"github.com/traego/kube-claw/internal/models"
	"github.com/traego/kube-claw/internal/secrets"
	"github.com/traego/kube-claw/internal/store"
)

// Placeholder replaces a secret in outgoing text.
const Placeholder = "[secret removed]"

// AuditType is the audit event recorded when an output is masked.
const AuditType = "secret.leak_blocked"

// Finding kinds.
const (
	KindShared  = "shared-secret"
	KindPrivate = "private-secret"
	KindModel   = "model-key"
	KindPattern = "credential-pattern"
)

// minLen is the shortest value (or part of one) that is matched. Shorter
// strings match too much ordinary text to mask safely.
const minLen = 8

// Finding is one secret found in a piece of text. It never carries the value.
type Finding struct {
	Kind string `json:"kind"`
	// Name says which: a shared secret's name, the agent that owns a private
	// secret (its name stays hidden), a model or provider, or the token format.
	Name     string `json:"name"`
	SecretID string `json:"-"` // shared secrets only, for the audit row
	Count    int    `json:"count"`
}

// Scanner finds and masks secrets. A nil *Scanner masks nothing.
type Scanner struct {
	Store  store.Store
	Cipher secrets.Cipher
	// AgentSecrets supplies agents' private secret values (nil = none).
	AgentSecrets *agentsecrets.Service
}

// known is one registered value and the forms of it to look for.
type known struct {
	kind, name, secretID string
	forms                []string
}

// Scan returns text with every secret replaced by Placeholder, and what was
// found. With nothing found it returns text unchanged and nil.
func (s *Scanner) Scan(ctx context.Context, text string) (string, []Finding) {
	if s == nil || len(text) < minLen {
		return text, nil
	}
	var findings []Finding
	for _, k := range s.known(ctx) {
		n := 0
		for _, f := range k.forms {
			if c := strings.Count(text, f); c > 0 {
				n += c
				text = strings.ReplaceAll(text, f, Placeholder)
			}
		}
		if n > 0 {
			findings = append(findings, Finding{Kind: k.kind, Name: k.name, SecretID: k.secretID, Count: n})
		}
	}
	for _, p := range patterns {
		n := 0
		text = p.re.ReplaceAllStringFunc(text, func(string) string {
			n++
			return Placeholder
		})
		if n > 0 {
			findings = append(findings, Finding{Kind: KindPattern, Name: p.name, Count: n})
		}
	}
	return text, findings
}

// known gathers every value kube-claw holds. Longest values first, so a value
// that contains another is removed whole.
func (s *Scanner) known(ctx context.Context) []known {
	var out []known
	add := func(kind, name, id string, value []byte) {
		if forms := formsOf(string(value)); len(forms) > 0 {
			out = append(out, known{kind: kind, name: name, secretID: id, forms: forms})
		}
	}
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		secs, _ := tx.ListSecrets()
		for _, sec := range secs {
			v, err := tx.LatestSecretVersion(sec.ID)
			if err != nil {
				continue // no value yet
			}
			if pt, err := s.Cipher.Decrypt(v.Ciphertext, []byte(sec.ID)); err == nil {
				add(KindShared, sec.Name, sec.ID, pt)
			}
		}
		ms, _ := tx.ListModels()
		for _, m := range ms {
			if len(m.APIKeyCiphertext) == 0 {
				continue
			}
			if pt, err := s.Cipher.Decrypt(m.APIKeyCiphertext, []byte(models.APIKeyAD)); err == nil {
				add(KindModel, m.Name, "", pt)
			}
		}
		ps, _ := tx.ListProviders()
		for _, p := range ps {
			if len(p.APIKeyCiphertext) == 0 {
				continue
			}
			if pt, err := s.Cipher.Decrypt(p.APIKeyCiphertext, []byte(models.APIKeyAD)); err == nil {
				add(KindModel, p.Name, "", pt)
			}
		}
		return nil
	})
	if s.AgentSecrets != nil {
		for _, p := range s.AgentSecrets.Plaintexts(ctx) {
			add(KindPrivate, p.Agent, "", p.Value)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].forms[0]) > len(out[j].forms[0]) })
	return out
}

// sensitiveKey marks the fields of a JSON credential worth matching on their
// own (a service-account file's private_key, an OAuth client_secret, …).
var sensitiveKey = regexp.MustCompile(`(?i)(key|secret|token|passw|credential)`)

// formsOf lists the strings to look for in place of one secret value, longest
// first. Empty when the value is too short to match safely.
func formsOf(value string) []string {
	value = strings.TrimSpace(value)
	if len(value) < minLen {
		return nil
	}
	seen := map[string]bool{}
	var forms []string
	add := func(f string) {
		if len(f) >= minLen && !seen[f] {
			seen[f] = true
			forms = append(forms, f)
		}
	}
	withEncodings := func(v string) {
		add(v)
		add(jsonEscaped(v))
		add(base64.StdEncoding.EncodeToString([]byte(v)))
		add(base64.RawStdEncoding.EncodeToString([]byte(v)))
		add(base64.URLEncoding.EncodeToString([]byte(v)))
		add(base64.RawURLEncoding.EncodeToString([]byte(v)))
		add(hex.EncodeToString([]byte(v)))
	}
	withEncodings(value)

	// A JSON credential (a service-account key file): its secret-bearing fields
	// are matched on their own, since an agent rarely echoes the whole file.
	var obj any
	if json.Unmarshal([]byte(value), &obj) == nil {
		walkJSON(obj, "", func(key, leaf string) {
			if sensitiveKey.MatchString(key) && !strings.HasPrefix(leaf, "http") && len(leaf) >= 2*minLen {
				add(leaf)
				add(jsonEscaped(leaf))
				for _, line := range strings.Split(leaf, "\n") {
					addLine(add, line)
				}
			}
		})
	} else if strings.Contains(value, "\n") {
		// Any other multi-line value (a PEM key, an env file): its long lines.
		for _, line := range strings.Split(value, "\n") {
			addLine(add, line)
		}
	}
	sort.SliceStable(forms, func(i, j int) bool { return len(forms[i]) > len(forms[j]) })
	return forms
}

// addLine adds one line of a multi-line value if it is long enough to be
// distinctive and isn't boilerplate every key file shares.
func addLine(add func(string), line string) {
	line = strings.TrimSpace(line)
	if len(line) >= 3*minLen && !strings.HasPrefix(line, "-----") {
		add(line)
	}
}

func walkJSON(v any, key string, leaf func(key, value string)) {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			walkJSON(child, k, leaf)
		}
	case []any:
		for _, child := range t {
			walkJSON(child, key, leaf)
		}
	case string:
		leaf(key, t)
	}
}

// jsonEscaped is v as it appears inside a JSON string.
func jsonEscaped(v string) string {
	b, err := json.Marshal(v)
	if err != nil || len(b) < 2 {
		return v
	}
	return string(b[1 : len(b)-1])
}

// patterns are credential formats distinctive enough to mask on sight. Keep
// this list to formats that don't occur in ordinary operational output.
var patterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"private key", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)},
	{"Anthropic API key", regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}`)},
	{"OpenAI API key", regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{40,}`)},
	{"GitHub token", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})`)},
	{"GitLab token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}`)},
	{"Slack token", regexp.MustCompile(`\bxox[abeoprs]-[A-Za-z0-9-]{20,}|\bxapp-\d-[A-Za-z0-9-]{20,}`)},
	{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{"Stripe secret key", regexp.MustCompile(`\b[sr]k_live_[0-9A-Za-z]{24,}`)},
	// Streams agent tokens (the short-lived one a pod is handed, DESIGN.md
	// §30.5), application keys, client secrets and runtime connect codes.
	{"Streams credential", regexp.MustCompile(`\bstr_(?:agt|app|client|rtcode)_[A-Za-z0-9_-]{20,}`)},
}

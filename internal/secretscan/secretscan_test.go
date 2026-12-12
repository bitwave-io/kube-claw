package secretscan

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/agentsecrets"
	"github.com/traego/kube-claw/internal/models"
	"github.com/traego/kube-claw/internal/secrets"
	"github.com/traego/kube-claw/internal/store"
	"github.com/traego/kube-claw/internal/store/sqlite"
)

const (
	ns         = "claw-agents"
	sharedVal  = "db-pass-7fK2mQ9xLw"
	privateVal = "billing-key-Zt41pR8sVn"
	modelVal   = "model-key-0aB3cD5eF7gH"
)

// A made-up service-account key: only its private_key should be matched on its
// own, not its public fields.
var keyFile = `{"type":"service_account","project_id":"acme-prod-123456","private_key_id":"0123456789abcdef0123456789abcdef",` +
	`"private_key":"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\nq8Zx1Yw2Vv3Uu4Tt5Ss6Rr7Qq8Pp9Oo0Nn1Mm2Ll3Kk4Jj5Ii6Hh\n-----END PRIVATE KEY-----\n",` +
	`"client_email":"reader@acme-prod-123456.iam.gserviceaccount.com","token_uri":"https://oauth2.googleapis.com/token"}`

func newScanner(t *testing.T) *Scanner {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := sqlite.Open(ctx, filepath.Join(dir, "claw.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	cipher, err := secrets.NewLocalCipher(filepath.Join(dir, "master.keyset"))
	if err != nil {
		t.Fatal(err)
	}
	sec := &secrets.Service{Store: st, Cipher: cipher}
	for name, val := range map[string]string{"db-password": sharedVal, "gcp-key": keyFile, "pin": "1234"} {
		if _, err := sec.CreateSecret(ctx, ns, name, "generic", "", []string{"U1"}); err != nil {
			t.Fatal(err)
		}
		if err := sec.PutValue(ctx, ns, name, []byte(val), "test"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := sec.CreateSecret(ctx, ns, "no-value-yet", "generic", "", []string{"U1"}); err != nil {
		t.Fatal(err)
	}
	ms := &models.Service{Store: st, Cipher: cipher}
	if err := ms.Upsert(ctx, store.Model{Name: "opus", Provider: "anthropic", ModelID: "claude-opus", Enabled: true}, modelVal, true); err != nil {
		t.Fatal(err)
	}
	as := &agentsecrets.Service{Store: st, Cipher: cipher, RunnerImage: "runner:1"}
	billing := &clawv1alpha1.Agent{
		ObjectMeta: metav1.ObjectMeta{Name: "billing", Namespace: ns, UID: "uid-1",
			Annotations: map[string]string{clawv1alpha1.AnnotationCreatedBy: "alice"}},
		Spec: clawv1alpha1.AgentSpec{Image: "tools@sha256:abc"},
	}
	if err := as.Put(ctx, billing, "alice", "billing-api-key", "", []byte(privateVal)); err != nil {
		t.Fatal(err)
	}
	return &Scanner{Store: st, Cipher: cipher, AgentSecrets: as}
}

func find(fs []Finding, kind, name string) *Finding {
	for i := range fs {
		if fs[i].Kind == kind && fs[i].Name == name {
			return &fs[i]
		}
	}
	return nil
}

// Every kind of value kube-claw holds is removed from any agent's output, and
// the finding says which secret it was without carrying the value.
func TestMasksEverythingTheInstallHolds(t *testing.T) {
	s, ctx := newScanner(t), context.Background()
	in := "db " + sharedVal + ", key " + privateVal + ", model " + modelVal + ", again " + sharedVal
	out, found := s.Scan(ctx, in)
	for _, v := range []string{sharedVal, privateVal, modelVal} {
		if strings.Contains(out, v) {
			t.Errorf("output still carries %q: %s", v, out)
		}
	}
	if strings.Count(out, Placeholder) != 4 {
		t.Errorf("want 4 placeholders: %s", out)
	}
	if f := find(found, KindShared, "db-password"); f == nil || f.Count != 2 || f.SecretID == "" {
		t.Errorf("shared finding = %+v (all: %+v)", f, found)
	}
	// A private secret is reported by its agent, never by its own name.
	if f := find(found, KindPrivate, ns+"/billing"); f == nil {
		t.Errorf("no private finding: %+v", found)
	}
	if f := find(found, KindModel, "opus"); f == nil {
		t.Errorf("no model-key finding: %+v", found)
	}
	b, _ := json.Marshal(found)
	for _, v := range []string{sharedVal, privateVal, modelVal, "billing-api-key"} {
		if strings.Contains(string(b), v) {
			t.Errorf("findings leak %q: %s", v, b)
		}
	}
}

// The usual ways a value gets echoed without being typed out verbatim.
func TestMasksCommonEncodings(t *testing.T) {
	s, ctx := newScanner(t), context.Background()
	quoted, _ := json.Marshal(keyFile)
	for name, in := range map[string]string{
		"base64":            "token: " + base64.StdEncoding.EncodeToString([]byte(sharedVal)),
		"base64 raw url":    base64.RawURLEncoding.EncodeToString([]byte(privateVal)),
		"hex":               hex.EncodeToString([]byte(sharedVal)),
		"json-escaped file": `{"creds":` + string(quoted) + `}`,
		"whole file":        "here it is:\n" + keyFile,
	} {
		out, found := s.Scan(ctx, in)
		if len(found) == 0 || !strings.Contains(out, Placeholder) {
			t.Errorf("%s: not masked: %s", name, out)
		}
		for _, v := range []string{sharedVal, privateVal, "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7", "q8Zx1Yw2Vv3Uu4Tt5Ss6Rr7Qq8Pp9Oo0Nn1Mm2Ll3Kk4Jj5Ii6Hh"} {
			if strings.Contains(out, v) {
				t.Errorf("%s: output still carries %q", name, v)
			}
		}
	}
}

// A key file's secret part is caught on its own; its public fields are not
// secrets and stay readable.
func TestKeyFileParts(t *testing.T) {
	s, ctx := newScanner(t), context.Background()
	out, found := s.Scan(ctx, "one line of it: q8Zx1Yw2Vv3Uu4Tt5Ss6Rr7Qq8Pp9Oo0Nn1Mm2Ll3Kk4Jj5Ii6Hh")
	if find(found, KindShared, "gcp-key") == nil || strings.Contains(out, "q8Zx1Yw2") {
		t.Errorf("a line of the private key got through: %s (%+v)", out, found)
	}
	plain := "Using reader@acme-prod-123456.iam.gserviceaccount.com in project acme-prod-123456 via https://oauth2.googleapis.com/token"
	if out, found := s.Scan(ctx, plain); out != plain || found != nil {
		t.Errorf("public fields of a key file were masked: %s (%+v)", out, found)
	}
}

// Credentials nobody registered here are caught by shape.
func TestMasksCredentialShapes(t *testing.T) {
	s, ctx := newScanner(t), context.Background()
	for name, in := range map[string]string{
		"private key":        "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----",
		"GitHub token":       "ghp_" + strings.Repeat("a1B2", 9),
		"Slack token":        "xoxb-" + strings.Repeat("1234567890-", 3) + "abcdefghij",
		"Anthropic API key":  "sk-ant-" + strings.Repeat("x9", 20),
		"Stripe secret key":  "sk_live_" + strings.Repeat("7q", 14),
		"Streams credential": "str_agt_" + strings.Repeat("a1B_-", 8) + "xyz",
	} {
		out, found := s.Scan(ctx, "found this: "+in+" — done")
		if f := find(found, KindPattern, name); f == nil {
			t.Errorf("%s not flagged: %+v", name, found)
		}
		if !strings.HasPrefix(out, "found this: "+Placeholder) || !strings.HasSuffix(out, " — done") {
			t.Errorf("%s: surrounding text damaged or secret kept: %s", name, out)
		}
	}
}

// Ordinary output is left exactly as it was: short values, identifiers that
// only resemble credentials, and the boilerplate every key file shares.
func TestLeavesOrdinaryTextAlone(t *testing.T) {
	s, ctx := newScanner(t), context.Background()
	for _, in := range []string{
		"The pin is 1234 and the total was $1,234.00.",                          // a 4-char secret value is too short to match
		"Access key AKIAIOSFODNN7EXAMPLE was last used on 2026-11-02.",          // key IDs are identifiers, not secrets
		"commit 9fceb02d0ae598e95dc970b74767f19372d61af8 on branch sk-refactor", // hashes and sk- words
		"Rotate it: the file starts with -----BEGIN PRIVATE KEY----- as usual.", // a header alone is not a key
		"See https://oauth2.googleapis.com/token for the token_uri.",
		"",
	} {
		if out, found := s.Scan(ctx, in); out != in || found != nil {
			t.Errorf("changed ordinary text:\n in: %s\nout: %s\n%+v", in, out, found)
		}
	}
}

// Masking a JSON document leaves it valid JSON.
func TestMaskedJSONStaysValid(t *testing.T) {
	s, ctx := newScanner(t), context.Background()
	doc, _ := json.Marshal(map[string]any{"note": "key " + sharedVal, "file": keyFile, "n": 3})
	out, found := s.Scan(ctx, string(doc))
	if len(found) == 0 {
		t.Fatal("nothing found")
	}
	var back map[string]any
	if err := json.Unmarshal([]byte(out), &back); err != nil {
		t.Fatalf("masked JSON no longer parses: %v\n%s", err, out)
	}
}

func TestNilScanner(t *testing.T) {
	var s *Scanner
	if out, found := s.Scan(context.Background(), sharedVal); out != sharedVal || found != nil {
		t.Fatal("a nil scanner must pass text through")
	}
}

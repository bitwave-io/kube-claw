package apihttp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clawv1alpha1 "github.com/traego/kube-claw/api/v1alpha1"
	"github.com/traego/kube-claw/internal/approvals"
	"github.com/traego/kube-claw/internal/oidcissuer"
	"github.com/traego/kube-claw/internal/secrets"
	"github.com/traego/kube-claw/internal/store"
)

const testProvider = "projects/123456789/locations/global/workloadIdentityPools/kube-claw/providers/claw"

// fedServer is fullServer plus an OIDC issuer, a gcp-wif credential "gcp-fed",
// and a run of the gcp-cost agent.
func fedServer(t *testing.T) (*Server, store.Secret) {
	t.Helper()
	ctx := context.Background()
	s := fullServer(t)
	iss, err := oidcissuer.New(ctx, s.Store, s.Secrets.Cipher, "https://claw.example.com")
	if err != nil {
		t.Fatal(err)
	}
	s.OIDC = iss
	sec, err := s.Secrets.CreateSecret(ctx, "claw-agents", "gcp-fed", oidcissuer.TypeGCP, "billing reader", []string{"U1"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := `{"provider":"` + testProvider + `","serviceAccount":"billing@p.iam.gserviceaccount.com"}`
	if err := s.Secrets.PutValue(ctx, "claw-agents", "gcp-fed", []byte(cfg), "test"); err != nil {
		t.Fatal(err)
	}
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		return tx.CreateRun(store.Run{ID: "run-1", AgentNamespace: "claw-agents", AgentName: "gcp-cost", Phase: "Running"})
	})
	return s, sec
}

func grantOnDemand(t *testing.T, s *Server, sec store.Secret, id string) {
	t.Helper()
	a := testAgent()
	if err := s.Store.Tx(context.Background(), func(tx store.Tx) error {
		return tx.CreateGrant(store.Grant{ID: id, AgentNamespace: "claw-agents", AgentName: "gcp-cost", SecretID: sec.ID,
			ImageDigest: a.Status.SelectedImageDigest, AgentSpecHash: a.Status.AgentSpecHash,
			DeliveryHash: approvals.OnDemandDeliveryHash, ApprovedBy: "U1"})
	}); err != nil {
		t.Fatal(err)
	}
}

// verifyFed checks a token the way GCP would: signature against the published
// JWKS, issuer, and the provider's default audience.
func verifyFed(t *testing.T, s *Server, raw string) (jwt.Claims, oidcissuer.Claims) {
	t.Helper()
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	set := s.OIDC.JWKS()
	keys := set.Key(tok.Headers[0].KeyID)
	if len(keys) != 1 {
		t.Fatal("token kid not in JWKS")
	}
	var std jwt.Claims
	var c oidcissuer.Claims
	if err := tok.Claims(keys[0].Key, &std, &c); err != nil {
		t.Fatal(err)
	}
	if err := std.Validate(jwt.Expected{Issuer: "https://claw.example.com",
		AnyAudience: jwt.Audience{"https://iam.googleapis.com/" + testProvider}, Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	return std, c
}

func TestRequestedSecretDeliversFederatedCredential(t *testing.T) {
	s, sec := fedServer(t)
	h := s.handler()
	tok, _ := s.Signer.Issue("run-1", nil, time.Minute)

	// Not granted yet → 204, exactly like an ordinary secret.
	if rr := doAuth(t, h, http.MethodGet, "/v1/runs/run-1/requested-secret?name=gcp-fed", "", tok); rr.Code != http.StatusNoContent {
		t.Fatalf("ungranted = %d", rr.Code)
	}
	grantOnDemand(t, s, sec, "grant-1")

	rr := doAuth(t, h, http.MethodGet, "/v1/runs/run-1/requested-secret?name=gcp-fed", "", tok)
	if rr.Code != http.StatusOK {
		t.Fatalf("granted = %d %s", rr.Code, rr.Body)
	}
	var got struct {
		Kind, Path, Content, TokenPath, Token, Subject string
		Env                                            map[string]string
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Kind != oidcissuer.TypeGCP || got.TokenPath != "/var/run/claw/secrets/gcp-fed.token" ||
		got.Env["GOOGLE_APPLICATION_CREDENTIALS"] != got.Path || got.Subject != "agent:claw-agents:gcp-cost" {
		t.Fatalf("payload = %+v", got)
	}
	cfg, _ := base64.StdEncoding.DecodeString(got.Content)
	if !strings.Contains(string(cfg), `"external_account"`) || !strings.Contains(string(cfg), "billing@p.iam.gserviceaccount.com") {
		t.Fatalf("credential config = %s", cfg)
	}
	std, c := verifyFed(t, s, got.Token)
	if std.Subject != "agent:claw-agents:gcp-cost" || c.RunID != "run-1" || c.Credential != "gcp-fed" ||
		c.ApprovedBy != "U1" || c.ImageDigest != "sha256:abc" {
		t.Fatalf("claims = %+v %+v", std, c)
	}
	// The stored config never leaks as a raw "value" field, and nothing in the
	// response is a long-lived key.
	if strings.Contains(rr.Body.String(), "private_key") {
		t.Fatal("response carries a key")
	}
}

func TestOIDCTokenRefreshFollowsTheGrant(t *testing.T) {
	s, sec := fedServer(t)
	h := s.handler()
	tok, _ := s.Signer.Issue("run-1", nil, time.Minute)
	body := `{"name":"gcp-fed"}`

	if rr := doAuth(t, h, http.MethodPost, "/v1/runs/run-1/oidc-token", body, tok); rr.Code != http.StatusForbidden {
		t.Fatalf("no grant → %d, want 403", rr.Code)
	}
	grantOnDemand(t, s, sec, "grant-1")
	rr := doAuth(t, h, http.MethodPost, "/v1/runs/run-1/oidc-token", body, tok)
	if rr.Code != http.StatusOK {
		t.Fatalf("granted → %d %s", rr.Code, rr.Body)
	}
	var out struct {
		Token          string
		TokenExpiresAt int64
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	verifyFed(t, s, out.Token)

	// Another run's token can't mint for this run.
	other, _ := s.Signer.Issue("run-2", nil, time.Minute)
	if rr := doAuth(t, h, http.MethodPost, "/v1/runs/run-1/oidc-token", body, other); rr.Code != http.StatusUnauthorized {
		t.Fatalf("cross-run → %d, want 401", rr.Code)
	}
	// Ordinary secrets are never minted for.
	_, _ = s.Secrets.CreateSecret(context.Background(), "claw-agents", "plain", "", "", nil)
	if rr := doAuth(t, h, http.MethodPost, "/v1/runs/run-1/oidc-token", `{"name":"plain"}`, tok); rr.Code != http.StatusNotFound {
		t.Fatalf("plain secret → %d, want 404", rr.Code)
	}
	// Revoke → minting stops immediately.
	_ = s.Store.Tx(context.Background(), func(tx store.Tx) error { return tx.RevokeGrant("grant-1", "test") })
	if rr := doAuth(t, h, http.MethodPost, "/v1/runs/run-1/oidc-token", body, tok); rr.Code != http.StatusForbidden {
		t.Fatalf("revoked → %d, want 403", rr.Code)
	}
}

func TestMaterializeFederatedSpecSecret(t *testing.T) {
	s, sec := fedServer(t)
	// Declare gcp-fed in the agent spec and grant it on that delivery.
	ref := clawv1alpha1.SecretRef{Name: "gcp-fed", Delivery: clawv1alpha1.DeliverySpec{Path: "/p", Mode: "0400"}}
	var a clawv1alpha1.Agent
	c := s.Reader.(client.Client) // fullServer's reader is a fake client
	_ = c.Get(context.Background(), client.ObjectKey{Namespace: "claw-agents", Name: "gcp-cost"}, &a)
	a.Spec.Secrets = append(a.Spec.Secrets, ref)
	if err := c.Update(context.Background(), &a); err != nil {
		t.Fatal(err)
	}
	_ = s.Store.Tx(context.Background(), func(tx store.Tx) error {
		return tx.CreateGrant(store.Grant{ID: "g-spec", AgentNamespace: "claw-agents", AgentName: "gcp-cost", SecretID: sec.ID,
			ImageDigest: "sha256:abc", AgentSpecHash: "sha256:spec",
			DeliveryHash: secrets.DeliveryHash("/p", "0400", nil), ApprovedBy: "U9"})
	})
	tok, _ := s.Signer.Issue("run-1", []string{"gcp-fed"}, time.Minute)
	rr := doAuth(t, s.handler(), http.MethodPost, "/v1/runs/run-1/materialize", "", tok)
	if rr.Code != http.StatusOK {
		t.Fatalf("materialize = %d %s", rr.Code, rr.Body)
	}
	var out struct{ Secrets []materializeSecret }
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	if len(out.Secrets) != 1 {
		t.Fatalf("secrets = %+v", out.Secrets)
	}
	m := out.Secrets[0]
	if m.Kind != oidcissuer.TypeGCP || m.Token == "" || m.Path != "/var/run/claw/secrets/gcp-fed.json" ||
		m.Env["GOOGLE_APPLICATION_CREDENTIALS"] != m.Path {
		t.Fatalf("materialized = %+v", m)
	}
	_, claims := verifyFed(t, s, m.Token)
	if claims.ApprovedBy != "U9" {
		t.Fatalf("approved_by = %q (want the spec grant's approver)", claims.ApprovedBy)
	}
}

func TestWellKnownOnPublicListener(t *testing.T) {
	s, _ := fedServer(t)
	ui := (&UIServer{Secrets: s.Secrets, OIDC: s.OIDC}).handler()
	rr := do(t, ui, http.MethodGet, "/.well-known/openid-configuration", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("discovery = %d", rr.Code)
	}
	var d map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &d)
	if d["issuer"] != "https://claw.example.com" || d["jwks_uri"] != "https://claw.example.com/.well-known/jwks.json" {
		t.Fatalf("discovery = %v", d)
	}
	rr = do(t, ui, http.MethodGet, "/.well-known/jwks.json", "")
	var set jose.JSONWebKeySet
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &set) != nil || len(set.Keys) != 1 || !set.Keys[0].IsPublic() {
		t.Fatalf("jwks = %d %s", rr.Code, rr.Body)
	}
	// Without an issuer the routes don't exist.
	off := (&UIServer{Secrets: s.Secrets}).handler()
	if rr := do(t, off, http.MethodGet, "/.well-known/jwks.json", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("jwks without issuer = %d", rr.Code)
	}
}

func TestFederationAdminPage(t *testing.T) {
	s, _ := fedServer(t)
	s.AdminAllowInsecure = true // identities are injected by as()
	admin := as(s.adminHandler(), "boss", store.RoleAdmin)

	if rr := send(t, admin, http.MethodGet, "/ui/federation", nil, true); rr.Code != http.StatusOK ||
		!strings.Contains(rr.Body.String(), "https://claw.example.com/.well-known/jwks.json") ||
		!strings.Contains(rr.Body.String(), "gcp-fed") {
		t.Fatalf("page = %d", rr.Code)
	}

	// A project id instead of a number is caught with a helpful message, and
	// nothing is created.
	bad := url.Values{"type": {oidcissuer.TypeGCP}, "name": {"gcp-new"}, "granters": {"U1"},
		"provider": {"projects/my-proj/locations/global/workloadIdentityPools/kube-claw/providers/claw"}}
	rr := send(t, admin, http.MethodPost, "/ui/federation", bad, true)
	if !strings.Contains(rr.Body.String(), "project NUMBER") {
		t.Fatalf("bad provider not reported: %d", rr.Code)
	}
	_ = s.Store.Tx(context.Background(), func(tx store.Tx) error {
		if _, e := tx.GetSecret("claw-agents", "gcp-new"); e == nil {
			t.Fatal("invalid credential was created")
		}
		return nil
	})

	good := url.Values{"type": {oidcissuer.TypeOIDC}, "name": {"aws-ro"}, "granters": {"U1, U2"},
		"audience": {"sts.amazonaws.com"}, "tokenEnv": {"AWS_WEB_IDENTITY_TOKEN_FILE"},
		"env": {"AWS_ROLE_ARN=arn:aws:iam::1:role/claw"}}
	if rr := send(t, admin, http.MethodPost, "/ui/federation", good, true); rr.Code != http.StatusSeeOther {
		t.Fatalf("save = %d %s", rr.Code, rr.Body)
	}
	raw, err := s.Secrets.GetValue(context.Background(), "claw-agents", "aws-ro")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := oidcissuer.ParseConfig(oidcissuer.TypeOIDC, raw)
	if err != nil || cfg.Env["AWS_ROLE_ARN"] != "arn:aws:iam::1:role/claw" {
		t.Fatalf("stored config = %s (%v)", raw, err)
	}
	// Editing updates approvers in place.
	good.Set("granters", "U3")
	send(t, admin, http.MethodPost, "/ui/federation", good, true)
	_ = s.Store.Tx(context.Background(), func(tx store.Tx) error {
		got, _ := tx.GetSecret("claw-agents", "aws-ro")
		if len(got.Granters) != 1 || got.Granters[0] != "U3" {
			t.Fatalf("granters = %v", got.Granters)
		}
		return nil
	})

	// Members can't reach it.
	member := as(s.adminHandler(), "m", store.RoleMember)
	if rr := send(t, member, http.MethodGet, "/ui/federation", nil, true); rr.Code == http.StatusOK {
		t.Fatal("member reached the federation page")
	}

	// Rotation adds a key.
	if rr := send(t, admin, http.MethodPost, "/ui/federation/rotate", url.Values{}, true); rr.Code != http.StatusSeeOther {
		t.Fatalf("rotate = %d", rr.Code)
	}
	if n := len(s.OIDC.Keys()); n != 2 {
		t.Fatalf("keys after rotate = %d", n)
	}
}

func TestPutVersionValidatesFederatedConfig(t *testing.T) {
	s, _ := fedServer(t)
	h := s.handler()
	if rr := do(t, h, http.MethodPut, "/v1/secrets/gcp-fed/versions?namespace=claw-agents", `{"provider":"nope"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad config = %d", rr.Code)
	}
	if rr := do(t, h, http.MethodPut, "/v1/secrets/gcp-fed/versions?namespace=claw-agents", `{"provider":"`+testProvider+`"}`); rr.Code != http.StatusOK {
		t.Fatalf("good config = %d %s", rr.Code, rr.Body)
	}
}

// An issuer with a path (e.g. --oidc-issuer-url=https://host/oidc) serves its
// keys under that path, per OIDC Discovery; the default issuer is the bare host.
func TestWellKnownUnderIssuerPath(t *testing.T) {
	s, _ := fedServer(t)
	iss, err := oidcissuer.New(context.Background(), s.Store, s.Secrets.Cipher, "https://claw.example.com/oidc")
	if err != nil {
		t.Fatal(err)
	}
	ui := (&UIServer{Secrets: s.Secrets, OIDC: iss}).handler()
	rr := do(t, ui, http.MethodGet, "/oidc/.well-known/openid-configuration", "")
	var d map[string]any
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &d) != nil {
		t.Fatalf("discovery = %d %s", rr.Code, rr.Body)
	}
	if d["issuer"] != "https://claw.example.com/oidc" || d["jwks_uri"] != "https://claw.example.com/oidc/.well-known/jwks.json" {
		t.Fatalf("discovery = %v", d)
	}
	if rr := do(t, ui, http.MethodGet, "/.well-known/jwks.json", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("root jwks = %d", rr.Code)
	}
}

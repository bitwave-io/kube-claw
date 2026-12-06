package oidcissuer

import (
	"encoding/json"
	"strings"
	"testing"
)

const provider = "projects/123456789/locations/global/workloadIdentityPools/kube-claw/providers/claw-traego"

func TestGCPConfigNormalizesProvider(t *testing.T) {
	for _, in := range []string{
		provider,
		"//iam.googleapis.com/" + provider,
		"https://iam.googleapis.com/" + provider,
	} {
		c, err := ParseConfig(TypeGCP, []byte(`{"provider":"`+in+`"}`))
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if c.Provider != provider {
			t.Fatalf("%s normalized to %s", in, c.Provider)
		}
		if got := c.TokenAudience(TypeGCP); got != "https://iam.googleapis.com/"+provider {
			t.Fatalf("aud = %s", got)
		}
	}
}

func TestGCPConfigRejectsProjectID(t *testing.T) {
	_, err := ParseConfig(TypeGCP, []byte(`{"provider":"projects/traego-infra/locations/global/workloadIdentityPools/kube-claw/providers/claw-traego"}`))
	if err == nil || !strings.Contains(err.Error(), "NUMBER") {
		t.Fatalf("want a project-number error, got %v", err)
	}
	if _, err := ParseConfig(TypeGCP, []byte(`{"provider":"nonsense"}`)); err == nil {
		t.Fatal("accepted a malformed provider")
	}
	if _, err := ParseConfig(TypeGCP, []byte(`{"provider":"`+provider+`","serviceAccount":"not-an-email"}`)); err == nil {
		t.Fatal("accepted a malformed service account")
	}
}

func TestGCPDelivery(t *testing.T) {
	c, err := ParseConfig(TypeGCP, []byte(`{"provider":"`+provider+`","serviceAccount":"billing@proj.iam.gserviceaccount.com"}`))
	if err != nil {
		t.Fatal(err)
	}
	d, err := c.Deliver(TypeGCP, "/var/run/claw/secrets", "gcp-billing")
	if err != nil {
		t.Fatal(err)
	}
	if d.TokenPath != "/var/run/claw/secrets/gcp-billing.token" || d.ConfigPath != "/var/run/claw/secrets/gcp-billing.json" {
		t.Fatalf("paths = %s %s", d.TokenPath, d.ConfigPath)
	}
	if d.Env["GOOGLE_APPLICATION_CREDENTIALS"] != d.ConfigPath {
		t.Fatalf("env = %v", d.Env)
	}
	var cred map[string]any
	if err := json.Unmarshal(d.ConfigFile, &cred); err != nil {
		t.Fatal(err)
	}
	if cred["type"] != "external_account" || cred["audience"] != "//iam.googleapis.com/"+provider {
		t.Fatalf("cred = %v", cred)
	}
	src := cred["credential_source"].(map[string]any)
	if src["file"] != d.TokenPath {
		t.Fatalf("credential_source = %v", src)
	}
	if !strings.HasSuffix(cred["service_account_impersonation_url"].(string), "/billing@proj.iam.gserviceaccount.com:generateAccessToken") {
		t.Fatalf("impersonation = %v", cred["service_account_impersonation_url"])
	}
	// Without a service account there is no impersonation step.
	c.ServiceAccount = ""
	d, _ = c.Deliver(TypeGCP, "/s", "g")
	if strings.Contains(string(d.ConfigFile), "impersonation") {
		t.Fatal("impersonation url set without a service account")
	}
}

func TestOIDCTokenDelivery(t *testing.T) {
	if _, err := ParseConfig(TypeOIDC, []byte(`{}`)); err == nil {
		t.Fatal("accepted oidc-token without an audience")
	}
	c, err := ParseConfig(TypeOIDC, []byte(`{"audience":"sts.amazonaws.com","tokenEnv":"AWS_WEB_IDENTITY_TOKEN_FILE","env":{"AWS_ROLE_ARN":"arn:aws:iam::1:role/r"}}`))
	if err != nil {
		t.Fatal(err)
	}
	d, err := c.Deliver(TypeOIDC, "/s", "aws")
	if err != nil {
		t.Fatal(err)
	}
	if d.ConfigFile != nil || d.Env["AWS_WEB_IDENTITY_TOKEN_FILE"] != "/s/aws.token" || d.Env["AWS_ROLE_ARN"] == "" {
		t.Fatalf("delivery = %+v", d)
	}
	if _, err := ParseConfig(TypeOIDC, []byte(`{"audience":"a","env":{"BAD NAME":"x"}}`)); err == nil {
		t.Fatal("accepted an invalid env name")
	}
}

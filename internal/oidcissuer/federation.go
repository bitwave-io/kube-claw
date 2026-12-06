package oidcissuer

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// Federated credential types. A secret of one of these types stores CONFIG, not
// a credential: which relying party to mint tokens for. The pod receives a
// short-lived kube-claw token (plus, for GCP, a credential-config file that
// tells Google's client libraries how to exchange it) — never a long-lived key.
const (
	// TypeGCP: GCP Workload Identity Federation. The pod gets an
	// `external_account` credential file ($GOOGLE_APPLICATION_CREDENTIALS) that
	// gcloud and every Google client library exchange at sts.googleapis.com.
	TypeGCP = "gcp-wif"
	// TypeOIDC: a bare token file for any other relying party (AWS
	// AssumeRoleWithWebIdentity, Azure, Vault, ...), with admin-set env vars.
	TypeOIDC = "oidc-token"
)

// IsFederated reports whether a secret type is a federated credential.
func IsFederated(typ string) bool { return typ == TypeGCP || typ == TypeOIDC }

// Config is a federated credential's stored value (JSON).
type Config struct {
	// Provider (gcp-wif): the workload identity pool provider, as
	// projects/<NUMBER>/locations/global/workloadIdentityPools/<pool>/providers/<id>
	// (an //iam.googleapis.com/ or https://iam.googleapis.com/ prefix is accepted).
	Provider string `json:"provider,omitempty"`
	// ServiceAccount (gcp-wif, optional): impersonate this service account after
	// the exchange. Empty = use the federated principal directly (grant IAM roles
	// to principal://…/subject/agent:<ns>:<name>).
	ServiceAccount string `json:"serviceAccount,omitempty"`
	// Audience is the token's `aud`. Required for oidc-token. For gcp-wif it
	// defaults to https://iam.googleapis.com/<provider> (GCP's default allowed
	// audience); set it only if the provider has custom allowed audiences.
	Audience string `json:"audience,omitempty"`
	// TokenEnv (oidc-token): env var that points at the token file, e.g.
	// AWS_WEB_IDENTITY_TOKEN_FILE. Default CLAW_OIDC_TOKEN_FILE.
	TokenEnv string `json:"tokenEnv,omitempty"`
	// Env (oidc-token): extra env vars to set, e.g. {"AWS_ROLE_ARN": "arn:…"}.
	Env map[string]string `json:"env,omitempty"`
}

var (
	gcpProviderRE = regexp.MustCompile(`^projects/([^/]+)/locations/global/workloadIdentityPools/[a-z0-9-]{4,32}/providers/[a-z0-9-]{4,32}$`)
	digitsRE      = regexp.MustCompile(`^[0-9]+$`)
	envNameRE     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	gcpSARE       = regexp.MustCompile(`^[^@\s/]+@[^@\s/]+$`)
)

// ParseConfig decodes and validates a federated credential's config.
func ParseConfig(typ string, raw []byte) (Config, error) {
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, fmt.Errorf("config is not valid JSON: %w", err)
	}
	return c, c.Validate(typ)
}

// Validate normalizes and checks c for typ.
func (c *Config) Validate(typ string) error {
	c.Provider = strings.TrimSpace(c.Provider)
	c.ServiceAccount = strings.TrimSpace(c.ServiceAccount)
	c.Audience = strings.TrimSpace(c.Audience)
	c.TokenEnv = strings.TrimSpace(c.TokenEnv)
	switch typ {
	case TypeGCP:
		p := strings.TrimPrefix(strings.TrimPrefix(c.Provider, "https:"), "//iam.googleapis.com/")
		m := gcpProviderRE.FindStringSubmatch(p)
		if m == nil {
			return fmt.Errorf("provider must look like projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>")
		}
		if !digitsRE.MatchString(m[1]) {
			return fmt.Errorf("provider must use the project NUMBER, not the project id %q (gcloud projects describe %s --format='value(projectNumber)')", m[1], m[1])
		}
		c.Provider = p
		if c.ServiceAccount != "" && !gcpSARE.MatchString(c.ServiceAccount) {
			return fmt.Errorf("serviceAccount must be an email like name@project.iam.gserviceaccount.com")
		}
	case TypeOIDC:
		if c.Audience == "" {
			return fmt.Errorf("audience is required")
		}
		if c.TokenEnv != "" && !envNameRE.MatchString(c.TokenEnv) {
			return fmt.Errorf("tokenEnv %q is not a valid env var name", c.TokenEnv)
		}
		for k := range c.Env {
			if !envNameRE.MatchString(k) {
				return fmt.Errorf("env var name %q is not valid", k)
			}
		}
	default:
		return fmt.Errorf("%q is not a federated credential type", typ)
	}
	return nil
}

// TokenAudience is the `aud` to mint for this credential.
func (c Config) TokenAudience(typ string) string {
	if c.Audience != "" {
		return c.Audience
	}
	if typ == TypeGCP {
		return "https://iam.googleapis.com/" + c.Provider
	}
	return ""
}

// Delivery is what a pod receives for a federated credential.
type Delivery struct {
	// ConfigPath/ConfigFile: the credential-config file (gcp-wif only).
	ConfigPath string
	ConfigFile []byte
	// TokenPath is where the minted token is written (and kept fresh).
	TokenPath string
	// Env to set for the agent's tools.
	Env map[string]string
}

// Deliver lays out a federated credential named name under dir.
func (c Config) Deliver(typ, dir, name string) (Delivery, error) {
	d := Delivery{TokenPath: filepath.Join(dir, name+".token"), Env: map[string]string{}}
	switch typ {
	case TypeGCP:
		d.ConfigPath = filepath.Join(dir, name+".json")
		cred := map[string]any{
			"universe_domain":    "googleapis.com",
			"type":               "external_account",
			"audience":           "//iam.googleapis.com/" + c.Provider,
			"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
			"token_url":          "https://sts.googleapis.com/v1/token",
			"credential_source": map[string]any{
				"file":   d.TokenPath,
				"format": map[string]string{"type": "text"},
			},
		}
		if c.ServiceAccount != "" {
			cred["service_account_impersonation_url"] = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" +
				c.ServiceAccount + ":generateAccessToken"
		}
		b, err := json.MarshalIndent(cred, "", "  ")
		if err != nil {
			return d, err
		}
		d.ConfigFile = b
		d.Env["GOOGLE_APPLICATION_CREDENTIALS"] = d.ConfigPath
	case TypeOIDC:
		for k, v := range c.Env {
			d.Env[k] = v
		}
		env := c.TokenEnv
		if env == "" {
			env = "CLAW_OIDC_TOKEN_FILE"
		}
		d.Env[env] = d.TokenPath
	default:
		return d, fmt.Errorf("%q is not a federated credential type", typ)
	}
	return d, nil
}

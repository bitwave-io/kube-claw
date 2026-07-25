// Package accounts is the admin identity service: local user accounts, per-user
// API tokens, and the OIDC SSO config. It owns password hashing (bcrypt), API
// token generation + hashing (SHA-256), and encryption of the OIDC client secret
// (same Cipher as provider/model keys). It satisfies the adminauth lookup
// interfaces (AccountStore, TokenStore, OIDCConfigSource, AdminSeeder) so the
// authenticator layer stays free of storage/crypto details.
package accounts

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"github.com/traego/kube-claw/internal/apihttp/adminauth"
	"github.com/traego/kube-claw/internal/secrets"
	"github.com/traego/kube-claw/internal/store"
)

// oidcSecretAAD binds the encrypted OIDC client secret to its purpose (Tink
// associated data), so a ciphertext can't be swapped in from another field.
var oidcSecretAAD = []byte("oidc-client-secret")

// Service is the admin identity authority.
type Service struct {
	Store  store.Store
	Cipher secrets.Cipher
}

var ErrNotFound = store.ErrNotFound

// --- adminauth.AccountStore ---

func (s *Service) LookupUser(ctx context.Context, name string) (adminauth.Account, bool) {
	var out adminauth.Account
	var found bool
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		u, err := tx.GetUser(name)
		if err != nil {
			return nil // treat any lookup miss as "not found"
		}
		out = adminauth.Account{Name: u.Name, PasswordHash: u.PasswordHash, Disabled: u.Disabled}
		found = true
		return nil
	})
	return out, found
}

// --- adminauth.TokenStore ---

func (s *Service) LookupToken(ctx context.Context, tokenHash string) (adminauth.TokenInfo, bool) {
	var out adminauth.TokenInfo
	var found bool
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		tok, err := tx.GetAPITokenByHash(tokenHash) // already excludes revoked
		if err != nil {
			return nil
		}
		u, err := tx.GetUser(tok.UserName)
		if err != nil || u.Disabled {
			return nil // owning account gone or disabled → token dead
		}
		_ = tx.TouchAPIToken(tok.ID, store.NowRFC3339())
		out = adminauth.TokenInfo{ID: tok.ID, UserName: tok.UserName}
		found = true
		return nil
	})
	return out, found
}

// --- adminauth.AdminSeeder ---

func (s *Service) HasAnyUser(ctx context.Context) (bool, error) {
	var has bool
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		us, err := tx.ListUsers()
		has = len(us) > 0
		return err
	})
	return has, err
}

func (s *Service) CreateAdmin(ctx context.Context, pwHash string) error {
	return s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.UpsertUser(store.User{Name: "admin", PasswordHash: pwHash}); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "admin.user_seeded", Actor: "system",
			Detail: map[string]any{"user": "admin"}})
	})
}

// --- management operations (UI + CLI) ---

const minPasswordLen = 8

// CreateUser adds an account with a bcrypt-hashed password.
func (s *Service) CreateUser(ctx context.Context, name, password, actor string) error {
	if strings.TrimSpace(name) == "" || strings.ContainsAny(name, " \t") {
		return errors.New("username must be non-empty and contain no spaces")
	}
	if len(password) < minPasswordLen {
		return fmt.Errorf("password must be at least %d characters", minPasswordLen)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	return s.Store.Tx(ctx, func(tx store.Tx) error {
		if _, err := tx.GetUser(name); err == nil {
			return fmt.Errorf("user %q already exists", name)
		}
		if err := tx.UpsertUser(store.User{Name: name, PasswordHash: string(hash)}); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "admin.user_created", Actor: actor,
			Detail: map[string]any{"user": name}})
	})
}

// SetPassword changes an account's password.
func (s *Service) SetPassword(ctx context.Context, name, password, actor string) error {
	if len(password) < minPasswordLen {
		return fmt.Errorf("password must be at least %d characters", minPasswordLen)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	return s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.SetUserPassword(name, string(hash)); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "admin.user_password_reset", Actor: actor,
			Detail: map[string]any{"user": name}})
	})
}

// SetDisabled enables/disables an account. The seeded "admin" cannot be disabled
// (lockout guard).
func (s *Service) SetDisabled(ctx context.Context, name string, disabled bool, actor string) error {
	if name == "admin" && disabled {
		return errors.New("the admin account cannot be disabled")
	}
	return s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.SetUserDisabled(name, disabled); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "admin.user_disabled", Actor: actor,
			Detail: map[string]any{"user": name, "disabled": disabled}})
	})
}

// DeleteUser removes an account (and its tokens). "admin" cannot be deleted.
func (s *Service) DeleteUser(ctx context.Context, name, actor string) error {
	if name == "admin" {
		return errors.New("the admin account cannot be deleted")
	}
	return s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.DeleteUser(name); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "admin.user_deleted", Actor: actor,
			Detail: map[string]any{"user": name}})
	})
}

// ListUsers returns all accounts (no hashes).
func (s *Service) ListUsers(ctx context.Context) ([]store.User, error) {
	var out []store.User
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		us, err := tx.ListUsers()
		out = us
		return err
	})
	return out, err
}

// MintToken creates a new API token for a user and returns the RAW token (shown
// once). Only its SHA-256 hash is stored.
func (s *Service) MintToken(ctx context.Context, userName, label, actor string) (string, error) {
	raw, err := generateToken()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(raw))
	id, err := randID()
	if err != nil {
		return "", err
	}
	err = s.Store.Tx(ctx, func(tx store.Tx) error {
		if _, err := tx.GetUser(userName); err != nil {
			return fmt.Errorf("user %q does not exist", userName)
		}
		if err := tx.CreateAPIToken(store.APIToken{
			ID: id, UserName: userName, TokenHash: hex.EncodeToString(sum[:]), Label: label,
		}); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "admin.token_created", Actor: actor,
			Detail: map[string]any{"user": userName, "tokenId": id, "label": label}})
	})
	if err != nil {
		return "", err
	}
	return raw, nil
}

// ListTokens returns a user's tokens (no hashes).
func (s *Service) ListTokens(ctx context.Context, userName string) ([]store.APIToken, error) {
	var out []store.APIToken
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		ts, err := tx.ListAPITokens(userName)
		out = ts
		return err
	})
	return out, err
}

// RevokeToken revokes a token by id.
func (s *Service) RevokeToken(ctx context.Context, id, actor string) error {
	return s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.RevokeAPIToken(id); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "admin.token_revoked", Actor: actor,
			Detail: map[string]any{"tokenId": id}})
	})
}

// --- OIDC config (adminauth.OIDCConfigSource + management) ---

// CurrentOIDC decrypts and returns the stored OIDC config for the authenticator.
func (s *Service) CurrentOIDC(ctx context.Context) (adminauth.ResolvedOIDC, bool) {
	var out adminauth.ResolvedOIDC
	var ok bool
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		c, err := tx.GetOIDCConfig()
		if err != nil {
			return nil
		}
		secret := ""
		if len(c.ClientSecretCipher) > 0 {
			pt, derr := s.Cipher.Decrypt(c.ClientSecretCipher, oidcSecretAAD)
			if derr != nil {
				return nil // can't decrypt → treat as unavailable
			}
			secret = string(pt)
		}
		out = adminauth.ResolvedOIDC{
			Enabled: c.Enabled, Issuer: c.Issuer, ClientID: c.ClientID, ClientSecret: secret,
			RedirectURL: c.RedirectURL, AllowedDomains: c.AllowedDomains, Version: c.UpdatedAt,
		}
		ok = true
		return nil
	})
	return out, ok
}

// GetOIDCConfig returns the stored config for display (no secret).
func (s *Service) GetOIDCConfig(ctx context.Context) (store.OIDCConfig, bool) {
	var out store.OIDCConfig
	var ok bool
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		c, err := tx.GetOIDCConfig()
		if err != nil {
			return nil
		}
		out, ok = c, true
		return nil
	})
	return out, ok
}

// SetOIDCConfig upserts the OIDC config. A non-empty clientSecret is encrypted;
// an empty one keeps the stored secret.
func (s *Service) SetOIDCConfig(ctx context.Context, issuer, clientID, clientSecret, redirectURL string, domains []string, enabled bool, actor string) error {
	var cipher []byte
	if clientSecret != "" {
		ct, err := s.Cipher.Encrypt([]byte(clientSecret), oidcSecretAAD)
		if err != nil {
			return err
		}
		cipher = ct
	}
	return s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.SetOIDCConfig(store.OIDCConfig{
			Issuer: issuer, ClientID: clientID, ClientSecretCipher: cipher,
			RedirectURL: redirectURL, AllowedDomains: domains, Enabled: enabled,
		}); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "admin.oidc_configured", Actor: actor,
			Detail: map[string]any{"issuer": issuer, "enabled": enabled}})
	})
}

func generateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return adminauth.APITokenPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

func randID() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

package sqlite

import (
	"database/sql"
	"errors"
	"strings"

	"github.com/traego/kube-claw/internal/store"
)

// --- local admin accounts ---

// UpsertUser creates or replaces a local admin account.
func (t *tx) UpsertUser(u store.User) error {
	now := store.NowRFC3339()
	if u.CreatedAt == "" {
		u.CreatedAt = now
	}
	_, err := t.tx.Exec(
		`INSERT INTO users (name, pw_hash, disabled, created_at, updated_at)
		 VALUES (?,?,?,?,?)
		 ON CONFLICT(name) DO UPDATE SET
		   pw_hash=excluded.pw_hash, disabled=excluded.disabled, updated_at=excluded.updated_at`,
		u.Name, u.PasswordHash, boolInt(u.Disabled), u.CreatedAt, now)
	return err
}

// GetUser returns an account by name, or ErrNotFound.
func (t *tx) GetUser(name string) (store.User, error) {
	var u store.User
	var disabled int
	err := t.tx.QueryRow(
		`SELECT name, pw_hash, disabled, created_at, updated_at FROM users WHERE name=?`, name).
		Scan(&u.Name, &u.PasswordHash, &disabled, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return store.User{}, store.ErrNotFound
	}
	if err != nil {
		return store.User{}, err
	}
	u.Disabled = disabled != 0
	return u, nil
}

// ListUsers returns all accounts, by name.
func (t *tx) ListUsers() ([]store.User, error) {
	rows, err := t.tx.Query(
		`SELECT name, pw_hash, disabled, created_at, updated_at FROM users ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.User
	for rows.Next() {
		var u store.User
		var disabled int
		if err := rows.Scan(&u.Name, &u.PasswordHash, &disabled, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		u.Disabled = disabled != 0
		out = append(out, u)
	}
	return out, rows.Err()
}

// SetUserPassword updates the bcrypt hash for an account.
func (t *tx) SetUserPassword(name, pwHash string) error {
	res, err := t.tx.Exec(`UPDATE users SET pw_hash=?, updated_at=? WHERE name=?`,
		pwHash, store.NowRFC3339(), name)
	return affected(res, err)
}

// SetUserDisabled toggles an account's disabled flag.
func (t *tx) SetUserDisabled(name string, disabled bool) error {
	res, err := t.tx.Exec(`UPDATE users SET disabled=?, updated_at=? WHERE name=?`,
		boolInt(disabled), store.NowRFC3339(), name)
	return affected(res, err)
}

// DeleteUser removes an account and its API tokens.
func (t *tx) DeleteUser(name string) error {
	if _, err := t.tx.Exec(`DELETE FROM api_tokens WHERE user_name=?`, name); err != nil {
		return err
	}
	res, err := t.tx.Exec(`DELETE FROM users WHERE name=?`, name)
	return affected(res, err)
}

// --- API tokens ---

// CreateAPIToken stores a new token (hash only).
func (t *tx) CreateAPIToken(tok store.APIToken) error {
	if tok.CreatedAt == "" {
		tok.CreatedAt = store.NowRFC3339()
	}
	_, err := t.tx.Exec(
		`INSERT INTO api_tokens (id, user_name, token_hash, label, created_at) VALUES (?,?,?,?,?)`,
		tok.ID, tok.UserName, tok.TokenHash, tok.Label, tok.CreatedAt)
	return err
}

// GetAPITokenByHash returns a non-revoked token by its SHA-256 hash, or
// ErrNotFound (also when revoked).
func (t *tx) GetAPITokenByHash(tokenHash string) (store.APIToken, error) {
	var tok store.APIToken
	var label, lastUsed, revoked sql.NullString
	err := t.tx.QueryRow(
		`SELECT id, user_name, token_hash, label, created_at, last_used_at, revoked_at
		 FROM api_tokens WHERE token_hash=?`, tokenHash).
		Scan(&tok.ID, &tok.UserName, &tok.TokenHash, &label, &tok.CreatedAt, &lastUsed, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return store.APIToken{}, store.ErrNotFound
	}
	if err != nil {
		return store.APIToken{}, err
	}
	if revoked.Valid && revoked.String != "" {
		return store.APIToken{}, store.ErrNotFound // revoked == gone
	}
	tok.Label, tok.LastUsedAt = label.String, lastUsed.String
	return tok, nil
}

// ListAPITokens returns a user's tokens (newest first).
func (t *tx) ListAPITokens(userName string) ([]store.APIToken, error) {
	rows, err := t.tx.Query(
		`SELECT id, user_name, token_hash, label, created_at, last_used_at, revoked_at
		 FROM api_tokens WHERE user_name=? ORDER BY created_at DESC`, userName)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.APIToken
	for rows.Next() {
		var tok store.APIToken
		var label, lastUsed, revoked sql.NullString
		if err := rows.Scan(&tok.ID, &tok.UserName, &tok.TokenHash, &label, &tok.CreatedAt, &lastUsed, &revoked); err != nil {
			return nil, err
		}
		tok.Label, tok.LastUsedAt, tok.RevokedAt = label.String, lastUsed.String, revoked.String
		out = append(out, tok)
	}
	return out, rows.Err()
}

// TouchAPIToken records a token's last-used timestamp.
func (t *tx) TouchAPIToken(id, at string) error {
	_, err := t.tx.Exec(`UPDATE api_tokens SET last_used_at=? WHERE id=?`, at, id)
	return err
}

// RevokeAPIToken marks a token revoked.
func (t *tx) RevokeAPIToken(id string) error {
	res, err := t.tx.Exec(`UPDATE api_tokens SET revoked_at=? WHERE id=? AND revoked_at IS NULL`,
		store.NowRFC3339(), id)
	return affected(res, err)
}

// --- OIDC config (single row, id=1) ---

// GetOIDCConfig returns the single OIDC config row, or ErrNotFound.
func (t *tx) GetOIDCConfig() (store.OIDCConfig, error) {
	var c store.OIDCConfig
	var domains sql.NullString
	var enabled int
	err := t.tx.QueryRow(
		`SELECT issuer, client_id, client_secret_cipher, redirect_url, allowed_domains, enabled, updated_at
		 FROM oidc_config WHERE id=1`).
		Scan(&c.Issuer, &c.ClientID, &c.ClientSecretCipher, &c.RedirectURL, &domains, &enabled, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return store.OIDCConfig{}, store.ErrNotFound
	}
	if err != nil {
		return store.OIDCConfig{}, err
	}
	c.Enabled = enabled != 0
	if d := strings.TrimSpace(domains.String); d != "" {
		c.AllowedDomains = strings.Split(d, ",")
	}
	return c, nil
}

// SetOIDCConfig upserts the single OIDC config row. An empty ClientSecretCipher
// KEEPS the stored secret (the UI never round-trips it).
func (t *tx) SetOIDCConfig(c store.OIDCConfig) error {
	_, err := t.tx.Exec(
		`INSERT INTO oidc_config (id, issuer, client_id, client_secret_cipher, redirect_url, allowed_domains, enabled, updated_at)
		 VALUES (1,?,?,?,?,?,?,?)
		 ON CONFLICT(id) DO UPDATE SET
		   issuer=excluded.issuer, client_id=excluded.client_id,
		   client_secret_cipher=CASE WHEN length(excluded.client_secret_cipher) > 0 THEN excluded.client_secret_cipher ELSE oidc_config.client_secret_cipher END,
		   redirect_url=excluded.redirect_url, allowed_domains=excluded.allowed_domains,
		   enabled=excluded.enabled, updated_at=excluded.updated_at`,
		c.Issuer, c.ClientID, c.ClientSecretCipher, c.RedirectURL,
		strings.Join(c.AllowedDomains, ","), boolInt(c.Enabled), store.NowRFC3339())
	return err
}

// affected maps a zero-rows UPDATE/DELETE to ErrNotFound.
func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

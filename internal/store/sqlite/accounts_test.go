package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/traego/kube-claw/internal/store"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "claw.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestUsersCRUD(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	err := st.Tx(ctx, func(tx store.Tx) error {
		if err := tx.UpsertUser(store.User{Name: "admin", PasswordHash: "h1"}); err != nil {
			return err
		}
		u, err := tx.GetUser("admin")
		if err != nil || u.PasswordHash != "h1" || u.Disabled {
			t.Fatalf("get user = %+v, %v", u, err)
		}
		// Upsert updates the hash.
		if err := tx.SetUserPassword("admin", "h2"); err != nil {
			return err
		}
		if u, _ := tx.GetUser("admin"); u.PasswordHash != "h2" {
			t.Fatalf("password not updated: %+v", u)
		}
		// Disable.
		if err := tx.SetUserDisabled("admin", true); err != nil {
			return err
		}
		if u, _ := tx.GetUser("admin"); !u.Disabled {
			t.Fatal("user should be disabled")
		}
		// Missing user → ErrNotFound.
		if _, err := tx.GetUser("nope"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("missing user err = %v, want ErrNotFound", err)
		}
		if err := tx.SetUserPassword("nope", "x"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("set password on missing user = %v, want ErrNotFound", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAPITokensCRUD(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	err := st.Tx(ctx, func(tx store.Tx) error {
		if err := tx.UpsertUser(store.User{Name: "pat", PasswordHash: "h"}); err != nil {
			return err
		}
		if err := tx.CreateAPIToken(store.APIToken{ID: "t1", UserName: "pat", TokenHash: "hash1", Label: "laptop"}); err != nil {
			return err
		}
		// Lookup by hash.
		tok, err := tx.GetAPITokenByHash("hash1")
		if err != nil || tok.UserName != "pat" || tok.Label != "laptop" {
			t.Fatalf("get token = %+v, %v", tok, err)
		}
		// Touch updates last_used.
		if err := tx.TouchAPIToken("t1", store.NowRFC3339()); err != nil {
			return err
		}
		// Revoke → lookup now ErrNotFound (revoked == gone).
		if err := tx.RevokeAPIToken("t1"); err != nil {
			return err
		}
		if _, err := tx.GetAPITokenByHash("hash1"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("revoked token lookup = %v, want ErrNotFound", err)
		}
		// It still appears in the user's list (with RevokedAt set).
		list, err := tx.ListAPITokens("pat")
		if err != nil || len(list) != 1 || list[0].RevokedAt == "" {
			t.Fatalf("list tokens = %+v, %v", list, err)
		}
		// Unknown hash → ErrNotFound.
		if _, err := tx.GetAPITokenByHash("zzz"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("unknown token = %v, want ErrNotFound", err)
		}
		// Deleting the user drops their tokens.
		if err := tx.CreateAPIToken(store.APIToken{ID: "t2", UserName: "pat", TokenHash: "hash2"}); err != nil {
			return err
		}
		if err := tx.DeleteUser("pat"); err != nil {
			return err
		}
		if list, _ := tx.ListAPITokens("pat"); len(list) != 0 {
			t.Fatalf("tokens should be gone after user delete: %+v", list)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestOIDCConfigRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	err := st.Tx(ctx, func(tx store.Tx) error {
		// Absent → ErrNotFound.
		if _, err := tx.GetOIDCConfig(); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("empty oidc config = %v, want ErrNotFound", err)
		}
		if err := tx.SetOIDCConfig(store.OIDCConfig{
			Issuer: "https://idp", ClientID: "cid", ClientSecretCipher: []byte("ct"),
			RedirectURL: "https://claw/admin/auth/callback", AllowedDomains: []string{"bitwave.io", "example.com"},
			Enabled: true,
		}); err != nil {
			return err
		}
		c, err := tx.GetOIDCConfig()
		if err != nil || c.Issuer != "https://idp" || c.ClientID != "cid" ||
			string(c.ClientSecretCipher) != "ct" || !c.Enabled || len(c.AllowedDomains) != 2 {
			t.Fatalf("get oidc = %+v, %v", c, err)
		}
		// Empty secret on update KEEPS the stored ciphertext.
		if err := tx.SetOIDCConfig(store.OIDCConfig{Issuer: "https://idp2", ClientID: "cid2", Enabled: false}); err != nil {
			return err
		}
		c2, _ := tx.GetOIDCConfig()
		if string(c2.ClientSecretCipher) != "ct" || c2.Issuer != "https://idp2" || c2.Enabled {
			t.Fatalf("update kept secret / applied fields wrong: %+v", c2)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

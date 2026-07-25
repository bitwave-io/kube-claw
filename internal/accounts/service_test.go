package accounts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/traego/kube-claw/internal/apihttp/adminauth"
	"github.com/traego/kube-claw/internal/secrets"
	"github.com/traego/kube-claw/internal/store/sqlite"
)

func testService(t *testing.T) *Service {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := sqlite.Open(ctx, filepath.Join(dir, "claw.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	cipher, err := secrets.NewLocalCipher(filepath.Join(dir, "master.keyset"))
	if err != nil {
		t.Fatal(err)
	}
	return &Service{Store: st, Cipher: cipher}
}

func TestSeedAdmin(t *testing.T) {
	ctx := context.Background()
	svc := testService(t)

	// Seeds when absent.
	seeded, err := adminauth.SeedAdmin(ctx, svc, "install-pw")
	if err != nil || !seeded {
		t.Fatalf("first seed = %v, %v; want true", seeded, err)
	}
	acct, ok := svc.LookupUser(ctx, "admin")
	if !ok {
		t.Fatal("admin account not created")
	}
	if bcrypt.CompareHashAndPassword([]byte(acct.PasswordHash), []byte("install-pw")) != nil {
		t.Fatal("seeded admin password does not verify")
	}

	// No-op once any account exists — even with a different env password, the
	// stored password is NOT clobbered (admin may have changed it).
	seeded, err = adminauth.SeedAdmin(ctx, svc, "different-pw")
	if err != nil || seeded {
		t.Fatalf("second seed = %v, %v; want false (no-op)", seeded, err)
	}
	acct, _ = svc.LookupUser(ctx, "admin")
	if bcrypt.CompareHashAndPassword([]byte(acct.PasswordHash), []byte("install-pw")) != nil {
		t.Fatal("re-seed clobbered the existing admin password")
	}

	// Empty env password never seeds.
	svc2 := testService(t)
	if seeded, _ := adminauth.SeedAdmin(ctx, svc2, ""); seeded {
		t.Fatal("empty password must not seed")
	}
}

func TestUserAndTokenLifecycle(t *testing.T) {
	ctx := context.Background()
	svc := testService(t)

	if err := svc.CreateUser(ctx, "pat", "hunter2pw", "admin"); err != nil {
		t.Fatal(err)
	}
	// Password rules.
	if err := svc.CreateUser(ctx, "short", "abc", "admin"); err == nil {
		t.Fatal("short password must be rejected")
	}
	if err := svc.CreateUser(ctx, "pat", "anotherpw", "admin"); err == nil {
		t.Fatal("duplicate user must be rejected")
	}

	// Mint a token, verify it authenticates via LookupToken.
	raw, err := svc.MintToken(ctx, "pat", "laptop", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if raw[:5] != "claw_" {
		t.Fatalf("token missing claw_ prefix: %q", raw)
	}
	sum := sha256Hex(raw)
	info, ok := svc.LookupToken(ctx, sum)
	if !ok || info.UserName != "pat" {
		t.Fatalf("token lookup = %+v, %v", info, ok)
	}

	// Revoke → lookup fails.
	toks, _ := svc.ListTokens(ctx, "pat")
	if len(toks) != 1 {
		t.Fatalf("want 1 token, got %d", len(toks))
	}
	if err := svc.RevokeToken(ctx, toks[0].ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, ok := svc.LookupToken(ctx, sum); ok {
		t.Fatal("revoked token must not authenticate")
	}

	// Disabling the user kills any live token too.
	raw2, _ := svc.MintToken(ctx, "pat", "ci", "admin")
	if err := svc.SetDisabled(ctx, "pat", true, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, ok := svc.LookupToken(ctx, sha256Hex(raw2)); ok {
		t.Fatal("disabled user's token must not authenticate")
	}

	// admin account is protected.
	if _, err := adminauth.SeedAdmin(ctx, svc, "pw-for-admin"); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteUser(ctx, "admin", "admin"); err == nil {
		t.Fatal("deleting admin must be refused")
	}
	if err := svc.SetDisabled(ctx, "admin", true, "admin"); err == nil {
		t.Fatal("disabling admin must be refused")
	}
}

func TestOIDCConfigEncryptRoundTrip(t *testing.T) {
	ctx := context.Background()
	svc := testService(t)

	if err := svc.SetOIDCConfig(ctx, "https://idp", "cid", "s3cret",
		"https://claw/admin/auth/callback", []string{"bitwave.io"}, true, "admin"); err != nil {
		t.Fatal(err)
	}
	// The authenticator-facing resolve decrypts the secret.
	res, ok := svc.CurrentOIDC(ctx)
	if !ok || res.ClientSecret != "s3cret" || res.Issuer != "https://idp" || !res.Enabled {
		t.Fatalf("resolved oidc = %+v, %v", res, ok)
	}
	// The display-facing get never exposes the plaintext secret.
	disp, ok := svc.GetOIDCConfig(ctx)
	if !ok || disp.ClientID != "cid" {
		t.Fatalf("display oidc = %+v", disp)
	}
	// Updating without a secret keeps the stored one.
	if err := svc.SetOIDCConfig(ctx, "https://idp", "cid2", "", "", nil, false, "admin"); err != nil {
		t.Fatal(err)
	}
	res2, _ := svc.CurrentOIDC(ctx)
	if res2.ClientSecret != "s3cret" || res2.ClientID != "cid2" {
		t.Fatalf("update dropped secret or field: %+v", res2)
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

package accounts

import (
	"context"
	"testing"

	"github.com/traego/kube-claw/internal/apihttp/adminauth"
	"github.com/traego/kube-claw/internal/store"
)

func TestRoles_LocalAccounts(t *testing.T) {
	ctx := context.Background()
	svc := testService(t)
	if err := svc.CreateUserWithRole(ctx, "boss", "hunter2pw", store.RoleAdmin, "t"); err != nil {
		t.Fatal(err)
	}
	if err := svc.CreateUserWithRole(ctx, "dev", "hunter2pw", store.RoleMember, "t"); err != nil {
		t.Fatal(err)
	}
	if err := svc.CreateUserWithRole(ctx, "x", "hunter2pw", "owner", "t"); err == nil {
		t.Fatal("unknown role must be rejected")
	}
	for name, want := range map[string]string{"boss": store.RoleAdmin, "dev": store.RoleMember} {
		for _, via := range []string{"account", "apitoken"} {
			if got := svc.ResolveRole(ctx, &adminauth.Identity{Subject: name, Via: via}); got != want {
				t.Fatalf("%s via %s = %q, want %q", name, via, got, want)
			}
		}
	}
	// Unknown / disabled accounts fail closed to member.
	if got := svc.ResolveRole(ctx, &adminauth.Identity{Subject: "ghost", Via: "account"}); got != store.RoleMember {
		t.Fatalf("unknown account = %q", got)
	}
	// Demoting the only admin is refused (and rolled back).
	if err := svc.SetRole(ctx, "boss", store.RoleMember, "t"); err == nil {
		t.Fatal("demoting the last admin must fail")
	}
	if got := svc.ResolveRole(ctx, &adminauth.Identity{Subject: "boss", Via: "account"}); got != store.RoleAdmin {
		t.Fatalf("failed demotion must roll back, role = %q", got)
	}
	// With a second admin, demotion works and applies immediately.
	if err := svc.SetRole(ctx, "dev", store.RoleAdmin, "t"); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetRole(ctx, "boss", store.RoleMember, "t"); err != nil {
		t.Fatal(err)
	}
	if got := svc.ResolveRole(ctx, &adminauth.Identity{Subject: "boss", Via: "apitoken"}); got != store.RoleMember {
		t.Fatalf("after demotion = %q", got)
	}
}

func TestRoles_SSOFirstSignInAndDefault(t *testing.T) {
	ctx := context.Background()
	svc := testService(t)
	// Unset default = admin (pre-role behavior: upgrading demotes nobody).
	if got := svc.ResolveRole(ctx, &adminauth.Identity{Subject: "s1", Email: "Pat@Acme.com", Via: "oidc"}); got != store.RoleAdmin {
		t.Fatalf("first SSO sign-in with unset default = %q", got)
	}
	if err := svc.SetSSODefaultRole(ctx, store.RoleMember, "t"); err != nil {
		t.Fatal(err)
	}
	if got := svc.ResolveRole(ctx, &adminauth.Identity{Subject: "s2", Email: "dev@acme.com", Via: "oidc"}); got != store.RoleMember {
		t.Fatalf("new SSO person with member default = %q", got)
	}
	// Recorded people keep their role; the email key is case-insensitive.
	if got := svc.ResolveRole(ctx, &adminauth.Identity{Subject: "s1", Email: "pat@acme.com", Via: "oidc"}); got != store.RoleAdmin {
		t.Fatalf("recorded admin = %q", got)
	}
	people, err := svc.ListSSOUsers(ctx)
	if err != nil || len(people) != 2 {
		t.Fatalf("ListSSOUsers = %v, %v", people, err)
	}
	if err := svc.SetSSORole(ctx, "dev@acme.com", store.RoleAdmin, "t"); err != nil {
		t.Fatal(err)
	}
	if got := svc.ResolveRole(ctx, &adminauth.Identity{Subject: "s2", Email: "dev@acme.com", Via: "oidc"}); got != store.RoleAdmin {
		t.Fatalf("promoted = %q", got)
	}
	if err := svc.SetSSORole(ctx, "pat@acme.com", store.RoleMember, "t"); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetSSORole(ctx, "dev@acme.com", store.RoleMember, "t"); err == nil {
		t.Fatal("demoting the last SSO admin must fail")
	}
}

func TestRoles_SSOOnlyInstallCannotLockItselfOut(t *testing.T) {
	ctx := context.Background()
	svc := testService(t)
	if err := svc.SetSSODefaultRole(ctx, store.RoleMember, "t"); err != nil {
		t.Fatal(err)
	}
	// No admin exists anywhere: the first person in becomes admin.
	if got := svc.ResolveRole(ctx, &adminauth.Identity{Subject: "a", Email: "first@acme.com", Via: "oidc"}); got != store.RoleAdmin {
		t.Fatalf("first person on an admin-less install = %q", got)
	}
	if got := svc.ResolveRole(ctx, &adminauth.Identity{Subject: "b", Email: "second@acme.com", Via: "oidc"}); got != store.RoleMember {
		t.Fatalf("second person = %q", got)
	}
}

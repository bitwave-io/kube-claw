package accounts

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/traego/kube-claw/internal/apihttp/adminauth"
	"github.com/traego/kube-claw/internal/store"
)

// Console roles (DESIGN.md §26). Admins run the install; members build agents
// and workflows from the building blocks admins provide. A role is resolved on
// every authenticated request, so a change applies to live sessions at once.

// ssoTouchEvery bounds how often an SSO person's last-seen time is written.
const ssoTouchEvery = time.Hour

// errLastAdmin is returned when a change would leave no admin able to sign in.
var errLastAdmin = errors.New("this would leave no admin — promote someone else to admin first")

// validRole accepts only the two console roles.
func validRole(role string) error {
	if role != store.RoleAdmin && role != store.RoleMember {
		return fmt.Errorf("role must be %q or %q", store.RoleAdmin, store.RoleMember)
	}
	return nil
}

// ResolveRole returns the console role of an authenticated identity:
//   - local account / API token: the account's role;
//   - SSO: the person's recorded role. A first sign-in records them with the
//     install's default SSO role — except when no admin exists at all, in which
//     case the first person in becomes admin (so an SSO-only install whose
//     default is member can't lock itself out).
//
// Anything unresolvable is a member: the role gate fails closed.
func (s *Service) ResolveRole(ctx context.Context, id *adminauth.Identity) string {
	if id == nil {
		return store.RoleMember
	}
	role := store.RoleMember
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		switch id.Via {
		case "account", "apitoken":
			u, err := tx.GetUser(id.Subject)
			if err != nil || u.Disabled {
				return nil
			}
			role = store.NormalizeRole(u.Role)
		case "oidc":
			key := ssoKey(id)
			now := store.NowRFC3339()
			u, err := tx.GetSSOUser(key)
			if errors.Is(err, store.ErrNotFound) {
				first := ssoDefaultRole(tx)
				if first == store.RoleMember && countAdmins(tx) == 0 {
					first = store.RoleAdmin
				}
				if err := tx.CreateSSOUser(store.SSOUser{Email: key, Subject: id.Subject, Role: first,
					FirstSeen: now, LastSeen: now}); err != nil {
					return err
				}
				_ = tx.AppendAudit(store.AuditEvent{Type: "admin.sso_user_recorded", Actor: key,
					Detail: map[string]any{"email": key, "role": first}})
				role = first
				return nil
			}
			if err != nil {
				return nil
			}
			role = u.Role
			if t, ok := parseTime(u.LastSeen); !ok || time.Since(t) > ssoTouchEvery {
				_ = tx.TouchSSOUser(key, id.Subject, now)
			}
		}
		return nil
	})
	return role
}

// ssoKey is the sso_users key: the lowercased email, or the subject when the
// provider sent no email.
func ssoKey(id *adminauth.Identity) string {
	if e := strings.TrimSpace(id.Email); e != "" {
		return strings.ToLower(e)
	}
	return "sub:" + id.Subject
}

func parseTime(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil
}

// ssoDefaultRole reads the default role for first SSO sign-ins (unset = admin,
// the pre-role behavior, so upgrading never demotes anyone).
func ssoDefaultRole(tx store.Tx) string {
	v, err := tx.GetSetting(store.SettingSSODefaultRole)
	if err != nil {
		return store.RoleAdmin
	}
	return store.NormalizeRole(v)
}

// countAdmins counts admins who can sign in: enabled local admin accounts plus
// SSO people with the admin role.
func countAdmins(tx store.Tx) int {
	n := 0
	if us, err := tx.ListUsers(); err == nil {
		for _, u := range us {
			if !u.Disabled && store.NormalizeRole(u.Role) == store.RoleAdmin {
				n++
			}
		}
	}
	if ss, err := tx.ListSSOUsers(); err == nil {
		for _, u := range ss {
			if u.Role == store.RoleAdmin {
				n++
			}
		}
	}
	return n
}

// CreateUserWithRole adds a local account with the given role.
func (s *Service) CreateUserWithRole(ctx context.Context, name, password, role, actor string) error {
	if err := validRole(role); err != nil {
		return err
	}
	if err := s.CreateUser(ctx, name, password, actor); err != nil {
		return err
	}
	if role == store.RoleAdmin {
		return nil // CreateUser's default
	}
	return s.Store.Tx(ctx, func(tx store.Tx) error { return tx.SetUserRole(name, role) })
}

// SetRole changes a local account's role. The seeded "admin" account stays an
// admin, and no change may leave the install without an admin.
func (s *Service) SetRole(ctx context.Context, name, role, actor string) error {
	if err := validRole(role); err != nil {
		return err
	}
	if name == "admin" && role != store.RoleAdmin {
		return errors.New("the admin account is always an admin")
	}
	return s.Store.Tx(ctx, func(tx store.Tx) error {
		u, err := tx.GetUser(name)
		if err != nil {
			return err
		}
		if store.NormalizeRole(u.Role) == role {
			return nil
		}
		if err := tx.SetUserRole(name, role); err != nil {
			return err
		}
		if role == store.RoleMember && countAdmins(tx) == 0 {
			return errLastAdmin
		}
		return tx.AppendAudit(store.AuditEvent{Type: "admin.user_role_changed", Actor: actor,
			Detail: map[string]any{"user": name, "role": role}})
	})
}

// ListSSOUsers returns everyone who has signed in with SSO.
func (s *Service) ListSSOUsers(ctx context.Context) ([]store.SSOUser, error) {
	var out []store.SSOUser
	err := s.Store.Tx(ctx, func(tx store.Tx) error {
		us, err := tx.ListSSOUsers()
		out = us
		return err
	})
	return out, err
}

// SetSSORole changes an SSO person's role (never leaving the install without
// an admin).
func (s *Service) SetSSORole(ctx context.Context, email, role, actor string) error {
	if err := validRole(role); err != nil {
		return err
	}
	return s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.SetSSOUserRole(email, role); err != nil {
			return err
		}
		if role == store.RoleMember && countAdmins(tx) == 0 {
			return errLastAdmin
		}
		return tx.AppendAudit(store.AuditEvent{Type: "admin.sso_user_role_changed", Actor: actor,
			Detail: map[string]any{"email": strings.ToLower(email), "role": role}})
	})
}

// ForgetSSOUser removes an SSO person's record; their next sign-in records
// them again with the default role.
func (s *Service) ForgetSSOUser(ctx context.Context, email, actor string) error {
	return s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.DeleteSSOUser(email); err != nil {
			return err
		}
		if countAdmins(tx) == 0 {
			return errLastAdmin
		}
		return tx.AppendAudit(store.AuditEvent{Type: "admin.sso_user_forgotten", Actor: actor,
			Detail: map[string]any{"email": strings.ToLower(email)}})
	})
}

// SSODefaultRole returns the role first-time SSO sign-ins get.
func (s *Service) SSODefaultRole(ctx context.Context) string {
	role := store.RoleAdmin
	_ = s.Store.Tx(ctx, func(tx store.Tx) error {
		role = ssoDefaultRole(tx)
		return nil
	})
	return role
}

// SetSSODefaultRole sets the role first-time SSO sign-ins get.
func (s *Service) SetSSODefaultRole(ctx context.Context, role, actor string) error {
	if err := validRole(role); err != nil {
		return err
	}
	return s.Store.Tx(ctx, func(tx store.Tx) error {
		if err := tx.SetSetting(store.SettingSSODefaultRole, role); err != nil {
			return err
		}
		return tx.AppendAudit(store.AuditEvent{Type: "admin.sso_default_role_set", Actor: actor,
			Detail: map[string]any{"role": role}})
	})
}

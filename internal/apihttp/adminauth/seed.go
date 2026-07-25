package adminauth

import (
	"context"

	"golang.org/x/crypto/bcrypt"
)

// AdminSeeder is the minimal store surface SeedAdmin needs.
type AdminSeeder interface {
	// HasAnyUser reports whether any account exists.
	HasAnyUser(ctx context.Context) (bool, error)
	// CreateAdmin creates the "admin" account with the given bcrypt hash.
	CreateAdmin(ctx context.Context, pwHash string) error
}

// SeedAdmin creates the initial "admin" account from envPassword on first boot,
// so an install (or an upgrade from the old shared-password world) has a working
// login. It is a one-time bootstrap: it no-ops once any account exists, so it
// never clobbers a password the admin later changed. Returns whether it seeded.
func SeedAdmin(ctx context.Context, s AdminSeeder, envPassword string) (bool, error) {
	if envPassword == "" {
		return false, nil // nothing to seed from
	}
	has, err := s.HasAnyUser(ctx)
	if err != nil || has {
		return false, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(envPassword), bcrypt.DefaultCost)
	if err != nil {
		return false, err
	}
	if err := s.CreateAdmin(ctx, string(hash)); err != nil {
		return false, err
	}
	return true, nil
}

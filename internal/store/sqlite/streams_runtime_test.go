package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/traego/kube-claw/internal/store"
)

func TestStreamsConnectionEnrollmentsAndLinks(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	tx := func(fn func(tx store.Tx) error) {
		t.Helper()
		if err := st.Tx(ctx, fn); err != nil {
			t.Fatal(err)
		}
	}

	// Connection: a singleton that holds no secret.
	tx(func(tx store.Tx) error {
		if _, err := tx.GetStreamsConnection(); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("empty connection: %v", err)
		}
		if err := tx.DeleteStreamsConnection(); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("delete of nothing: %v", err)
		}
		return tx.SetStreamsConnection(store.StreamsConnection{BaseURL: "https://app.streams.team", RuntimeID: "app_1",
			Audience: "https://app.streams.team/api/agent-runtimes/app_1", RuntimeName: "Prod", OrganizationID: "org_1",
			Issuer: "https://claw.example.com/d/oidc", ControlSubject: "system:controller", Workspaces: `[{"id":"ws-1","name":"One"}]`,
			Scopes: "work:read work:claim", DefaultWorkspaceID: "ws-1", PodScopes: "work:read", ConnectedBy: "alice"})
	})
	tx(func(tx store.Tx) error {
		c, err := tx.GetStreamsConnection()
		if err != nil {
			return err
		}
		if c.RuntimeID != "app_1" || c.Issuer != "https://claw.example.com/d/oidc" || c.ControlSubject != "system:controller" ||
			c.Scopes != "work:read work:claim" || c.PodScopes != "work:read" || c.DefaultWorkspaceID != "ws-1" ||
			c.ConnectedBy != "alice" || c.ConnectedAt == "" || c.UpdatedAt == "" || c.Workspaces == "" {
			t.Fatalf("connection round trip: %+v", c)
		}
		return tx.SetStreamsConnectionStatus("2026-12-06T18:00:00Z", "boom")
	})
	tx(func(tx store.Tx) error {
		// Replacing keeps it a single row (and carries the status it read).
		c, err := tx.GetStreamsConnection()
		if err != nil {
			return err
		}
		c.RuntimeName = "Renamed"
		return tx.SetStreamsConnection(c)
	})
	tx(func(tx store.Tx) error {
		c, _ := tx.GetStreamsConnection()
		if c.RuntimeName != "Renamed" || c.LastSyncAt != "2026-12-06T18:00:00Z" || c.LastError != "boom" {
			t.Fatalf("status/replace: %+v", c)
		}
		return nil
	})

	// Pending browser connects: single use, expired rows swept on create.
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	tx(func(tx store.Tx) error {
		if err := tx.CreateStreamsEnrollment(store.StreamsEnrollment{State: "old", BaseURL: "https://a", RedirectURI: "https://c/cb",
			VerifierCiphertext: []byte{1}, CreatedBy: "alice", ExpiresAt: past}); err != nil {
			return err
		}
		return tx.CreateStreamsEnrollment(store.StreamsEnrollment{State: "st-1", BaseURL: "https://a", RedirectURI: "https://c/cb",
			VerifierCiphertext: []byte{9, 9}, CreatedBy: "alice", ExpiresAt: future})
	})
	tx(func(tx store.Tx) error {
		if _, err := tx.GetStreamsEnrollment("old"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expired enrollments should be swept, got %v", err)
		}
		e, err := tx.ConsumeStreamsEnrollment("st-1")
		if err != nil || e.CreatedBy != "alice" || e.RedirectURI != "https://c/cb" || len(e.VerifierCiphertext) != 2 || e.ExpiresAt != future {
			t.Fatalf("consume: %+v %v", e, err)
		}
		if _, err := tx.ConsumeStreamsEnrollment("st-1"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("an enrollment is single use, got %v", err)
		}
		return nil
	})

	// Agent links.
	tx(func(tx store.Tx) error {
		for _, l := range []store.StreamsAgentLink{
			{ExternalID: "claw-agents/zed", AgentNamespace: "claw-agents", AgentName: "zed", StreamsAgentID: "agt_1",
				Subject: "agent:claw-agents:zed", Origin: "runtime", RuntimeState: "active", Name: "Zed", Scope: "organization", SyncedAt: future},
			{ExternalID: "st-helper", StreamsAgentID: "agt_2", Origin: "streams", RuntimeState: "unlinked", StreamsDisabled: true,
				Name: "alpha", Description: "d", WorkspaceID: "ws-1", LastError: "x"},
		} {
			if err := tx.SetStreamsAgentLink(l); err != nil {
				return err
			}
		}
		return nil
	})
	tx(func(tx store.Tx) error {
		all, err := tx.ListStreamsAgentLinks()
		if err != nil || len(all) != 2 || all[0].ExternalID != "st-helper" {
			t.Fatalf("list (by display name): %+v %v", all, err)
		}
		if h := all[0]; !h.StreamsDisabled || h.Origin != "streams" || h.Description != "d" || h.WorkspaceID != "ws-1" || h.LastError != "x" || h.AgentName != "" {
			t.Fatalf("unlinked row: %+v", h)
		}
		z, err := tx.GetStreamsAgentLinkByAgent("claw-agents", "zed")
		if err != nil || z.ExternalID != "claw-agents/zed" || z.Subject != "agent:claw-agents:zed" || z.StreamsAgentID != "agt_1" || z.StreamsDisabled {
			t.Fatalf("by agent: %+v %v", z, err)
		}
		// An unhosted row never matches a lookup by agent.
		if _, err := tx.GetStreamsAgentLinkByAgent("", ""); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("blank agent lookup: %v", err)
		}
		if _, err := tx.GetStreamsAgentLink("nope"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("missing link: %v", err)
		}
		z.RuntimeState = "suspended"
		if err := tx.SetStreamsAgentLink(z); err != nil {
			return err
		}
		return tx.DeleteStreamsAgentLink("st-helper")
	})
	tx(func(tx store.Tx) error {
		all, _ := tx.ListStreamsAgentLinks()
		if len(all) != 1 || all[0].RuntimeState != "suspended" {
			t.Fatalf("after update/delete: %+v", all)
		}
		// Disconnect removes the connection and every link.
		if err := tx.DeleteStreamsConnection(); err != nil {
			return err
		}
		all, _ = tx.ListStreamsAgentLinks()
		if _, err := tx.GetStreamsConnection(); !errors.Is(err, store.ErrNotFound) || len(all) != 0 {
			t.Fatalf("disconnect should clear everything (links=%d, err=%v)", len(all), err)
		}
		return nil
	})
}

func TestStreamBindingAuthModeRoundTrip(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	if err := st.Tx(ctx, func(tx store.Tx) error {
		if err := tx.SetStreamBinding(store.StreamBinding{ID: "b1", Name: "via connection", BaseURL: "https://app.streams.team",
			StreamID: "q-1", AgentNamespace: "claw-agents", AgentName: "mapper", AuthMode: store.StreamAuthRuntime, Enabled: true}); err != nil {
			return err
		}
		return tx.SetStreamBinding(store.StreamBinding{ID: "b2", Name: "pasted", BaseURL: "https://app.streams.team",
			StreamID: "q-2", AgentNamespace: "claw-agents", AgentName: "mapper", SecretCiphertext: []byte{1, 2}, Enabled: true})
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Tx(ctx, func(tx store.Tx) error {
		b1, err1 := tx.GetStreamBinding("b1")
		b2, err2 := tx.GetStreamBinding("b2")
		if err1 != nil || err2 != nil || b1.AuthMode != store.StreamAuthRuntime || len(b1.SecretCiphertext) != 0 || b2.AuthMode != "" {
			t.Fatalf("auth mode round trip: %+v %+v %v %v", b1, b2, err1, err2)
		}
		return nil
	})
}

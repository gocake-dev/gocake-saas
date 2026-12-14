package tenancy

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/gocake-dev/gocake/database"
	"github.com/gocake-dev/gocake/utility"
)

// TwoWorkspaces holds two isolated tenant workspaces and their owner memberships
// created by SeedTwoWorkspaces for cross-tenant anti-IDOR verification.
type TwoWorkspaces struct {
	Alpha      *Workspace
	Beta       *Workspace
	AlphaOwner *Membership
	BetaOwner  *Membership
}

// SeedTwoWorkspaces creates workspace "alpha" owned by userA and workspace "beta"
// owned by userB inside a single database transaction on conn. It works with any
// migrated *database.Connection across SQLite, PostgreSQL, and MariaDB.
func SeedTwoWorkspaces(ctx context.Context, conn *database.Connection, userA, userB string) (*TwoWorkspaces, error) {
	if conn == nil {
		return nil, errors.New("tenancy: SeedTwoWorkspaces requires a non-nil connection")
	}
	uidA := strings.TrimSpace(userA)
	uidB := strings.TrimSpace(userB)
	if uidA == "" || uidB == "" {
		return nil, ErrUnauthenticated
	}

	now := utcNow()
	alpha := &Workspace{
		ID:        utility.UUID(),
		Slug:      "alpha",
		Name:      "Alpha Workspace",
		CreatedAt: now,
		UpdatedAt: now,
	}
	beta := &Workspace{
		ID:        utility.UUID(),
		Slug:      "beta",
		Name:      "Beta Workspace",
		CreatedAt: now,
		UpdatedAt: now,
	}
	alphaMem := &Membership{
		ID:          utility.UUID(),
		WorkspaceID: alpha.ID,
		UserID:      uidA,
		Role:        RoleOwner,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	betaMem := &Membership{
		ID:          utility.UUID(),
		WorkspaceID: beta.ID,
		UserID:      uidB,
		Role:        RoleOwner,
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	dtTypes := map[string]string{
		"created_at": "datetimefractional",
		"updated_at": "datetimefractional",
	}

	run := func(txCtx context.Context) error {
		for _, ws := range []*Workspace{alpha, beta} {
			if _, err := conn.Insert(txCtx, "workspaces", map[string]any{
				"id":         ws.ID,
				"slug":       ws.Slug,
				"name":       ws.Name,
				"created_at": ws.CreatedAt,
				"updated_at": ws.UpdatedAt,
			}, dtTypes); err != nil {
				return err
			}
		}
		for _, m := range []*Membership{alphaMem, betaMem} {
			if _, err := conn.Insert(txCtx, "memberships", map[string]any{
				"id":           m.ID,
				"workspace_id": m.WorkspaceID,
				"user_id":      m.UserID,
				"role":         m.Role,
				"created_at":   m.CreatedAt,
				"updated_at":   m.UpdatedAt,
			}, dtTypes); err != nil {
				return err
			}
		}
		return nil
	}

	err := retrySQLiteBusy(ctx, conn, func() error {
		if conn.InTransaction(ctx) {
			return run(ctx)
		}
		return conn.Transactional(ctx, run)
	})
	if err != nil {
		return nil, err
	}

	// Normalize hydrated timestamps to microsecond UTC to match ORM entities.
	for _, ts := range []*time.Time{
		&alpha.CreatedAt, &alpha.UpdatedAt,
		&beta.CreatedAt, &beta.UpdatedAt,
		&alphaMem.CreatedAt, &alphaMem.UpdatedAt,
		&betaMem.CreatedAt, &betaMem.UpdatedAt,
	} {
		*ts = ts.UTC().Truncate(time.Microsecond)
	}

	return &TwoWorkspaces{
		Alpha:      alpha,
		Beta:       beta,
		AlphaOwner: alphaMem,
		BetaOwner:  betaMem,
	}, nil
}

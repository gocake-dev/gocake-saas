package tenancy

import (
	"context"

	"github.com/gocake-dev/gocake/migrations"
)

const (
	// MigrationVersionWorkspaces is the migration version for TenancyCreateWorkspacesTable.
	MigrationVersionWorkspaces int64 = 20260210000000
	// MigrationVersionMemberships is the migration version for TenancyCreateMembershipsTable.
	MigrationVersionMemberships int64 = 20260211000000
	// MigrationVersionWorkspaceInvites is the migration version for TenancyCreateWorkspaceInvitesTable.
	MigrationVersionWorkspaceInvites int64 = 20260212000000
)

// TenancyCreateWorkspacesTable creates the workspaces table and unique slug index.
type TenancyCreateWorkspacesTable struct {
	migrations.BaseMigration
}

// Change creates the workspaces table.
func (m *TenancyCreateWorkspacesTable) Change(ctx context.Context) error {
	return m.Table("workspaces", migrations.Options{"id": false, "primary_key": "id"}).
		AddColumn("id", migrations.TypeString, migrations.Options{"limit": 64, "null": false}).
		AddColumn("slug", migrations.TypeString, migrations.Options{"limit": 120, "null": false}).
		AddColumn("name", migrations.TypeString, migrations.Options{"limit": 255, "null": false}).
		AddColumn("created_at", migrations.TypeDatetime, migrations.Options{"limit": 6, "null": false, "default": "CURRENT_TIMESTAMP"}).
		AddColumn("updated_at", migrations.TypeDatetime, migrations.Options{"limit": 6, "null": false, "default": "CURRENT_TIMESTAMP"}).
		AddIndex([]string{"slug"}, migrations.Options{"name": "idx_workspaces_slug", "unique": true}).
		Create(ctx)
}

// TenancyCreateMembershipsTable creates the memberships table without any
// cross-plugin SQL foreign keys (user_id is an indexed string column).
type TenancyCreateMembershipsTable struct {
	migrations.BaseMigration
}

// Change creates the memberships table.
func (m *TenancyCreateMembershipsTable) Change(ctx context.Context) error {
	return m.Table("memberships", migrations.Options{"id": false, "primary_key": "id"}).
		AddColumn("id", migrations.TypeString, migrations.Options{"limit": 64, "null": false}).
		AddColumn("workspace_id", migrations.TypeString, migrations.Options{"limit": 64, "null": false}).
		AddColumn("user_id", migrations.TypeString, migrations.Options{"limit": 64, "null": false}).
		AddColumn("role", migrations.TypeString, migrations.Options{"limit": 32, "null": false}).
		AddColumn("created_at", migrations.TypeDatetime, migrations.Options{"limit": 6, "null": false, "default": "CURRENT_TIMESTAMP"}).
		AddColumn("updated_at", migrations.TypeDatetime, migrations.Options{"limit": 6, "null": false, "default": "CURRENT_TIMESTAMP"}).
		AddIndex([]string{"workspace_id"}, migrations.Options{"name": "idx_memberships_workspace_id"}).
		AddIndex([]string{"user_id"}, migrations.Options{"name": "idx_memberships_user_id"}).
		AddIndex([]string{"workspace_id", "user_id"}, migrations.Options{"name": "idx_memberships_workspace_user", "unique": true}).
		Create(ctx)
}

// TenancyCreateWorkspaceInvitesTable creates the workspace_invites table for
// single-use hashed email invitations storing server-side roles.
type TenancyCreateWorkspaceInvitesTable struct {
	migrations.BaseMigration
}

// Change creates the workspace_invites table.
func (m *TenancyCreateWorkspaceInvitesTable) Change(ctx context.Context) error {
	return m.Table("workspace_invites", migrations.Options{"id": false, "primary_key": "id"}).
		AddColumn("id", migrations.TypeString, migrations.Options{"limit": 64, "null": false}).
		AddColumn("workspace_id", migrations.TypeString, migrations.Options{"limit": 64, "null": false}).
		AddColumn("email", migrations.TypeString, migrations.Options{"limit": 255, "null": false}).
		AddColumn("role", migrations.TypeString, migrations.Options{"limit": 32, "null": false}).
		AddColumn("token_hash", migrations.TypeString, migrations.Options{"limit": 64, "null": false}).
		AddColumn("invited_by", migrations.TypeString, migrations.Options{"limit": 64, "null": false}).
		AddColumn("expires_at", migrations.TypeDatetime, migrations.Options{"limit": 6, "null": false}).
		AddColumn("accepted_at", migrations.TypeDatetime, migrations.Options{"limit": 6, "null": true}).
		AddColumn("revoked_at", migrations.TypeDatetime, migrations.Options{"limit": 6, "null": true}).
		AddColumn("created_at", migrations.TypeDatetime, migrations.Options{"limit": 6, "null": false, "default": "CURRENT_TIMESTAMP"}).
		AddIndex([]string{"workspace_id"}, migrations.Options{"name": "idx_workspace_invites_workspace_id"}).
		AddIndex([]string{"email"}, migrations.Options{"name": "idx_workspace_invites_email"}).
		AddIndex([]string{"token_hash"}, migrations.Options{"name": "idx_workspace_invites_token_hash", "unique": true}).
		AddIndex([]string{"expires_at"}, migrations.Options{"name": "idx_workspace_invites_expires_at"}).
		Create(ctx)
}

// RegisterMigrations adds all plugins/tenancy migrations to src and returns src.
func RegisterMigrations(src *migrations.Source) *migrations.Source {
	if src == nil {
		src = migrations.NewSource()
	}
	return src.
		Add(MigrationVersionWorkspaces, &TenancyCreateWorkspacesTable{}).
		Add(MigrationVersionMemberships, &TenancyCreateMembershipsTable{}).
		Add(MigrationVersionWorkspaceInvites, &TenancyCreateWorkspaceInvitesTable{})
}

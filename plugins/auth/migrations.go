package auth

import (
	"context"

	"github.com/gocake-dev/gocake/authentication"
	"github.com/gocake-dev/gocake/migrations"
)

const (
	// MigrationVersionUsers is the migration version for AuthCreateUsersTable.
	MigrationVersionUsers int64 = 20260201000000
	// MigrationVersionTokens is the migration version for AuthCreateTokensTable.
	MigrationVersionTokens int64 = 20260202000000
	// MigrationVersionUserSessions is the migration version for AuthCreateUserSessionsTable.
	MigrationVersionUserSessions int64 = 20260203000000
)

// AuthCreateUsersTable creates the users table and its unique email index
// across SQLite, PostgreSQL, and MySQL/MariaDB.
type AuthCreateUsersTable struct {
	migrations.BaseMigration
}

// Change creates the users table.
func (m *AuthCreateUsersTable) Change(ctx context.Context) error {
	return m.Table("users", migrations.Options{"id": false, "primary_key": "id"}).
		AddColumn("id", migrations.TypeString, migrations.Options{"limit": 64, "null": false}).
		AddColumn("email", migrations.TypeString, migrations.Options{"limit": 255, "null": false}).
		AddColumn("password_hash", migrations.TypeString, migrations.Options{"limit": 255, "null": false}).
		AddColumn("name", migrations.TypeString, migrations.Options{"limit": 255, "null": false, "default": ""}).
		AddColumn("email_verified_at", migrations.TypeDatetime, migrations.Options{"limit": 6, "null": true}).
		AddColumn("is_super_admin", migrations.TypeBoolean, migrations.Options{"null": false, "default": false}).
		AddColumn("created_at", migrations.TypeDatetime, migrations.Options{"limit": 6, "null": false, "default": "CURRENT_TIMESTAMP"}).
		AddColumn("updated_at", migrations.TypeDatetime, migrations.Options{"limit": 6, "null": false, "default": "CURRENT_TIMESTAMP"}).
		AddIndex([]string{"email"}, migrations.Options{"name": "idx_users_email", "unique": true}).
		Create(ctx)
}

// AuthCreateTokensTable delegates to GoCake's authentication.CreateAuthTokens
// (gocake_auth_tokens) under the plugins/auth migration version range.
type AuthCreateTokensTable struct {
	authentication.CreateAuthTokens
}

// AuthCreateUserSessionsTable creates the user_sessions table and indexes for
// user-bound session persistence and password-reset session invalidation.
type AuthCreateUserSessionsTable struct {
	migrations.BaseMigration
}

// Change creates the user_sessions table.
func (m *AuthCreateUserSessionsTable) Change(ctx context.Context) error {
	return m.Table(UserSessionTable, migrations.Options{"id": false, "primary_key": "id"}).
		AddColumn("id", migrations.TypeString, migrations.Options{"limit": 255, "null": false}).
		AddColumn("user_id", migrations.TypeString, migrations.Options{"limit": 255, "null": true}).
		AddColumn("data", migrations.TypeText, migrations.Options{"null": false}).
		AddColumn("expires_at", migrations.TypeBigInteger, migrations.Options{"null": false}).
		AddIndex([]string{"user_id"}, migrations.Options{"name": "idx_user_sessions_user_id"}).
		AddIndex([]string{"expires_at"}, migrations.Options{"name": "idx_user_sessions_expires_at"}).
		Create(ctx)
}

// RegisterMigrations adds all plugins/auth migrations to src and returns src.
func RegisterMigrations(src *migrations.Source) *migrations.Source {
	if src == nil {
		src = migrations.NewSource()
	}
	return src.
		Add(MigrationVersionUsers, &AuthCreateUsersTable{}).
		Add(MigrationVersionTokens, &AuthCreateTokensTable{}).
		Add(MigrationVersionUserSessions, &AuthCreateUserSessionsTable{})
}

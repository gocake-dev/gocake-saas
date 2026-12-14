package activity

import (
	"context"

	"github.com/gocake-dev/gocake/migrations"
)

const (
	// MigrationVersionEvents is the migration version for ActivityCreateEventsTable.
	MigrationVersionEvents int64 = 20260230000000
)

// ActivityCreateEventsTable creates the activity_events table across SQLite,
// PostgreSQL, and MariaDB/MySQL with a monotonic integer PK for strictly
// ordered workspace-scoped Last-Event-ID replay and zero cross-plugin FKs.
type ActivityCreateEventsTable struct {
	migrations.BaseMigration
}

// Change creates the activity_events table and its indexes.
func (m *ActivityCreateEventsTable) Change(ctx context.Context) error {
	adapterType := ""
	if adapter := m.Adapter(); adapter != nil {
		adapterType = adapter.AdapterType()
	}

	var t *migrations.Table
	if adapterType == "sqlite" {
		// SQLite auto-increment requires INTEGER PRIMARY KEY AUTOINCREMENT.
		t = m.Table(DefaultTable, nil)
	} else {
		t = m.Table(DefaultTable, migrations.Options{"id": false, "primary_key": "id"}).
			AddColumn("id", migrations.TypeBigInteger, migrations.Options{"identity": true, "null": false})
	}

	return t.
		AddColumn("workspace_id", migrations.TypeString, migrations.Options{"limit": 64, "null": false}).
		AddColumn("actor_id", migrations.TypeString, migrations.Options{"limit": 64, "null": false, "default": ""}).
		AddColumn("verb", migrations.TypeString, migrations.Options{"limit": 128, "null": false}).
		AddColumn("object", migrations.TypeString, migrations.Options{"limit": 255, "null": false, "default": ""}).
		AddColumn("meta_json", migrations.TypeText, migrations.Options{"null": true}).
		AddColumn("created_at", migrations.TypeDatetime, migrations.Options{"limit": 6, "null": false, "default": "CURRENT_TIMESTAMP"}).
		AddIndex([]string{"workspace_id", "id"}, migrations.Options{"name": "idx_activity_events_ws_id"}).
		AddIndex([]string{"workspace_id", "created_at"}, migrations.Options{"name": "idx_activity_events_ws_created"}).
		AddIndex([]string{"actor_id"}, migrations.Options{"name": "idx_activity_events_actor_id"}).
		AddIndex([]string{"created_at"}, migrations.Options{"name": "idx_activity_events_created_at"}).
		Create(ctx)
}

// RegisterMigrations adds all plugins/activity migrations to src and returns src.
func RegisterMigrations(src *migrations.Source) *migrations.Source {
	if src == nil {
		src = migrations.NewSource()
	}
	return src.Add(MigrationVersionEvents, &ActivityCreateEventsTable{})
}

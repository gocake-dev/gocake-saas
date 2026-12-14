package billing

import (
	"context"

	"github.com/gocake-dev/gocake/migrations"
)

const (
	// MigrationVersionSubscriptions is the migration version for BillingCreateSubscriptionsTable.
	MigrationVersionSubscriptions int64 = 20260220000000
	// MigrationVersionBillingEvents is the migration version for BillingCreateEventsTable.
	MigrationVersionBillingEvents int64 = 20260221000000
)

// BillingCreateSubscriptionsTable creates the subscriptions table without any
// cross-plugin SQL foreign keys (workspace_id is an indexed string column).
type BillingCreateSubscriptionsTable struct {
	migrations.BaseMigration
}

// Change creates the subscriptions table.
func (m *BillingCreateSubscriptionsTable) Change(ctx context.Context) error {
	return m.Table("subscriptions", migrations.Options{"id": false, "primary_key": "id"}).
		AddColumn("id", migrations.TypeString, migrations.Options{"limit": 64, "null": false}).
		AddColumn("workspace_id", migrations.TypeString, migrations.Options{"limit": 64, "null": false}).
		AddColumn("provider", migrations.TypeString, migrations.Options{"limit": 32, "null": false}).
		AddColumn("provider_customer_id", migrations.TypeString, migrations.Options{"limit": 128, "null": false, "default": ""}).
		AddColumn("provider_subscription_id", migrations.TypeString, migrations.Options{"limit": 128, "null": false, "default": ""}).
		AddColumn("plan_code", migrations.TypeString, migrations.Options{"limit": 32, "null": false}).
		AddColumn("status", migrations.TypeString, migrations.Options{"limit": 32, "null": false}).
		AddColumn("current_period_end", migrations.TypeDatetime, migrations.Options{"limit": 6, "null": true}).
		AddColumn("created_at", migrations.TypeDatetime, migrations.Options{"limit": 6, "null": false, "default": "CURRENT_TIMESTAMP"}).
		AddColumn("updated_at", migrations.TypeDatetime, migrations.Options{"limit": 6, "null": false, "default": "CURRENT_TIMESTAMP"}).
		AddIndex([]string{"workspace_id"}, migrations.Options{"name": "idx_subscriptions_workspace_id", "unique": true}).
		AddIndex([]string{"provider_subscription_id"}, migrations.Options{"name": "idx_subscriptions_provider_sub_id"}).
		AddIndex([]string{"provider_customer_id"}, migrations.Options{"name": "idx_subscriptions_provider_cust_id"}).
		Create(ctx)
}

// BillingCreateEventsTable creates the durable billing_events idempotency log
// keyed uniquely by provider event_id.
type BillingCreateEventsTable struct {
	migrations.BaseMigration
}

// Change creates the billing_events table.
func (m *BillingCreateEventsTable) Change(ctx context.Context) error {
	return m.Table("billing_events", migrations.Options{"id": false, "primary_key": "id"}).
		AddColumn("id", migrations.TypeString, migrations.Options{"limit": 64, "null": false}).
		AddColumn("event_id", migrations.TypeString, migrations.Options{"limit": 128, "null": false}).
		AddColumn("provider", migrations.TypeString, migrations.Options{"limit": 32, "null": false}).
		AddColumn("event_type", migrations.TypeString, migrations.Options{"limit": 128, "null": false}).
		AddColumn("workspace_id", migrations.TypeString, migrations.Options{"limit": 64, "null": false, "default": ""}).
		AddColumn("payload_json", migrations.TypeText, migrations.Options{"null": false}).
		AddColumn("processed_at", migrations.TypeDatetime, migrations.Options{"limit": 6, "null": true}).
		AddColumn("created_at", migrations.TypeDatetime, migrations.Options{"limit": 6, "null": false, "default": "CURRENT_TIMESTAMP"}).
		AddIndex([]string{"event_id"}, migrations.Options{"name": "idx_billing_events_event_id", "unique": true}).
		AddIndex([]string{"workspace_id"}, migrations.Options{"name": "idx_billing_events_workspace_id"}).
		Create(ctx)
}

// RegisterMigrations adds all plugins/billing migrations to src and returns src.
func RegisterMigrations(src *migrations.Source) *migrations.Source {
	if src == nil {
		src = migrations.NewSource()
	}
	return src.
		Add(MigrationVersionSubscriptions, &BillingCreateSubscriptionsTable{}).
		Add(MigrationVersionBillingEvents, &BillingCreateEventsTable{})
}

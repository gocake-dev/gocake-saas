package billing

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gocake-dev/gocake/database"
	"github.com/gocake-dev/gocake/datasource"
	"github.com/gocake-dev/gocake/event"
	"github.com/gocake-dev/gocake/jobs"
	"github.com/gocake-dev/gocake/orm"
	"github.com/gocake-dev/gocake/utility"
)

// Subscription represents a workspace's billing plan and provider state in
// the subscriptions table.
type Subscription struct {
	orm.Entity
	ID                     string     `json:"id" orm:"id"`
	WorkspaceID            string     `json:"workspace_id" orm:"workspace_id"`
	Provider               string     `json:"provider" orm:"provider"`
	ProviderCustomerID     string     `json:"provider_customer_id" orm:"provider_customer_id"`
	ProviderSubscriptionID string     `json:"provider_subscription_id" orm:"provider_subscription_id"`
	PlanCode               string     `json:"plan_code" orm:"plan_code"`
	Status                 string     `json:"status" orm:"status"`
	CurrentPeriodEnd       *time.Time `json:"current_period_end" orm:"current_period_end"`
	CreatedAt              time.Time  `json:"created_at" orm:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at" orm:"updated_at"`
}

// Accessible blocks all HTTP request mass assignment on Subscription.
func (Subscription) Accessible() map[string]bool {
	return map[string]bool{
		"*": false,
	}
}

// IsActivePlan reports whether s grants its configured paid plan seats
// (status is active or trialing).
func (s *Subscription) IsActivePlan() bool {
	if s == nil {
		return false
	}
	return s.Status == StatusActive || s.Status == StatusTrialing
}

// EffectivePlanCode returns the active plan code enforced for seat limits,
// falling back to PlanFree when absent, canceled, or past_due.
func (s *Subscription) EffectivePlanCode() string {
	if s == nil || !s.IsActivePlan() {
		return PlanFree
	}
	code := strings.ToLower(strings.TrimSpace(s.PlanCode))
	if code == "" {
		return PlanFree
	}
	return code
}

// BillingEvent represents an idempotency and audit record for a verified
// incoming webhook event in the billing_events table.
type BillingEvent struct {
	orm.Entity
	ID          string     `json:"id" orm:"id"`
	EventID     string     `json:"event_id" orm:"event_id"`
	Provider    string     `json:"provider" orm:"provider"`
	EventType   string     `json:"event_type" orm:"event_type"`
	WorkspaceID string     `json:"workspace_id" orm:"workspace_id"`
	PayloadJSON string     `json:"payload_json" orm:"payload_json"`
	ProcessedAt *time.Time `json:"processed_at" orm:"processed_at"`
	CreatedAt   time.Time  `json:"created_at" orm:"created_at"`
}

// Accessible blocks all HTTP request mass assignment on BillingEvent.
func (BillingEvent) Accessible() map[string]bool {
	return map[string]bool{
		"*": false,
	}
}

// WebhookProcessPayload is the JSON payload enqueued for WebhookProcessJobKind.
type WebhookProcessPayload struct {
	EventID string `json:"event_id"`
}

// NewSubscriptionsTable constructs the typed *orm.Table[Subscription].
func NewSubscriptionsTable(connectionName string, nowFn ...func() time.Time) *orm.Table[Subscription] {
	connName := normalizeConnectionName(connectionName)
	now := normalizedClock(nowFn...)
	tbl := orm.NewTable[Subscription](orm.TableConfig{
		Alias:        "Subscriptions",
		Table:        "subscriptions",
		Connection:   connName,
		PrimaryKey:   []string{"id"},
		DisplayField: []string{"plan_code"},
	})
	tbl.AddBehavior("Timestamp", &orm.TimestampBehavior{
		Events: map[string][]orm.TimestampField{
			orm.EventBeforeSave: {
				{Column: "created_at", When: orm.New},
				{Column: "updated_at", When: orm.Always},
			},
		},
		Now: now,
	})
	tbl.EventManager().On(orm.EventBeforeSave, event.Func(func(_ context.Context, ev *event.Event) error {
		sub, ok := ev.Data("entity").(*Subscription)
		if !ok || sub == nil {
			return nil
		}
		isNew, _ := ev.Data("isNew").(bool)
		if isNew && strings.TrimSpace(sub.ID) == "" {
			sub.ID = utility.UUID()
		}
		return nil
	}))
	return tbl
}

// NewBillingEventsTable constructs the typed *orm.Table[BillingEvent].
func NewBillingEventsTable(connectionName string, nowFn ...func() time.Time) *orm.Table[BillingEvent] {
	connName := normalizeConnectionName(connectionName)
	now := normalizedClock(nowFn...)
	tbl := orm.NewTable[BillingEvent](orm.TableConfig{
		Alias:        "BillingEvents",
		Table:        "billing_events",
		Connection:   connName,
		PrimaryKey:   []string{"id"},
		DisplayField: []string{"event_id"},
	})
	tbl.AddBehavior("Timestamp", &orm.TimestampBehavior{
		Events: map[string][]orm.TimestampField{
			orm.EventBeforeSave: {
				{Column: "created_at", When: orm.New},
			},
		},
		Now: now,
	})
	tbl.EventManager().On(orm.EventBeforeSave, event.Func(func(_ context.Context, ev *event.Event) error {
		bev, ok := ev.Data("entity").(*BillingEvent)
		if !ok || bev == nil {
			return nil
		}
		isNew, _ := ev.Data("isNew").(bool)
		if isNew && strings.TrimSpace(bev.ID) == "" {
			bev.ID = utility.UUID()
		}
		return nil
	}))
	return tbl
}

// StoreOption configures a Store instance.
type StoreOption func(*Store)

// WithStoreClock overrides time.Now on Store for deterministic tests.
func WithStoreClock(fn func() time.Time) StoreOption {
	return func(s *Store) {
		if fn != nil {
			s.now = normalizedClock(fn)
		}
	}
}

// Store provides transactional subscription and durable webhook event persistence
// across SQLite, PostgreSQL, and MariaDB/MySQL.
type Store struct {
	connProvider  func() (*database.Connection, error)
	subscriptions *orm.Table[Subscription]
	events        *orm.Table[BillingEvent]
	now           func() time.Time
}

// NewStore constructs a Store bound dynamically to connectionName in datasource.
func NewStore(connectionName string, opts ...StoreOption) *Store {
	connName := normalizeConnectionName(connectionName)
	return newStore(connName, func() (*database.Connection, error) {
		raw, err := datasource.Get(connName)
		if err != nil {
			return nil, err
		}
		conn, ok := raw.(*database.Connection)
		if !ok || conn == nil {
			return nil, fmt.Errorf("billing: datasource %q is not a *database.Connection", connName)
		}
		return conn, nil
	}, opts...)
}

// NewStoreWithConn constructs a Store bound directly to conn.
func NewStoreWithConn(conn *database.Connection, opts ...StoreOption) *Store {
	connName := "default"
	if conn != nil && strings.TrimSpace(conn.ConfigName()) != "" {
		connName = conn.ConfigName()
	}
	return newStore(connName, func() (*database.Connection, error) {
		if conn == nil {
			return nil, errors.New("billing: nil database connection")
		}
		return conn, nil
	}, opts...)
}

func newStore(connectionName string, provider func() (*database.Connection, error), opts ...StoreOption) *Store {
	s := &Store{
		connProvider: provider,
		now:          utcNow,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	s.subscriptions = NewSubscriptionsTable(connectionName, s.now)
	s.events = NewBillingEventsTable(connectionName, s.now)
	return s
}

// Subscriptions returns the underlying *orm.Table[Subscription].
func (s *Store) Subscriptions() *orm.Table[Subscription] { return s.subscriptions }

// BillingEvents returns the underlying *orm.Table[BillingEvent].
func (s *Store) BillingEvents() *orm.Table[BillingEvent] { return s.events }

// FindSubscription returns the persisted Subscription for wsID, or nil, nil when absent.
func (s *Store) FindSubscription(ctx context.Context, wsID string) (*Subscription, error) {
	id := strings.TrimSpace(wsID)
	if id == "" {
		return nil, nil
	}
	return s.subscriptions.Find().
		Where(map[string]any{s.subscriptions.AliasField("workspace_id"): id}).
		First(ctx)
}

// GetSubscription returns the workspace's Subscription, synthesizing an active
// free-plan Subscription when no row exists in subscriptions.
func (s *Store) GetSubscription(ctx context.Context, wsID string) (*Subscription, error) {
	id := strings.TrimSpace(wsID)
	if id == "" {
		return nil, ErrMissingTenant
	}
	sub, err := s.FindSubscription(ctx, id)
	if err != nil {
		return nil, err
	}
	if sub != nil {
		return sub, nil
	}
	return &Subscription{
		WorkspaceID: id,
		Provider:    ProviderDev,
		PlanCode:    PlanFree,
		Status:      StatusActive,
	}, nil
}

// FindSubscriptionByProviderSubID looks up a subscription by provider_subscription_id.
func (s *Store) FindSubscriptionByProviderSubID(ctx context.Context, providerSubID string) (*Subscription, error) {
	id := strings.TrimSpace(providerSubID)
	if id == "" {
		return nil, nil
	}
	return s.subscriptions.Find().
		Where(map[string]any{s.subscriptions.AliasField("provider_subscription_id"): id}).
		First(ctx)
}

// FindSubscriptionByProviderCustomerID looks up a subscription by provider_customer_id.
func (s *Store) FindSubscriptionByProviderCustomerID(ctx context.Context, providerCustomerID string) (*Subscription, error) {
	id := strings.TrimSpace(providerCustomerID)
	if id == "" {
		return nil, nil
	}
	return s.subscriptions.Find().
		Where(map[string]any{s.subscriptions.AliasField("provider_customer_id"): id}).
		First(ctx)
}

// UpsertSubscription inserts or updates a subscription row keyed uniquely by workspace_id
// across SQLite, PostgreSQL, and MariaDB/MySQL.
func (s *Store) UpsertSubscription(ctx context.Context, sub *Subscription) (*Subscription, error) {
	if sub == nil {
		return nil, errors.New("billing: subscription is nil")
	}
	wsID := strings.TrimSpace(sub.WorkspaceID)
	if wsID == "" {
		return nil, ErrMissingTenant
	}
	planCode := strings.ToLower(strings.TrimSpace(sub.PlanCode))
	if planCode == "" {
		planCode = PlanFree
	}
	status := NormalizeStatus(sub.Status)
	providerName := strings.ToLower(strings.TrimSpace(sub.Provider))
	if providerName == "" {
		providerName = ProviderDev
	}

	conn, err := s.connProvider()
	if err != nil {
		return nil, err
	}

	var saved *Subscription
	err = retrySQLiteBusy(ctx, conn, func() error {
		return s.withTx(ctx, conn, func(txCtx context.Context) error {
			now := s.now()
			rowID := strings.TrimSpace(sub.ID)
			if rowID == "" {
				rowID = utility.UUID()
			}
			var periodEndArg any
			if sub.CurrentPeriodEnd != nil && !sub.CurrentPeriodEnd.IsZero() {
				periodEndArg = database.Typed(sub.CurrentPeriodEnd.UTC().Truncate(time.Microsecond), "datetimefractional")
			}
			nowTyped := database.Typed(now, "datetimefractional")
			createdAt := now
			if !sub.CreatedAt.IsZero() {
				createdAt = sub.CreatedAt.UTC().Truncate(time.Microsecond)
			}
			createdTyped := database.Typed(createdAt, "datetimefractional")

			if err := execUpsertSubscription(
				txCtx, conn,
				rowID, wsID, providerName,
				strings.TrimSpace(sub.ProviderCustomerID),
				strings.TrimSpace(sub.ProviderSubscriptionID),
				planCode, status,
				periodEndArg, createdTyped, nowTyped,
			); err != nil {
				return err
			}

			persisted, findErr := s.subscriptions.Find().
				Where(map[string]any{s.subscriptions.AliasField("workspace_id"): wsID}).
				First(txCtx)
			if findErr != nil {
				return findErr
			}
			saved = persisted
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return saved, nil
}

func execUpsertSubscription(
	ctx context.Context,
	conn *database.Connection,
	id, wsID, provider, customerID, subID, planCode, status string,
	periodEndArg, createdTyped, updatedTyped any,
) error {
	qi := conn.QuoteIdentifier
	cols := fmt.Sprintf(
		"(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
		qi("id"), qi("workspace_id"), qi("provider"), qi("provider_customer_id"),
		qi("provider_subscription_id"), qi("plan_code"), qi("status"),
		qi("current_period_end"), qi("created_at"), qi("updated_at"),
	)
	switch conn.Driver().Name() {
	case "Sqlite", "Postgres":
		query := fmt.Sprintf(
			"INSERT INTO %s %s VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "+
				"ON CONFLICT (%s) DO UPDATE SET %s = excluded.%s, %s = excluded.%s, %s = excluded.%s, %s = excluded.%s, %s = excluded.%s, %s = excluded.%s, %s = excluded.%s",
			qi("subscriptions"), cols,
			qi("workspace_id"),
			qi("provider"), qi("provider"),
			qi("provider_customer_id"), qi("provider_customer_id"),
			qi("provider_subscription_id"), qi("provider_subscription_id"),
			qi("plan_code"), qi("plan_code"),
			qi("status"), qi("status"),
			qi("current_period_end"), qi("current_period_end"),
			qi("updated_at"), qi("updated_at"),
		)
		_, err := conn.Execute(ctx, query, id, wsID, provider, customerID, subID, planCode, status, periodEndArg, createdTyped, updatedTyped)
		return err
	case "Mysql":
		query := fmt.Sprintf(
			"INSERT INTO %s %s VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "+
				"ON DUPLICATE KEY UPDATE %s = ?, %s = ?, %s = ?, %s = ?, %s = ?, %s = ?, %s = ?",
			qi("subscriptions"), cols,
			qi("provider"),
			qi("provider_customer_id"),
			qi("provider_subscription_id"),
			qi("plan_code"),
			qi("status"),
			qi("current_period_end"),
			qi("updated_at"),
		)
		_, err := conn.Execute(
			ctx, query,
			id, wsID, provider, customerID, subID, planCode, status, periodEndArg, createdTyped, updatedTyped,
			provider, customerID, subID, planCode, status, periodEndArg, updatedTyped,
		)
		return err
	default:
		return fmt.Errorf("billing: unsupported database driver %q for subscription upsert", conn.Driver().Name())
	}
}

// FindBillingEventByEventID looks up a durable webhook event record by event_id.
func (s *Store) FindBillingEventByEventID(ctx context.Context, eventID string) (*BillingEvent, error) {
	id := strings.TrimSpace(eventID)
	if id == "" {
		return nil, nil
	}
	return s.events.Find().
		Where(map[string]any{s.events.AliasField("event_id"): id}).
		First(ctx)
}

var errBillingEventExists = errors.New("billing: webhook event already recorded")

// RecordWebhookEventAndEnqueue inserts ev into billing_events and enqueues a
// WebhookProcessJobKind job inside a single atomic database transaction.
// When ev.EventID already exists, it returns duplicate=true; if the stored row
// has processed_at IS NULL (e.g. a previous delivery exhausted retries during a
// transient provider outage), it re-enqueues a processing job unless one is
// already active.
func (s *Store) RecordWebhookEventAndEnqueue(ctx context.Context, q *jobs.Queue, ev BillingEvent) (duplicate bool, err error) {
	ev.EventID = strings.TrimSpace(ev.EventID)
	if ev.EventID == "" {
		return false, fmt.Errorf("%w: missing event id", ErrInvalidWebhookSignature)
	}
	if q == nil {
		return false, errors.New("billing: job queue is nil")
	}
	ev.Provider = strings.ToLower(strings.TrimSpace(ev.Provider))
	if ev.Provider == "" {
		ev.Provider = ProviderDev
	}
	ev.EventType = strings.TrimSpace(ev.EventType)
	ev.WorkspaceID = strings.TrimSpace(ev.WorkspaceID)
	if strings.TrimSpace(ev.ID) == "" {
		ev.ID = utility.UUID()
	}

	conn, err := s.connProvider()
	if err != nil {
		return false, err
	}

	// Phase 1: insert new billing_events row + enqueue job atomically.
	// If event_id already exists, return errBillingEventExists so this
	// transaction finishes and releases any failed-INSERT S/gap locks (preventing
	// InnoDB 1213 S->X deadlocks under concurrent duplicate webhook deliveries)
	// before Phase 2 locks and checks processed_at.
	err = retryBillingTx(ctx, conn, func() error {
		return s.withTx(ctx, conn, func(txCtx context.Context) error {
			now := s.now()
			qi := conn.QuoteIdentifier
			nowTyped := database.Typed(now, "datetimefractional")
			alreadyExists, insertErr := insertBillingEventTx(
				txCtx, conn, qi,
				ev.ID, ev.EventID, ev.Provider, ev.EventType,
				ev.WorkspaceID, ev.PayloadJSON, nowTyped,
			)
			if insertErr != nil {
				return insertErr
			}
			if alreadyExists {
				return errBillingEventExists
			}
			return enqueueWebhookJobTx(txCtx, q, ev.EventID)
		})
	})
	if err == nil {
		return false, nil
	}
	if !errors.Is(err, errBillingEventExists) {
		return false, err
	}

	// Phase 2: existing event_id. Acquire row X-lock in a clean transaction and
	// re-enqueue only if processed_at IS NULL and no active job exists.
	err = retryBillingTx(ctx, conn, func() error {
		return s.withTx(ctx, conn, func(txCtx context.Context) error {
			existing, lockErr := s.lockBillingEventTx(txCtx, conn, ev.EventID)
			if lockErr != nil {
				return lockErr
			}
			if existing == nil || existing.ProcessedAt != nil {
				return nil
			}
			return enqueueWebhookJobTx(txCtx, q, ev.EventID)
		})
	})
	if err != nil {
		return false, err
	}
	return true, nil
}

func retryBillingTx(ctx context.Context, conn *database.Connection, fn func() error) error {
	if conn != nil && conn.Driver().Name() == "Mysql" {
		const maxTries = 25
		wait := 5 * time.Millisecond
		for attempt := 0; ; attempt++ {
			err := fn()
			if err == nil || attempt >= maxTries || !isMySQLDeadlockErr(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return err
			}
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			wait = min(wait*2, 50*time.Millisecond)
		}
	}
	return retrySQLiteBusy(ctx, conn, fn)
}

func isMySQLDeadlockErr(err error) bool {
	if errors.Is(err, sql.ErrTxDone) {
		return false
	}
	codeStr, ok := database.DriverErrorCode(err)
	if !ok {
		return false
	}
	return codeStr == "1213" || codeStr == "1205"
}

func insertBillingEventTx(
	txCtx context.Context,
	conn *database.Connection,
	qi func(string) string,
	id, eventID, provider, eventType, workspaceID, payloadJSON string,
	createdTyped any,
) (alreadyExists bool, err error) {
	cols := fmt.Sprintf(
		"(%s, %s, %s, %s, %s, %s, %s, %s)",
		qi("id"), qi("event_id"), qi("provider"), qi("event_type"),
		qi("workspace_id"), qi("payload_json"), qi("processed_at"), qi("created_at"),
	)
	switch conn.Driver().Name() {
	case "Sqlite", "Postgres":
		// ON CONFLICT DO NOTHING keeps PostgreSQL transactions un-aborted on
		// redelivery so we can inspect processed_at and re-enqueue if needed.
		query := fmt.Sprintf(
			"INSERT INTO %s %s VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (%s) DO NOTHING",
			qi("billing_events"), cols, qi("event_id"),
		)
		res, execErr := conn.Execute(
			txCtx, query,
			id, eventID, provider, eventType, workspaceID, payloadJSON, nil, createdTyped,
		)
		if execErr != nil {
			return false, execErr
		}
		affected, affErr := res.RowsAffected()
		if affErr != nil {
			return false, affErr
		}
		return affected == 0, nil
	case "Mysql":
		query := fmt.Sprintf(
			"INSERT INTO %s %s VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
			qi("billing_events"), cols,
		)
		if _, execErr := conn.Execute(
			txCtx, query,
			id, eventID, provider, eventType, workspaceID, payloadJSON, nil, createdTyped,
		); execErr != nil {
			if database.IsUniqueViolation(execErr) {
				return true, nil
			}
			return false, execErr
		}
		return false, nil
	default:
		return false, fmt.Errorf("billing: unsupported database driver %q for webhook event insert", conn.Driver().Name())
	}
}

func enqueueWebhookJobTx(txCtx context.Context, q *jobs.Queue, eventID string) error {
	_, err := q.Enqueue(
		txCtx,
		WebhookProcessJobKind,
		WebhookProcessPayload{EventID: eventID},
		jobs.WithMaxAttempts(WebhookMaxAttempts),
		jobs.WithUniqueKey("billing.webhook:"+eventID),
	)
	if errors.Is(err, jobs.ErrDuplicateJob) {
		return nil
	}
	return err
}

// MarkBillingEventProcessed sets processed_at (and optional resolved workspace_id)
// on the billing_events row matching eventID inside the current transaction/connection.
func (s *Store) MarkBillingEventProcessed(ctx context.Context, eventID, workspaceID string) error {
	conn, err := s.connProvider()
	if err != nil {
		return err
	}
	qi := conn.QuoteIdentifier
	nowTyped := database.Typed(s.now(), "datetimefractional")
	wsID := strings.TrimSpace(workspaceID)
	if wsID != "" {
		query := fmt.Sprintf(
			"UPDATE %s SET %s = ?, %s = ? WHERE %s = ? AND %s IS NULL",
			qi("billing_events"), qi("processed_at"), qi("workspace_id"), qi("event_id"), qi("processed_at"),
		)
		_, err = conn.Execute(ctx, query, nowTyped, wsID, eventID)
		return err
	}
	query := fmt.Sprintf(
		"UPDATE %s SET %s = ? WHERE %s = ? AND %s IS NULL",
		qi("billing_events"), qi("processed_at"), qi("event_id"), qi("processed_at"),
	)
	_, err = conn.Execute(ctx, query, nowTyped, eventID)
	return err
}

func (s *Store) withTx(ctx context.Context, conn *database.Connection, fn func(txCtx context.Context) error) error {
	if conn.InTransaction(ctx) {
		return fn(ctx)
	}
	return conn.Transactional(ctx, fn)
}

func (s *Store) lockBillingEventTx(txCtx context.Context, conn *database.Connection, eventID string) (*BillingEvent, error) {
	q := s.events.Find().Where(map[string]any{s.events.AliasField("event_id"): eventID})
	if conn != nil {
		driver := conn.Driver().Name()
		if driver == "Postgres" || driver == "Mysql" {
			q = q.ForUpdate()
		}
	}
	return q.First(txCtx)
}

// NormalizeStatus maps provider subscription status strings to canonical billing statuses.
func NormalizeStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case StatusActive:
		return StatusActive
	case StatusTrialing:
		return StatusTrialing
	case StatusCanceled, "cancelled", "incomplete_expired":
		return StatusCanceled
	case StatusPastDue, "unpaid", "incomplete", "paused":
		return StatusPastDue
	default:
		return StatusPastDue
	}
}

func normalizeConnectionName(name string) string {
	if trimmed := strings.TrimSpace(name); trimmed != "" {
		return trimmed
	}
	return "default"
}

func normalizedClock(fn ...func() time.Time) func() time.Time {
	if len(fn) > 0 && fn[0] != nil {
		custom := fn[0]
		return func() time.Time {
			return custom().UTC().Truncate(time.Microsecond)
		}
	}
	return utcNow
}

func utcNow() time.Time {
	return time.Now().UTC().Truncate(time.Microsecond)
}

func retrySQLiteBusy(ctx context.Context, conn *database.Connection, fn func() error) error {
	if conn == nil || conn.Driver().Name() != "Sqlite" {
		return fn()
	}
	const maxTries = 25
	wait := 5 * time.Millisecond
	for attempt := 0; ; attempt++ {
		err := fn()
		if err == nil || attempt >= maxTries || !isSQLiteBusyErr(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		wait = min(wait*2, 50*time.Millisecond)
	}
}

func isSQLiteBusyErr(err error) bool {
	if errors.Is(err, sql.ErrTxDone) {
		return false
	}
	codeStr, ok := database.DriverErrorCode(err)
	if !ok {
		return false
	}
	code, convErr := strconv.Atoi(codeStr)
	if convErr != nil {
		return false
	}
	base := code & 0xff
	return base == 5 || base == 6
}

package activity

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gocake-dev/gocake/database"
	"github.com/gocake-dev/gocake/datasource"
	"github.com/gocake-dev/gocake/orm"
)

const (
	maxQueryLimit = 500
)

var (
	fieldControlReplacer    = strings.NewReplacer("\r", " ", "\n", " ", "\x00", "")
	sensitiveMetaSubstrings = []string{
		"password",
		"token",
		"secret",
		"api_key",
		"apikey",
		"private_key",
		"authorization",
		"cookie",
		"credential",
	}
)

func isSensitiveMetaKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, sub := range sensitiveMetaSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// ActivityEvent represents a single tenant-scoped workspace audit event row.
type ActivityEvent struct {
	orm.Entity
	ID          int64     `json:"id" orm:"id"`
	WorkspaceID string    `json:"workspace_id" orm:"workspace_id"`
	ActorID     string    `json:"actor_id" orm:"actor_id"`
	Verb        string    `json:"verb" orm:"verb"`
	Object      string    `json:"object" orm:"object"`
	MetaJSON    string    `json:"meta_json" orm:"meta_json"`
	CreatedAt   time.Time `json:"created_at" orm:"created_at"`
}

// Accessible blocks request-level mass assignment on ActivityEvent.
func (ActivityEvent) Accessible() map[string]bool {
	return map[string]bool{
		"*": false,
	}
}

// NewEventsTable constructs the typed *orm.Table[ActivityEvent].
func NewEventsTable(connectionName string, nowFn ...func() time.Time) *orm.Table[ActivityEvent] {
	connName := normalizeConnectionName(connectionName)
	now := normalizedClock(nowFn...)
	tbl := orm.NewTable[ActivityEvent](orm.TableConfig{
		Alias:        "ActivityEvents",
		Table:        DefaultTable,
		Connection:   connName,
		PrimaryKey:   []string{"id"},
		DisplayField: []string{"verb"},
	})
	tbl.AddBehavior("Timestamp", &orm.TimestampBehavior{
		Events: map[string][]orm.TimestampField{
			orm.EventBeforeSave: {
				{Column: "created_at", When: orm.New},
			},
		},
		Now: now,
	})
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

// Store provides tenant-scoped persistence and queries for workspace audit events.
type Store struct {
	connProvider func() (*database.Connection, error)
	events       *orm.Table[ActivityEvent]
	now          func() time.Time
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
			return nil, fmt.Errorf("activity: datasource %q is not a *database.Connection", connName)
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
			return nil, errors.New("activity: nil database connection")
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
	s.events = NewEventsTable(connectionName, s.now)
	return s
}

// Events returns the underlying typed *orm.Table[ActivityEvent].
func (s *Store) Events() *orm.Table[ActivityEvent] { return s.events }

// Record validates, sanitizes, and persists a workspace audit event row.
// If ctx carries an active database transaction, Save participates in that
// transaction automatically.
func (s *Store) Record(ctx context.Context, wsID, actorID, verb, object string, meta map[string]any) (*ActivityEvent, error) {
	cleanWS := SanitizeField(wsID)
	cleanVerb := SanitizeField(verb)
	if cleanWS == "" || cleanVerb == "" {
		return nil, ErrInvalidEvent
	}
	cleanActor := SanitizeField(actorID)
	cleanObject := SanitizeField(object)

	metaJSON, err := marshalSanitizedMeta(meta)
	if err != nil {
		return nil, err
	}

	conn, err := s.connProvider()
	if err != nil {
		return nil, err
	}

	now := s.now()
	ev := &ActivityEvent{
		WorkspaceID: cleanWS,
		ActorID:     cleanActor,
		Verb:        cleanVerb,
		Object:      cleanObject,
		MetaJSON:    metaJSON,
		CreatedAt:   now,
	}
	ev.SetDirty("created_at", true)

	saveOnce := func() error {
		ok, saveErr := s.events.Save(ctx, ev)
		if saveErr != nil {
			return saveErr
		}
		if !ok {
			return errors.New("activity: failed to save activity event")
		}
		return nil
	}

	if conn.InTransaction(ctx) {
		err = saveOnce()
	} else {
		err = retrySQLiteBusy(ctx, conn, func() error {
			// Reset ID in case a retry runs after a partial busy failure.
			ev.ID = 0
			return saveOnce()
		})
	}
	if err != nil {
		return nil, err
	}
	return ev, nil
}

// ListRecent returns the most recent events strictly belonging to wsID in
// descending ID order.
func (s *Store) ListRecent(ctx context.Context, wsID string, limit int) ([]ActivityEvent, error) {
	cleanWS := SanitizeField(wsID)
	if cleanWS == "" {
		return nil, nil
	}
	return s.events.Find().
		Where(map[string]any{s.events.AliasField("workspace_id"): cleanWS}).
		OrderByDesc(s.events.AliasField("id")).
		Limit(clampLimit(limit, DefaultListLimit)).
		All(ctx)
}

// ListAfterID returns events strictly belonging to wsID with id > afterID in
// ascending ID order for workspace-scoped Last-Event-ID replay.
func (s *Store) ListAfterID(ctx context.Context, wsID string, afterID int64, limit int) ([]ActivityEvent, error) {
	cleanWS := SanitizeField(wsID)
	if cleanWS == "" || afterID < 0 {
		return nil, nil
	}
	return s.events.Find().
		Where(map[string]any{
			s.events.AliasField("workspace_id"): cleanWS,
			s.events.AliasField("id >"):         afterID,
		}).
		OrderByAsc(s.events.AliasField("id")).
		Limit(clampLimit(limit, DefaultReplayLimit)).
		All(ctx)
}

// ListSince returns events strictly belonging to wsID with created_at >= since
// ordered newest-first for daily digest summaries.
func (s *Store) ListSince(ctx context.Context, wsID string, since time.Time, limit int) ([]ActivityEvent, error) {
	cleanWS := SanitizeField(wsID)
	if cleanWS == "" {
		return nil, nil
	}
	return s.events.Find().
		Where(map[string]any{
			s.events.AliasField("workspace_id"):  cleanWS,
			s.events.AliasField("created_at >="): since.UTC().Truncate(time.Microsecond),
		}).
		OrderByDesc(s.events.AliasField("id")).
		Limit(clampLimit(limit, DefaultDigestLimit)).
		All(ctx)
}

// SanitizeField trims whitespace and removes CR/LF/NUL control characters so
// values cannot inject SSE frames, HTTP headers, or email headers.
func SanitizeField(s string) string {
	return strings.TrimSpace(fieldControlReplacer.Replace(s))
}

// DecodeMeta parses stored meta_json into a map, returning nil when empty or invalid.
func DecodeMeta(metaJSON string) map[string]any {
	trimmed := strings.TrimSpace(metaJSON)
	if trimmed == "" || trimmed == "{}" {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil || len(out) == 0 {
		return nil
	}
	return out
}

// FormatMetaSummary renders meta_json into a compact deterministic key=value summary.
func FormatMetaSummary(metaJSON string) string {
	meta := DecodeMeta(metaJSON)
	if len(meta) == 0 {
		return ""
	}
	keys := slices.Sorted(maps.Keys(meta))
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%v", SanitizeField(k), sanitizeMetaValue(meta[k])))
	}
	return strings.Join(parts, ", ")
}

func marshalSanitizedMeta(meta map[string]any) (string, error) {
	if len(meta) == 0 {
		return "", nil
	}
	clean := sanitizeMetaMap(meta)
	if len(clean) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return "", fmt.Errorf("activity: marshal event metadata: %w", err)
	}
	return string(raw), nil
}

func sanitizeMetaMap(meta map[string]any) map[string]any {
	if len(meta) == 0 {
		return nil
	}
	out := make(map[string]any, len(meta))
	for k, v := range meta {
		cleanKey := SanitizeField(k)
		if cleanKey == "" {
			continue
		}
		if isSensitiveMetaKey(cleanKey) {
			out[cleanKey] = "[redacted]"
			continue
		}
		out[cleanKey] = sanitizeMetaValue(v)
	}
	return out
}

func sanitizeMetaValue(v any) any {
	switch x := v.(type) {
	case string:
		return SanitizeField(x)
	case map[string]any:
		return sanitizeMetaMap(x)
	case []any:
		cp := make([]any, len(x))
		for i, item := range x {
			cp[i] = sanitizeMetaValue(item)
		}
		return cp
	default:
		return v
	}
}

func clampLimit(limit, def int) int {
	if limit <= 0 {
		return def
	}
	return min(limit, maxQueryLimit)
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

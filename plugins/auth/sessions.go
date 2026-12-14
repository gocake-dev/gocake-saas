package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gocake-dev/gocake/authentication"
	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/database"
	"github.com/gocake-dev/gocake/datasource"
)

// UserSessionTable is the SQL table name backing UserSessionHandler.
const UserSessionTable = "user_sessions"

const (
	sqlReadSession             = "SELECT data, expires_at FROM user_sessions WHERE id = ?"
	sqlUpdateSession           = "UPDATE user_sessions SET user_id = ?, impersonator_id = ?, data = ?, expires_at = ? WHERE id = ?"
	sqlCheckSessionExists      = "SELECT 1 FROM user_sessions WHERE id = ?"
	sqlInsertSession           = "INSERT INTO user_sessions (id, user_id, impersonator_id, data, expires_at) VALUES (?, ?, ?, ?, ?)"
	sqlUpsertSessionOnConflict = "INSERT INTO user_sessions (id, user_id, impersonator_id, data, expires_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET user_id = excluded.user_id, impersonator_id = excluded.impersonator_id, data = excluded.data, expires_at = excluded.expires_at"
	sqlUpsertSessionMySQL      = "INSERT INTO user_sessions (id, user_id, impersonator_id, data, expires_at) VALUES (?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE user_id = ?, impersonator_id = ?, data = ?, expires_at = ?"
	sqlDeleteSession           = "DELETE FROM user_sessions WHERE id = ?"
	sqlDeleteExpiredSession    = "DELETE FROM user_sessions WHERE expires_at < ?"
	sqlDeleteUserSessions      = "DELETE FROM user_sessions WHERE user_id = ? OR impersonator_id = ?"
)

// UserSessionOption configures a UserSessionHandler.
type UserSessionOption func(*UserSessionHandler)

// WithSessionTimeout sets the default session lifetime used when SessionWrite.Lifetime <= 0.
func WithSessionTimeout(d time.Duration) UserSessionOption {
	return func(h *UserSessionHandler) {
		h.SetTimeout(d)
	}
}

// WithSessionClock overrides time.Now for deterministic expiry and GC tests.
func WithSessionClock(fn func() time.Time) UserSessionOption {
	return func(h *UserSessionHandler) {
		if fn != nil {
			h.now = fn
		}
	}
}

// UserSessionHandler persists HTTP sessions in the user_sessions table across
// SQLite, PostgreSQL, and MySQL/MariaDB, indexing both the authenticated user_id
// and any active impersonator_id extracted from the serialized session payload so
// InvalidateUserSessions can immediately revoke all active direct and
// impersonating sessions for a user across browsers/replicas.
type UserSessionHandler struct {
	connProvider func() (*database.Connection, error)
	mu           sync.RWMutex
	timeout      time.Duration
	now          func() time.Time
}

var (
	_ cakehttp.SessionHandler           = (*UserSessionHandler)(nil)
	_ authentication.SessionInvalidator = (*UserSessionHandler)(nil)
)

// NewUserSessionHandler constructs a UserSessionHandler resolving connectionName
// dynamically from datasource.Get on each database operation.
func NewUserSessionHandler(connectionName string, opts ...UserSessionOption) *UserSessionHandler {
	if strings.TrimSpace(connectionName) == "" {
		connectionName = "default"
	}
	return newUserSessionHandler(func() (*database.Connection, error) {
		raw, err := datasource.Get(connectionName)
		if err != nil {
			return nil, err
		}
		conn, ok := raw.(*database.Connection)
		if !ok || conn == nil {
			return nil, fmt.Errorf("auth: datasource %q is not a *database.Connection", connectionName)
		}
		return conn, nil
	}, opts...)
}

// NewUserSessionHandlerWithConn constructs a UserSessionHandler bound directly to conn.
func NewUserSessionHandlerWithConn(conn *database.Connection, opts ...UserSessionOption) *UserSessionHandler {
	return newUserSessionHandler(func() (*database.Connection, error) {
		if conn == nil {
			return nil, authentication.ErrNilConnection
		}
		return conn, nil
	}, opts...)
}

func newUserSessionHandler(provider func() (*database.Connection, error), opts ...UserSessionOption) *UserSessionHandler {
	h := &UserSessionHandler{
		connProvider: provider,
		timeout:      cakehttp.DefaultSessionTimeout,
		now:          time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}
	return h
}

// SetTimeout updates the default session lifetime.
func (h *UserSessionHandler) SetTimeout(d time.Duration) *UserSessionHandler {
	h.mu.Lock()
	h.timeout = d
	h.mu.Unlock()
	return h
}

func (h *UserSessionHandler) getTimeout() time.Duration {
	h.mu.RLock()
	d := h.timeout
	h.mu.RUnlock()
	return d
}

// Read returns the active (non-expired) session bytes for id.
func (h *UserSessionHandler) Read(ctx context.Context, id string) ([]byte, bool, error) {
	if id == "" {
		return nil, false, nil
	}
	conn, err := h.connProvider()
	if err != nil {
		return nil, false, err
	}

	var (
		data  []byte
		found bool
	)
	nowUnix := h.now().UTC().Unix()
	err = retrySQLiteBusy(ctx, conn, func() error {
		data = nil
		found = false
		rows, qErr := conn.Query(ctx, sqlReadSession, id)
		if qErr != nil {
			return qErr
		}
		defer func() { _ = rows.Close() }()
		if !rows.Next() {
			return rows.Err()
		}
		var (
			raw       any
			expiresAt int64
		)
		if sErr := rows.Scan(&raw, &expiresAt); sErr != nil {
			return sErr
		}
		if rErr := rows.Err(); rErr != nil {
			return rErr
		}
		if expiresAt < nowUnix {
			return nil
		}
		switch v := raw.(type) {
		case nil:
			data = nil
		case []byte:
			data = append([]byte(nil), v...)
		case string:
			data = []byte(v)
		default:
			return fmt.Errorf("auth: unexpected session data type %T", raw)
		}
		found = true
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return data, found, nil
}

// Write inserts or updates session data, expires_at, and extracted user_id and
// impersonator_id. Respects SessionWrite.Loaded: a write-back to a session ID
// that was deleted, invalidated, or expired while the request ran is ignored so
// logged-out or password-reset sessions cannot be resurrected.
func (h *UserSessionHandler) Write(ctx context.Context, id string, data []byte, w cakehttp.SessionWrite) error {
	if id == "" {
		return cakehttp.ErrEmptySessionID
	}
	conn, err := h.connProvider()
	if err != nil {
		return err
	}

	lifetime := w.Lifetime
	if lifetime <= 0 {
		lifetime = h.getTimeout()
	}
	ttlSec := max(int64(lifetime/time.Second), 0)
	expiresAt := h.now().UTC().Unix() + ttlSec

	userID, impersonatorID := extractSessionIDs(data)
	var userIDArg, impersonatorIDArg any
	if userID != "" {
		userIDArg = userID
	}
	if impersonatorID != "" {
		impersonatorIDArg = impersonatorID
	}
	payload := string(data)

	return retrySQLiteBusy(ctx, conn, func() error {
		if w.Loaded {
			_, eErr := conn.Execute(ctx, sqlUpdateSession, userIDArg, impersonatorIDArg, payload, expiresAt, id)
			return eErr
		}
		return upsertUnloadedSession(ctx, conn, id, userIDArg, impersonatorIDArg, payload, expiresAt)
	})
}

func upsertUnloadedSession(ctx context.Context, conn *database.Connection, id string, userIDArg, impersonatorIDArg any, payload string, expiresAt int64) error {
	switch conn.Driver().Name() {
	case "Sqlite", "Postgres":
		_, err := conn.Execute(ctx, sqlUpsertSessionOnConflict, id, userIDArg, impersonatorIDArg, payload, expiresAt)
		return err
	case "Mysql":
		_, err := conn.Execute(ctx, sqlUpsertSessionMySQL, id, userIDArg, impersonatorIDArg, payload, expiresAt, userIDArg, impersonatorIDArg, payload, expiresAt)
		return err
	default:
		_, iErr := conn.Execute(ctx, sqlInsertSession, id, userIDArg, impersonatorIDArg, payload, expiresAt)
		if iErr != nil {
			if existsNow, checkErr := sessionRowExists(ctx, conn, id); checkErr == nil && existsNow {
				_, uErr := conn.Execute(ctx, sqlUpdateSession, userIDArg, impersonatorIDArg, payload, expiresAt, id)
				return uErr
			}
			return iErr
		}
		return nil
	}
}

// Destroy deletes the session row for id.
func (h *UserSessionHandler) Destroy(ctx context.Context, id string) error {
	if id == "" {
		return nil
	}
	conn, err := h.connProvider()
	if err != nil {
		return err
	}
	return retrySQLiteBusy(ctx, conn, func() error {
		_, eErr := conn.Execute(ctx, sqlDeleteSession, id)
		return eErr
	})
}

// GC deletes all expired session rows whose expires_at timestamp is strictly
// before the current handler time.
func (h *UserSessionHandler) GC(ctx context.Context, _ time.Duration) (int, error) {
	conn, err := h.connProvider()
	if err != nil {
		return 0, err
	}
	nowUnix := h.now().UTC().Unix()
	var deleted int
	err = retrySQLiteBusy(ctx, conn, func() error {
		res, eErr := conn.Execute(ctx, sqlDeleteExpiredSession, nowUnix)
		if eErr != nil {
			return eErr
		}
		n, aErr := res.RowsAffected()
		if aErr != nil {
			return aErr
		}
		deleted = int(n)
		return nil
	})
	return deleted, err
}

// InvalidateUserSessions implements authentication.SessionInvalidator by deleting
// every session row belonging to userID (either directly or as an impersonator)
// from user_sessions.
func (h *UserSessionHandler) InvalidateUserSessions(ctx context.Context, userID string) error {
	uid := strings.TrimSpace(userID)
	if uid == "" {
		return errors.New("auth: userID must not be empty")
	}
	conn, err := h.connProvider()
	if err != nil {
		return err
	}
	return retrySQLiteBusy(ctx, conn, func() error {
		_, eErr := conn.Execute(ctx, sqlDeleteUserSessions, uid, uid)
		return eErr
	})
}

func sessionRowExists(ctx context.Context, conn *database.Connection, id string) (bool, error) {
	rows, err := conn.Query(ctx, sqlCheckSessionExists, id)
	if err != nil {
		return false, err
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		return false, rows.Err()
	}
	var one int
	if err := rows.Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return true, rows.Err()
}

func extractSessionIDs(data []byte) (userID, impersonatorID string) {
	if len(data) == 0 {
		return "", ""
	}
	var payload map[string]any
	if err := json.Unmarshal(data, &payload); err != nil {
		return "", ""
	}
	return extractIdentityField(payload["Auth"]), extractIdentityField(payload["AuthImpersonate"])
}

func extractIdentityField(raw any) string {
	if raw == nil {
		return ""
	}
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case map[string]any:
		if id, ok := v["id"]; ok && id != nil {
			switch iv := id.(type) {
			case string:
				return strings.TrimSpace(iv)
			case float64:
				return strconv.FormatFloat(iv, 'f', -1, 64)
			default:
				s := strings.TrimSpace(fmt.Sprint(iv))
				if s != "" && s != "<nil>" {
					return s
				}
			}
		}
	}
	return ""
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

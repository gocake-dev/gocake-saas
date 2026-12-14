// Package activity implements workspace-scoped audit logging, hardened live SSE
// activity feeds (realtime.Hub + HTMX), and daily workspace digest cron jobs
// as an extractable GoCake plugin with zero dependencies on internal/ or
// sibling plugins.
package activity

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/jobs"
	"github.com/gocake-dev/gocake/mailer"
	"github.com/gocake-dev/gocake/realtime"
)

const (
	// PluginName is the canonical GoCake plugin name for plugins/activity.
	PluginName = "Activity"

	// DefaultTable is the SQL table storing workspace audit events.
	DefaultTable = "activity_events"

	// SystemWorkspaceID is the reserved non-tenant workspace_id bucket used to
	// durably persist platform-level audit events (such as impersonation start
	// and stop) in activity_events without ever leaking into workspace feeds or SSE.
	SystemWorkspaceID = "_system"

	// DailyDigestJobKind is the background job kind for daily workspace digests.
	DailyDigestJobKind = "activity.daily_digest"

	// DailyDigestCronName is the scheduler job name for the daily digest cron.
	DailyDigestCronName = "activity.daily_digest"

	// DefaultStreamMaxLifetime caps each SSE stream lifetime so removed members
	// must reconnect and re-pass TenantMiddleware and IsMember verification.
	DefaultStreamMaxLifetime = 5 * time.Minute

	// DefaultDigestCron runs the daily workspace digest at 08:00 UTC.
	DefaultDigestCron = "0 8 * * *"

	// DefaultDigestWindow is the lookback window for each daily digest email.
	DefaultDigestWindow = 24 * time.Hour

	// DefaultDigestLimit bounds how many events are included in a single digest.
	DefaultDigestLimit = 50

	// DefaultListLimit is the number of recent events rendered on the feed page.
	DefaultListLimit = 50

	// DefaultReplayLimit bounds how many missed events are replayed on SSE reconnect.
	DefaultReplayLimit = 100
)

var (
	// ErrInvalidEvent is returned when an activity event lacks a workspace ID or verb.
	ErrInvalidEvent = errors.New("activity: workspace_id and verb are required")

	// ErrWorkspaceNotFound is returned when tenant context is missing or membership fails.
	ErrWorkspaceNotFound = errors.New("activity: workspace not found")

	// ErrMissingMemberCheck is returned when SSE streaming runs without IsMember configured.
	ErrMissingMemberCheck = errors.New("activity: IsMember port is required")

	// ErrMissingMailer is returned when digest delivery has no queue or mailer transport.
	ErrMissingMailer = errors.New("activity: mailer transport is not configured")
)

// Audit is the narrow port exposed by plugins/activity to record workspace events.
type Audit interface {
	Record(ctx context.Context, wsID, actorID, verb, object string, meta map[string]any) error
}

// DigestWorkspace describes a workspace and its owner/admin email recipients for
// the daily activity digest cron job.
type DigestWorkspace struct {
	ID         string
	Slug       string
	Name       string
	Recipients []string
}

// Config configures the activity Plugin constructed by New.
type Config struct {
	ConnectionName           string
	Tenant                   func(ctx context.Context) (wsID, slug, role string, ok bool)
	TenantFromRequest        func(req *cakehttp.ServerRequest) (wsID, slug, role string, ok bool)
	CurrentUserID            func(ctx context.Context) (string, bool)
	CurrentUserIDFromRequest func(req *cakehttp.ServerRequest) (string, bool)
	IsMember                 func(ctx context.Context, wsID, userID string) (bool, error)
	WorkspaceDigestTargets   func(ctx context.Context) ([]DigestWorkspace, error)

	Hub               *realtime.Hub
	HubFunc           func() *realtime.Hub
	Transport         mailer.Transport
	TransportFunc     func() mailer.Transport
	JobQueue          *jobs.Queue
	JobQueueFunc      func() *jobs.Queue
	FromEmail         string
	FromName          string
	BaseURL           string
	Logger            *slog.Logger
	StreamMaxLifetime time.Duration
	StreamHeartbeat   time.Duration
	ListLimit         int
	ReplayLimit       int
	DigestCron        string
	DigestWindow      time.Duration
	DigestLimit       int
	UseJobs           *bool
	Now               func() time.Time
}

// WorkspaceTopic returns the server-derived realtime pub/sub topic for wsID.
func WorkspaceTopic(wsID string) string {
	id := strings.TrimSpace(wsID)
	if id == "" || id == SystemWorkspaceID {
		return ""
	}
	return "ws:" + id + ":activity"
}

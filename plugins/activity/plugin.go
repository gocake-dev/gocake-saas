package activity

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gocake-dev/gocake/authentication"
	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/core"
	"github.com/gocake-dev/gocake/database"
	"github.com/gocake-dev/gocake/datasource"
	"github.com/gocake-dev/gocake/jobs"
	"github.com/gocake-dev/gocake/mailer"
	"github.com/gocake-dev/gocake/migrations"
	"github.com/gocake-dev/gocake/orm"
	"github.com/gocake-dev/gocake/realtime"
	"github.com/gocake-dev/gocake/routing"
)

//go:embed templates
var embeddedTemplates embed.FS

// Plugin implements workspace audit logging, live SSE activity streams, and
// daily digest cron scheduling for GoCake SaaS.
type Plugin struct {
	*core.BasePlugin

	cfg    Config
	logger *slog.Logger
	store  *Store

	mu            sync.RWMutex
	hub           *realtime.Hub
	hubFunc       func() *realtime.Hub
	transport     mailer.Transport
	transportFunc func() mailer.Transport
	jobQueue      *jobs.Queue
	jobQueueFunc  func() *jobs.Queue
	jobsEnabled   atomic.Bool
}

var (
	_ core.Plugin          = (*Plugin)(nil)
	_ routing.RoutesPlugin = (*Plugin)(nil)
	_ Audit                = (*Plugin)(nil)
)

type streamEventPayload struct {
	ID          int64          `json:"id"`
	Verb        string         `json:"verb"`
	ActorID     string         `json:"actor_id"`
	Object      string         `json:"object"`
	Meta        map[string]any `json:"meta,omitempty"`
	MetaSummary string         `json:"meta_summary,omitempty"`
	CreatedAt   string         `json:"created_at"`
}

// New constructs an activity Plugin with optional configuration.
func New(configs ...Config) *Plugin {
	var cfg Config
	if len(configs) > 0 {
		cfg = configs[0]
	}
	if strings.TrimSpace(cfg.ConnectionName) == "" {
		cfg.ConnectionName = "default"
	}
	if strings.TrimSpace(cfg.FromEmail) == "" {
		cfg.FromEmail = "noreply@example.com"
	}
	if strings.TrimSpace(cfg.FromName) == "" {
		cfg.FromName = "GoCake SaaS"
	}
	if cfg.StreamMaxLifetime == 0 {
		cfg.StreamMaxLifetime = DefaultStreamMaxLifetime
	}
	if cfg.ListLimit <= 0 {
		cfg.ListLimit = DefaultListLimit
	}
	if cfg.ReplayLimit <= 0 {
		cfg.ReplayLimit = DefaultReplayLimit
	}
	if strings.TrimSpace(cfg.DigestCron) == "" {
		cfg.DigestCron = DefaultDigestCron
	}
	if cfg.DigestWindow <= 0 {
		cfg.DigestWindow = DefaultDigestWindow
	}
	if cfg.DigestLimit <= 0 {
		cfg.DigestLimit = DefaultDigestLimit
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	var storeOpts []StoreOption
	if cfg.Now != nil {
		storeOpts = append(storeOpts, WithStoreClock(cfg.Now))
	}
	store := NewStore(cfg.ConnectionName, storeOpts...)

	p := &Plugin{
		BasePlugin: core.NewBasePlugin(core.PluginOptions{
			Name: PluginName,
		}),
		cfg:           cfg,
		logger:        logger,
		store:         store,
		hub:           cfg.Hub,
		hubFunc:       cfg.HubFunc,
		transport:     cfg.Transport,
		transportFunc: cfg.TransportFunc,
		jobQueue:      cfg.JobQueue,
		jobQueueFunc:  cfg.JobQueueFunc,
	}
	if cfg.UseJobs != nil {
		p.jobsEnabled.Store(*cfg.UseJobs)
	}
	return p
}

// RegisterMigrations registers plugins/activity schema migrations on src.
func (p *Plugin) RegisterMigrations(src *migrations.Source) {
	RegisterMigrations(src)
}

// Templates returns the embedded templates filesystem for the Activity plugin.
func (p *Plugin) Templates() (string, fs.FS) {
	sub, err := fs.Sub(embeddedTemplates, "templates")
	if err != nil {
		panic(err)
	}
	return p.Name(), sub
}

// RegisterControllers registers Activity.Activity on factory.
func (p *Plugin) RegisterControllers(factory *controller.Factory) {
	factory.Register("Activity.Activity", func() controller.Controller {
		return &ActivityController{plugin: p}
	})
}

// Routes connects workspace activity feed and SSE stream routes under /w/{slug}/activity.
func (p *Plugin) Routes(routes *routing.RouteBuilder) {
	b := routes.Scope("/", map[string]string{
		"plugin":     p.Name(),
		"controller": "Activity",
	}, func(ar *routing.RouteBuilder) {
		ar.Connect("/w/{slug}/activity", map[string]string{"action": "index"}, routing.RouteOptions{
			Name:    "activity.index",
			Methods: []string{"GET"},
		})
		ar.Connect("/w/{slug}/activity/stream", map[string]string{"action": "stream"}, routing.RouteOptions{
			Name:    "activity.stream",
			Methods: []string{"GET"},
		})
	})
	_ = b
}

// RegisterJobs registers the daily workspace digest job handler and recurring cron schedule.
func (p *Plugin) RegisterJobs(q *jobs.Queue, reg *jobs.Registry, sched *jobs.Scheduler) error {
	if p.cfg.UseJobs == nil || *p.cfg.UseJobs {
		p.jobsEnabled.Store(true)
		if q != nil {
			p.mu.Lock()
			p.jobQueue = q
			p.mu.Unlock()
		}
	}
	if reg != nil {
		if !reg.Has(mailer.SendJobKind) {
			mailer.RegisterJob(reg, p.resolveTransport())
		}
		if !reg.Has(DailyDigestJobKind) {
			jobs.Register(reg, DailyDigestJobKind, func(ctx context.Context, _ struct{}) error {
				return p.RunDailyDigest(ctx)
			})
		}
	}
	if sched != nil {
		if err := sched.Schedule(DailyDigestCronName, p.cfg.DigestCron, DailyDigestJobKind, struct{}{}); err != nil {
			return fmt.Errorf("activity: schedule daily digest: %w", err)
		}
	}
	return nil
}

// RegisterRealtime attaches the shared realtime.Hub used to broadcast live workspace activity events.
func (p *Plugin) RegisterRealtime(hub *realtime.Hub) error {
	p.SetHub(hub)
	return nil
}

// Store returns the backing activity event Store.
func (p *Plugin) Store() *Store { return p.store }

// Events returns the typed *orm.Table[ActivityEvent].
func (p *Plugin) Events() *orm.Table[ActivityEvent] { return p.store.Events() }

// SetHub updates the realtime Hub used for SSE broadcast.
func (p *Plugin) SetHub(hub *realtime.Hub) {
	p.mu.Lock()
	p.hub = hub
	p.mu.Unlock()
}

// SetTransport updates the mailer transport used for fallback digest delivery.
func (p *Plugin) SetTransport(tr mailer.Transport) {
	p.mu.Lock()
	p.transport = tr
	p.mu.Unlock()
}

// Record persists an activity_events row (participating in any active DB transaction
// on ctx) and publishes a sanitized SSE event onto WorkspaceTopic(wsID).
func (p *Plugin) Record(ctx context.Context, wsID, actorID, verb, object string, meta map[string]any) error {
	ev, err := p.store.Record(ctx, wsID, actorID, verb, object, meta)
	if err != nil {
		return err
	}
	if ev.WorkspaceID == SystemWorkspaceID {
		return nil
	}
	hub := p.resolveHub()
	if hub == nil {
		return nil
	}
	topic := WorkspaceTopic(ev.WorkspaceID)
	rtEvent, err := eventToRealtime(ev)
	if err != nil {
		return err
	}

	conn, connErr := p.store.connProvider()
	if connErr == nil && conn != nil && conn.InTransaction(ctx) {
		if _, isDBPoll := hub.Broker().(*realtime.DBPollBroker); isDBPoll {
			if pubErr := hub.Publish(ctx, topic, rtEvent); pubErr != nil {
				p.logger.Warn("activity: realtime publish failed", "workspace_id", ev.WorkspaceID, "event_id", ev.ID, "error", pubErr)
			}
			return nil
		}
		return conn.AfterCommit(ctx, func(afterCtx context.Context) error {
			if pubErr := hub.Publish(afterCtx, topic, rtEvent); pubErr != nil {
				p.logger.Warn("activity: post-commit realtime publish failed", "workspace_id", ev.WorkspaceID, "event_id", ev.ID, "error", pubErr)
			}
			return nil
		})
	}
	if pubErr := hub.Publish(ctx, topic, rtEvent); pubErr != nil {
		p.logger.Warn("activity: realtime publish failed", "workspace_id", ev.WorkspaceID, "event_id", ev.ID, "error", pubErr)
	}
	return nil
}

func (p *Plugin) replayEvents(ctx context.Context, wsID, lastEventID string) ([]realtime.Event, error) {
	afterID, ok := parseLastEventID(lastEventID)
	if !ok {
		return nil, nil
	}
	rows, err := p.store.ListAfterID(ctx, wsID, afterID, p.replayLimit())
	if err != nil {
		return nil, err
	}
	out := make([]realtime.Event, 0, len(rows))
	for i := range rows {
		rtEv, convErr := eventToRealtime(&rows[i])
		if convErr != nil {
			return nil, convErr
		}
		out = append(out, rtEv)
	}
	return out, nil
}

func eventToRealtime(ev *ActivityEvent) (realtime.Event, error) {
	actor := SanitizeField(ev.ActorID)
	if actor == "" {
		actor = "system"
	}
	payload := streamEventPayload{
		ID:          ev.ID,
		Verb:        SanitizeField(ev.Verb),
		ActorID:     actor,
		Object:      SanitizeField(ev.Object),
		Meta:        sanitizeMetaMap(DecodeMeta(ev.MetaJSON)),
		MetaSummary: FormatMetaSummary(ev.MetaJSON),
		CreatedAt:   ev.CreatedAt.UTC().Format("2006-01-02 15:04:05") + " UTC",
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return realtime.Event{}, fmt.Errorf("activity: marshal SSE event: %w", err)
	}
	return realtime.Event{
		ID:        strconv.FormatInt(ev.ID, 10),
		Name:      "activity",
		Data:      string(raw),
		Timestamp: ev.CreatedAt.UTC(),
	}, nil
}

func (p *Plugin) currentUserID(ctx context.Context, req *cakehttp.ServerRequest) (string, bool) {
	if req != nil && p.cfg.CurrentUserIDFromRequest != nil {
		if id, ok := normalizeID(p.cfg.CurrentUserIDFromRequest(req)); ok {
			return id, true
		}
	}
	if ctx != nil && p.cfg.CurrentUserID != nil {
		if id, ok := normalizeID(p.cfg.CurrentUserID(ctx)); ok {
			return id, true
		}
	}
	if req != nil {
		if attr, ok := req.Attribute("identity"); ok && attr != nil {
			if ident, ok := attr.(authentication.Identity); ok {
				if id, ok := normalizeID(fmt.Sprint(ident.Identifier()), true); ok {
					return id, true
				}
			}
		}
	}
	return "", false
}

func (p *Plugin) currentTenant(ctx context.Context, req *cakehttp.ServerRequest) (wsID, slug, role string, ok bool) {
	if ctx != nil && p.cfg.Tenant != nil {
		if id, sl, rl, found := p.cfg.Tenant(ctx); found && strings.TrimSpace(id) != "" {
			return SanitizeField(id), SanitizeField(sl), SanitizeField(rl), true
		}
	}
	if req != nil && p.cfg.TenantFromRequest != nil {
		if id, sl, rl, found := p.cfg.TenantFromRequest(req); found && strings.TrimSpace(id) != "" {
			return SanitizeField(id), SanitizeField(sl), SanitizeField(rl), true
		}
	}
	return "", "", "", false
}

func (p *Plugin) resolveHub() *realtime.Hub {
	p.mu.RLock()
	h := p.hub
	fn := p.hubFunc
	p.mu.RUnlock()
	if h != nil {
		return h
	}
	if fn != nil {
		return fn()
	}
	return nil
}

func (p *Plugin) resolveTransport() mailer.Transport {
	p.mu.RLock()
	fn := p.transportFunc
	tr := p.transport
	p.mu.RUnlock()
	if fn != nil {
		if resolved := fn(); resolved != nil {
			return resolved
		}
	}
	return tr
}

func (p *Plugin) resolveJobQueue() *jobs.Queue {
	p.mu.RLock()
	fn := p.jobQueueFunc
	q := p.jobQueue
	p.mu.RUnlock()
	if q != nil {
		return q
	}
	if fn != nil {
		if resolved := fn(); resolved != nil {
			return resolved
		}
	}
	if p.jobsEnabled.Load() {
		if conn, err := p.conn(); err == nil {
			return jobs.NewQueue(conn)
		}
	}
	return nil
}

func (p *Plugin) conn() (*database.Connection, error) {
	raw, err := datasource.Get(p.cfg.ConnectionName)
	if err != nil {
		return nil, err
	}
	conn, ok := raw.(*database.Connection)
	if !ok || conn == nil {
		return nil, fmt.Errorf("activity: datasource %q is not a *database.Connection", p.cfg.ConnectionName)
	}
	return conn, nil
}

func (p *Plugin) now() time.Time {
	if p.cfg.Now != nil {
		return p.cfg.Now().UTC().Truncate(time.Microsecond)
	}
	return utcNow()
}

func (p *Plugin) streamMaxLifetime() time.Duration {
	if p.cfg.StreamMaxLifetime < 0 {
		return 0
	}
	if p.cfg.StreamMaxLifetime > 0 {
		return p.cfg.StreamMaxLifetime
	}
	return DefaultStreamMaxLifetime
}

func (p *Plugin) listLimit() int {
	return clampLimit(p.cfg.ListLimit, DefaultListLimit)
}

func (p *Plugin) replayLimit() int {
	return clampLimit(p.cfg.ReplayLimit, DefaultReplayLimit)
}

func (p *Plugin) digestWindow() time.Duration {
	if p.cfg.DigestWindow > 0 {
		return p.cfg.DigestWindow
	}
	return DefaultDigestWindow
}

func (p *Plugin) digestLimit() int {
	return clampLimit(p.cfg.DigestLimit, DefaultDigestLimit)
}

func normalizeID(id string, ok bool) (string, bool) {
	if !ok {
		return "", false
	}
	trimmed := strings.TrimSpace(id)
	if trimmed == "" || trimmed == "<nil>" {
		return "", false
	}
	return trimmed, true
}

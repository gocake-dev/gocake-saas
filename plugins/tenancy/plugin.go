package tenancy

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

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
	"github.com/gocake-dev/gocake/routing"
)

//go:embed templates
var embeddedTemplates embed.FS

// Plugin implements GoCake's multi-tenant workspaces, memberships, RBAC policies,
// tenant middleware, and async workspace invitations plugin.
type Plugin struct {
	*core.BasePlugin

	cfg    Config
	logger *slog.Logger
	store  *Store

	mu            sync.RWMutex
	users         UserDirectory
	audit         AuditFunc
	seatLimit     SeatLimitFunc
	transport     mailer.Transport
	transportFunc func() mailer.Transport
	jobQueue      *jobs.Queue
	jobQueueFunc  func() *jobs.Queue
	jobsEnabled   atomic.Bool
}

var (
	_ core.Plugin               = (*Plugin)(nil)
	_ routing.RoutesPlugin      = (*Plugin)(nil)
	_ cakehttp.MiddlewarePlugin = (*Plugin)(nil)
)

// New constructs a tenancy Plugin with optional configuration.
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
	if cfg.InviteTTL <= 0 {
		cfg.InviteTTL = DefaultInviteTTL
	}
	if cfg.MaxPendingInvites == 0 {
		cfg.MaxPendingInvites = DefaultMaxPendingInvites
	}
	if cfg.MaxInvitesPerHour == 0 {
		cfg.MaxInvitesPerHour = DefaultMaxInvitesPerHour
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	storeOpts := []StoreOption{
		WithStoreMaxPendingInvites(cfg.MaxPendingInvites),
		WithStoreMaxInvitesPerHour(cfg.MaxInvitesPerHour),
	}
	if cfg.Now != nil {
		storeOpts = append(storeOpts, WithStoreClock(cfg.Now))
	}
	if cfg.Users != nil {
		storeOpts = append(storeOpts, WithStoreUsers(cfg.Users))
	}
	if cfg.SeatLimit != nil {
		storeOpts = append(storeOpts, WithStoreSeatLimit(cfg.SeatLimit))
	}
	store := NewStore(cfg.ConnectionName, storeOpts...)

	p := &Plugin{
		BasePlugin: core.NewBasePlugin(core.PluginOptions{
			Name: PluginName,
		}),
		cfg:           cfg,
		logger:        logger,
		store:         store,
		users:         cfg.Users,
		audit:         cfg.Audit,
		seatLimit:     cfg.SeatLimit,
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

// RegisterMigrations registers plugins/tenancy schema migrations on src.
func (p *Plugin) RegisterMigrations(src *migrations.Source) {
	RegisterMigrations(src)
}

// Templates returns the embedded templates filesystem for the Tenancy plugin.
func (p *Plugin) Templates() (string, fs.FS) {
	sub, err := fs.Sub(embeddedTemplates, "templates")
	if err != nil {
		panic(err)
	}
	return p.Name(), sub
}

// RegisterControllers registers Tenancy.Tenancy on factory.
func (p *Plugin) RegisterControllers(factory *controller.Factory) {
	factory.Register("Tenancy.Tenancy", func() controller.Controller {
		return &TenancyController{plugin: p}
	})
}

// Routes connects workspace management, member RBAC, and invitation routes.
func (p *Plugin) Routes(routes *routing.RouteBuilder) {
	b := routes.Scope("/", map[string]string{
		"plugin":     p.Name(),
		"controller": "Tenancy",
	}, func(tr *routing.RouteBuilder) {
		tr.Connect("/workspaces", map[string]string{"action": "workspaces"}, routing.RouteOptions{
			Name:    "tenancy.workspaces",
			Methods: []string{"GET", "POST"},
		})
		tr.Connect("/w/{slug}", map[string]string{"action": "show"}, routing.RouteOptions{
			Name:    "tenancy.show",
			Methods: []string{"GET"},
		})
		tr.Connect("/w/{slug}/members", map[string]string{"action": "members"}, routing.RouteOptions{
			Name:    "tenancy.members",
			Methods: []string{"GET"},
		})
		tr.Connect("/w/{slug}/invites", map[string]string{"action": "invite"}, routing.RouteOptions{
			Name:    "tenancy.invite",
			Methods: []string{"POST"},
		})
		tr.Connect("/w/{slug}/invites/{inviteID}/revoke", map[string]string{"action": "revokeInvite"}, routing.RouteOptions{
			Name:    "tenancy.invite_revoke",
			Methods: []string{"POST"},
		})
		tr.Connect("/invites/accept", map[string]string{"action": "acceptInvite"}, routing.RouteOptions{
			Name:    "tenancy.accept_invite",
			Methods: []string{"GET", "POST"},
		})
		tr.Connect("/w/{slug}/members/{memberID}/role", map[string]string{"action": "updateRole"}, routing.RouteOptions{
			Name:    "tenancy.member_role",
			Methods: []string{"POST"},
		})
		tr.Connect("/w/{slug}/members/{memberID}/remove", map[string]string{"action": "removeMember"}, routing.RouteOptions{
			Name:    "tenancy.member_remove",
			Methods: []string{"POST"},
		})
	})
	_ = b
}

// Middleware attaches tenant slug resolution and fail-closed membership validation
// for all /w/{slug}/... requests after authentication middleware runs.
func (p *Plugin) Middleware(queue *cakehttp.MiddlewareQueue) *cakehttp.MiddlewareQueue {
	tenantMW := p.TenantMiddleware()
	return queue.Add(cakehttp.MiddlewareFunc(func(req *cakehttp.ServerRequest, next cakehttp.Handler) (*cakehttp.Response, error) {
		if req == nil || !isTenantScopedRequest(req) {
			return next.Handle(req)
		}
		if _, _, ok := CurrentFromRequest(req); ok {
			return handleWithScopedJSONSink(req, next)
		}
		return tenantMW.Process(req, next)
	}))
}

// TenantMiddleware returns a middleware that authenticates the caller, resolves
// the :slug parameter into a Workspace, verifies active Membership, and fails
// closed with 404 Not Found if the workspace does not exist or the user is not
// a member (preventing workspace slug enumeration).
func (p *Plugin) TenantMiddleware() cakehttp.Middleware {
	return cakehttp.MiddlewareFunc(func(req *cakehttp.ServerRequest, next cakehttp.Handler) (*cakehttp.Response, error) {
		if req == nil {
			return nil, notFoundError("Workspace not found.", ErrWorkspaceNotFound)
		}
		uid, ok := p.currentUserID(req.Context(), req)
		if !ok {
			return nil, authentication.ErrUnauthenticated
		}
		slug := extractWorkspaceSlug(req)
		if slug == "" || ValidateSlug(slug) != nil {
			return nil, notFoundError("Workspace not found.", ErrWorkspaceNotFound)
		}

		ws, err := p.store.FindWorkspaceBySlug(req.Context(), slug)
		if err != nil {
			return nil, err
		}
		if ws == nil {
			return nil, notFoundError("Workspace not found.", ErrWorkspaceNotFound)
		}

		mem, err := p.store.FindMembership(req.Context(), ws.ID, uid)
		if err != nil {
			return nil, err
		}
		if mem == nil {
			return nil, notFoundError("Workspace not found.", ErrWorkspaceNotFound)
		}

		req = WithTenantRequest(req, ws, mem)
		return handleWithScopedJSONSink(req, next)
	})
}

func handleWithScopedJSONSink(req *cakehttp.ServerRequest, next cakehttp.Handler) (*cakehttp.Response, error) {
	sink := &scopedNotFoundSink{}
	req = req.WithAttribute(scopedNotFoundSinkAttr, sink)
	resp, err := next.Handle(req)
	if err != nil && sink.message != "" && cakehttp.ErrorStatus(err) == http.StatusNotFound {
		payload, marshalErr := json.Marshal(map[string]any{"error": sink.message})
		if marshalErr != nil {
			return nil, marshalErr
		}
		jsonResp := cakehttp.NewResponse().SetStatus(http.StatusNotFound)
		jsonResp.Header().Set("Content-Type", "application/json; charset=UTF-8")
		jsonResp.SetBody(string(payload))
		return jsonResp, nil
	}
	return resp, err
}

// RegisterJobs records the jobs queue reference and ensures GoCake's async mail
// delivery handler is registered on reg when not already present.
func (p *Plugin) RegisterJobs(q *jobs.Queue, reg *jobs.Registry, _ *jobs.Scheduler) error {
	if p.cfg.UseJobs == nil || *p.cfg.UseJobs {
		p.jobsEnabled.Store(true)
		if q != nil {
			p.mu.Lock()
			p.jobQueue = q
			p.mu.Unlock()
		}
	}
	if reg != nil && !reg.Has(mailer.SendJobKind) {
		mailer.RegisterJob(reg, p.resolveTransport())
	}
	return nil
}

// Store returns the backing transactional workspace/membership/invite Store.
func (p *Plugin) Store() *Store { return p.store }

// Workspaces returns the typed *orm.Table[Workspace].
func (p *Plugin) Workspaces() *orm.Table[Workspace] { return p.store.Workspaces() }

// Memberships returns the typed *orm.Table[Membership].
func (p *Plugin) Memberships() *orm.Table[Membership] { return p.store.Memberships() }

// WorkspaceInvites returns the typed *orm.Table[WorkspaceInvite].
func (p *Plugin) WorkspaceInvites() *orm.Table[WorkspaceInvite] { return p.store.WorkspaceInvites() }

// IsMember reports whether userID has an active membership in wsID.
func (p *Plugin) IsMember(ctx context.Context, wsID, userID string) (bool, error) {
	mem, err := p.store.FindMembership(ctx, wsID, userID)
	if err != nil {
		return false, err
	}
	return mem != nil, nil
}

// WorkspaceRole returns userID's role in wsID, or ErrMembershipNotFound if not a member.
func (p *Plugin) WorkspaceRole(ctx context.Context, wsID, userID string) (string, error) {
	mem, err := p.store.FindMembership(ctx, wsID, userID)
	if err != nil {
		return "", err
	}
	if mem == nil {
		return "", ErrMembershipNotFound
	}
	return mem.Role, nil
}

// SetUsers updates the injected UserDirectory port.
func (p *Plugin) SetUsers(users UserDirectory) {
	p.mu.Lock()
	p.users = users
	p.mu.Unlock()
	p.store.SetUsers(users)
}

// SetAudit updates the optional Audit callback.
func (p *Plugin) SetAudit(fn AuditFunc) {
	p.mu.Lock()
	p.audit = fn
	p.mu.Unlock()
}

// SetSeatLimit updates the optional SeatLimit hook (useful when billing wires limits).
func (p *Plugin) SetSeatLimit(fn SeatLimitFunc) {
	p.mu.Lock()
	p.seatLimit = fn
	p.mu.Unlock()
	p.store.SetSeatLimit(fn)
}

// SetTransport updates the mailer transport used for synchronous invite fallback.
func (p *Plugin) SetTransport(tr mailer.Transport) {
	p.mu.Lock()
	p.transport = tr
	p.mu.Unlock()
}

func (p *Plugin) currentUserID(ctx context.Context, req *cakehttp.ServerRequest) (string, bool) {
	return resolveUserIDFromRequest(ctx, p.cfg, req)
}

func (p *Plugin) userDirectory() UserDirectory {
	p.mu.RLock()
	u := p.users
	p.mu.RUnlock()
	return u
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
		return nil, fmt.Errorf("tenancy: datasource %q is not a *database.Connection", p.cfg.ConnectionName)
	}
	return conn, nil
}

func (p *Plugin) resolveBaseURL(req *cakehttp.ServerRequest) string {
	if b := strings.TrimSpace(p.cfg.BaseURL); b != "" {
		return strings.TrimRight(b, "/")
	}
	if b := strings.TrimSpace(routing.FullBaseURL()); b != "" {
		return strings.TrimRight(b, "/")
	}
	if b, ok := core.AppConfig().Read("App.fullBaseUrl").(string); ok && strings.TrimSpace(b) != "" {
		return strings.TrimRight(strings.TrimSpace(b), "/")
	}
	if req != nil && req.HTTPRequest() != nil && req.HTTPRequest().Host != "" {
		scheme := "http"
		if req.HTTPRequest().TLS != nil {
			scheme = "https"
		}
		return scheme + "://" + req.HTTPRequest().Host
	}
	return ""
}

func (p *Plugin) inviteAcceptURL(req *cakehttp.ServerRequest, rawToken string) string {
	rel := "/invites/accept?token=" + url.QueryEscape(rawToken)
	if base := p.resolveBaseURL(req); base != "" {
		return base + rel
	}
	return rel
}

func (p *Plugin) createInviteAndDispatch(
	ctx context.Context,
	req *cakehttp.ServerRequest,
	ws *Workspace,
	inviterID, email, role string,
) (string, *WorkspaceInvite, error) {
	return p.store.CreateInviteWithTxHook(ctx, ws.ID, inviterID, email, role, p.cfg.InviteTTL, func(txCtx context.Context, rawToken string, inv *WorkspaceInvite) error {
		msg, err := p.buildInviteMessage(req, ws, inv, rawToken)
		if err != nil {
			return err
		}
		if q := p.resolveJobQueue(); q != nil {
			_, err = mailer.DeliverLater(txCtx, q, msg)
			return err
		}
		if tr := p.resolveTransport(); tr != nil {
			_, err = tr.Send(txCtx, msg)
			return err
		}
		if p.cfg.UseJobs == nil || *p.cfg.UseJobs {
			conn, cErr := p.conn()
			if cErr != nil {
				return cErr
			}
			_, err = mailer.DeliverLater(txCtx, jobs.NewQueue(conn), msg)
			return err
		}
		return ErrMissingMailer
	})
}

func (p *Plugin) buildInviteMessage(req *cakehttp.ServerRequest, ws *Workspace, inv *WorkspaceInvite, rawToken string) (*mailer.Message, error) {
	msg, err := mailer.NewMessage()
	if err != nil {
		return nil, err
	}
	if p.cfg.FromEmail != "" {
		if p.cfg.FromName != "" {
			if _, err := msg.SetFrom(p.cfg.FromEmail, p.cfg.FromName); err != nil {
				return nil, err
			}
		} else if _, err := msg.SetFrom(p.cfg.FromEmail); err != nil {
			return nil, err
		}
	}
	if _, err := msg.SetTo(inv.Email); err != nil {
		return nil, err
	}
	acceptURL := p.inviteAcceptURL(req, rawToken)
	msg.SetSubject("You're invited to join " + ws.Name)
	if _, err := msg.SetEmailFormat(mailer.MessageBoth); err != nil {
		return nil, err
	}
	textBody := fmt.Sprintf(
		"You have been invited to join %s as a %s.\n\nOpen the link below to confirm and accept your invitation:\n%s\n\nIf you did not expect this invitation, you can ignore this message.",
		ws.Name,
		inv.Role,
		acceptURL,
	)
	htmlBody := fmt.Sprintf(
		`<p>You have been invited to join <strong>%s</strong> as a <strong>%s</strong>.</p><p><a href="%s">Review &amp; accept invitation</a></p><p>If you did not expect this invitation, you can ignore this message.</p>`,
		html.EscapeString(ws.Name),
		html.EscapeString(inv.Role),
		html.EscapeString(acceptURL),
	)
	if _, err := msg.SetBody(map[string]string{
		mailer.MessageText: textBody,
		mailer.MessageHTML: htmlBody,
	}); err != nil {
		return nil, err
	}
	return msg, nil
}

func (p *Plugin) emitAudit(ctx context.Context, wsID, actorID, verb, object string, meta map[string]any) {
	p.mu.RLock()
	fn := p.audit
	p.mu.RUnlock()
	if fn == nil {
		return
	}
	if err := fn(ctx, wsID, actorID, verb, object, meta); err != nil && !errors.Is(err, context.Canceled) {
		p.logger.ErrorContext(ctx, "tenancy: audit callback failed", "verb", verb, "error", err)
	}
}

func isTenantScopedRequest(req *cakehttp.ServerRequest) bool {
	path := req.Path()
	if path == "/w" || strings.HasPrefix(path, "/w/") {
		return true
	}
	if params, ok := routing.RequestParams(req); ok && params != nil {
		if slug := strings.TrimSpace(params.Named["slug"]); slug != "" && strings.HasPrefix(params.MatchedRoute, "/w/") {
			return true
		}
	}
	return false
}

func extractWorkspaceSlug(req *cakehttp.ServerRequest) string {
	if params, ok := routing.RequestParams(req); ok && params != nil {
		if raw := strings.TrimSpace(params.Named["slug"]); raw != "" {
			return NormalizeSlug(raw)
		}
	}
	path := req.Path()
	if !strings.HasPrefix(path, "/w/") {
		return ""
	}
	rest := strings.TrimPrefix(path, "/w/")
	seg, _, _ := strings.Cut(rest, "/")
	if decoded, err := url.PathUnescape(seg); err == nil {
		seg = decoded
	}
	return NormalizeSlug(seg)
}

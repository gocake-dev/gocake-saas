package admin

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/console"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/core"
	"github.com/gocake-dev/gocake/database"
	"github.com/gocake-dev/gocake/datasource"
	"github.com/gocake-dev/gocake/routing"
	"github.com/gocake-dev/gocake/utility"
)

//go:embed templates
var embeddedTemplates embed.FS

var validSlugRe = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

// Plugin implements GoCake SaaS's pure super-admin shell, prefix authorization
// gate, mounted scaffold registry, gocake_jobs queue inspector, CLI provisioning
// commands, and audited user impersonation.
type Plugin struct {
	*core.BasePlugin

	cfg    Config
	logger *slog.Logger

	mu                 sync.RWMutex
	resources          []mountedResource
	resourceSlugs      map[string]bool
	factory            *controller.Factory
	routeBuilder       *routing.RouteBuilder
	registeredCtrlSlug map[string]bool
	connectedRouteSlug map[string]bool
}

var (
	_ core.Plugin               = (*Plugin)(nil)
	_ routing.RoutesPlugin      = (*Plugin)(nil)
	_ cakehttp.MiddlewarePlugin = (*Plugin)(nil)
	_ console.ConsolePlugin     = (*Plugin)(nil)
)

// New constructs an admin Plugin with optional Config.
func New(configs ...Config) *Plugin {
	var cfg Config
	if len(configs) > 0 {
		cfg = configs[0]
	}
	if strings.TrimSpace(cfg.ConnectionName) == "" {
		cfg.ConnectionName = "default"
	}
	if strings.TrimSpace(cfg.JobsTable) == "" {
		cfg.JobsTable = DefaultJobsTable
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Plugin{
		BasePlugin: core.NewBasePlugin(core.PluginOptions{
			Name: PluginName,
		}),
		cfg:                cfg,
		logger:             logger,
		resourceSlugs:      map[string]bool{},
		registeredCtrlSlug: map[string]bool{},
		connectedRouteSlug: map[string]bool{},
	}
}

// Templates returns the embedded templates filesystem for the Admin plugin.
func (p *Plugin) Templates() (string, fs.FS) {
	sub, err := fs.Sub(embeddedTemplates, "templates")
	if err != nil {
		panic(err)
	}
	return p.Name(), sub
}

// Mount registers a cross-tenant admin scaffold resource at /admin/<slug> under
// controller name "Admin/<Title>" and adds it to the admin navigation list.
func (p *Plugin) Mount(slug, label string, factory func() controller.Controller) {
	cleanSlug := strings.ToLower(strings.TrimSpace(slug))
	cleanLabel := strings.TrimSpace(label)
	if !validSlugRe.MatchString(cleanSlug) || cleanSlug == "jobs" || cleanSlug == "impersonate" || cleanSlug == "stop-impersonating" {
		panic(fmt.Sprintf("%v: %q", ErrInvalidSlug, slug))
	}
	if cleanLabel == "" {
		panic("admin: Mount requires a non-empty label")
	}
	if factory == nil {
		panic("admin: Mount requires a non-nil controller factory")
	}

	title := utility.Camelize(strings.ReplaceAll(cleanSlug, "-", "_"), "_")
	if title == "" {
		panic(fmt.Sprintf("%v: %q", ErrInvalidSlug, slug))
	}
	res := Resource{
		Slug:           cleanSlug,
		Label:          cleanLabel,
		ControllerName: "Admin/" + title,
		BaseURL:        "/admin/" + cleanSlug,
	}

	p.mu.Lock()
	if p.resourceSlugs[cleanSlug] {
		p.mu.Unlock()
		panic(fmt.Sprintf("admin: resource slug %q mounted twice", cleanSlug))
	}
	entry := mountedResource{
		resource:        res,
		controllerTitle: title,
		factory:         factory,
	}
	p.resourceSlugs[cleanSlug] = true
	p.resources = append(p.resources, entry)
	ctrlFactory := p.factory
	routeBuilder := p.routeBuilder
	p.mu.Unlock()

	if ctrlFactory != nil {
		p.registerResourceController(ctrlFactory, entry)
	}
	if routeBuilder != nil {
		p.connectResourceRoutes(routeBuilder, entry)
	}
}

// Resources returns a snapshot of all mounted admin scaffold resources in
// registration order.
func (p *Plugin) Resources() []Resource {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]Resource, 0, len(p.resources))
	for _, r := range p.resources {
		out = append(out, r.resource)
	}
	return out
}

// RegisterControllers registers Admin.Admin and any mounted Admin/<Resource>
// scaffold controllers on factory.
func (p *Plugin) RegisterControllers(factory *controller.Factory) {
	if factory == nil {
		return
	}
	p.mu.Lock()
	p.factory = factory
	resources := slices.Clone(p.resources)
	p.mu.Unlock()

	factory.Register("Admin.Admin", func() controller.Controller {
		return &AdminController{plugin: p}
	})
	for _, res := range resources {
		p.registerResourceController(factory, res)
	}
}

func (p *Plugin) registerResourceController(factory *controller.Factory, res mountedResource) {
	p.mu.Lock()
	if p.registeredCtrlSlug[res.resource.Slug] {
		p.mu.Unlock()
		return
	}
	p.registeredCtrlSlug[res.resource.Slug] = true
	p.mu.Unlock()

	factory.Register(res.resource.ControllerName, res.factory)
}

// Routes connects /admin overview, /admin/jobs inspector & retry, impersonation
// endpoints, and CRUD routes for all mounted scaffold resources.
func (p *Plugin) Routes(routes *routing.RouteBuilder) {
	if routes == nil {
		return
	}
	p.mu.Lock()
	p.routeBuilder = routes
	resources := slices.Clone(p.resources)
	p.mu.Unlock()

	routes.Scope("/", map[string]string{
		"plugin":     p.Name(),
		"controller": "Admin",
	}, func(ar *routing.RouteBuilder) {
		ar.Connect("/admin", map[string]string{"action": "index"}, routing.RouteOptions{
			Name:    "admin.index",
			Methods: []string{"GET"},
		})
		ar.Connect("/admin/jobs", map[string]string{"action": "jobs"}, routing.RouteOptions{
			Name:    "admin.jobs",
			Methods: []string{"GET"},
		})
		ar.Connect("/admin/jobs/{id}/retry", map[string]string{"action": "retryJob"}, routing.RouteOptions{
			Name:     "admin.jobs_retry",
			Methods:  []string{"POST"},
			Patterns: map[string]string{"id": `[0-9]+`},
			Pass:     []string{"id"},
		})
		ar.Connect("/admin/impersonate", map[string]string{"action": "impersonate"}, routing.RouteOptions{
			Name:    "admin.impersonate",
			Methods: []string{"POST"},
		})
		ar.Connect("/admin/stop-impersonating", map[string]string{"action": "stopImpersonating"}, routing.RouteOptions{
			Name:    "admin.stop_impersonating",
			Methods: []string{"POST"},
		})
	})

	for _, res := range resources {
		p.connectResourceRoutes(routes, res)
	}
}

func (p *Plugin) connectResourceRoutes(routes *routing.RouteBuilder, res mountedResource) {
	p.mu.Lock()
	if p.connectedRouteSlug[res.resource.Slug] {
		p.mu.Unlock()
		return
	}
	p.connectedRouteSlug[res.resource.Slug] = true
	p.mu.Unlock()

	routes.Prefix("Admin", nil, func(sr *routing.RouteBuilder) {
		slug := res.resource.Slug
		ctrl := res.controllerTitle
		defaults := map[string]string{
			"plugin":     "",
			"controller": ctrl,
		}
		idOpts := routing.RouteOptions{
			Patterns: map[string]string{"id": `[A-Za-z0-9_-]+`},
			Pass:     []string{"id"},
		}
		sr.Scope("/"+slug, defaults, func(rr *routing.RouteBuilder) {
			rr.Connect("/", map[string]string{"action": "index"}, routing.RouteOptions{
				Name:    "admin." + slug + ".index",
				Methods: []string{"GET"},
			})
			rr.Connect("/view/{id}", map[string]string{"action": "view"}, routing.RouteOptions{
				Name:     "admin." + slug + ".view",
				Methods:  []string{"GET"},
				Patterns: idOpts.Patterns,
				Pass:     idOpts.Pass,
			})
			rr.Connect("/add", map[string]string{"action": "add"}, routing.RouteOptions{
				Name:    "admin." + slug + ".add",
				Methods: []string{"GET", "POST"},
			})
			rr.Connect("/edit/{id}", map[string]string{"action": "edit"}, routing.RouteOptions{
				Name:     "admin." + slug + ".edit",
				Methods:  []string{"GET", "POST", "PUT", "PATCH"},
				Patterns: idOpts.Patterns,
				Pass:     idOpts.Pass,
			})
			rr.Connect("/delete/{id}", map[string]string{"action": "delete"}, routing.RouteOptions{
				Name:     "admin." + slug + ".delete",
				Patterns: idOpts.Patterns,
				Pass:     idOpts.Pass,
			})
		})
	})
}

// Console registers CLI-only super-admin provisioning commands.
func (p *Plugin) Console(commands *console.CommandCollection) *console.CommandCollection {
	if commands == nil {
		return nil
	}
	commands.Add("admin grant-super-admin", &superAdminCommand{plugin: p, grant: true})
	commands.Add("admin revoke-super-admin", &superAdminCommand{plugin: p, grant: false})
	return commands
}

// Middleware attaches the fail-closed super-admin prefix gate, all-paths
// impersonator verification, and no-store cache policy for /admin and /admin/*.
func (p *Plugin) Middleware(queue *cakehttp.MiddlewareQueue) *cakehttp.MiddlewareQueue {
	return queue.Add(p.PrefixMiddleware())
}

// PrefixMiddleware verifies on every request that any active impersonator
// still holds verified super-admin privileges (destroying the session and
// rejecting/redirecting immediately if revoked) and enforces super-admin access
// on /admin and /admin/* (including encoded, double-slash, and traversal paths).
func (p *Plugin) PrefixMiddleware() cakehttp.Middleware {
	return cakehttp.MiddlewareFunc(func(req *cakehttp.ServerRequest, next cakehttp.Handler) (*cakehttp.Response, error) {
		if req == nil {
			return next.Handle(req)
		}

		ctx := req.Context()
		// Check on EVERY incoming request (not just /admin/*) so an ex-admin
		// whose super-admin role was revoked cannot remain logged in as the
		// impersonated user on /dashboard, /w/{slug}, or any other route.
		impID, impersonating := p.impersonatorID(req)
		if impersonating {
			isSuper, err := p.checkSuperAdmin(ctx, impID)
			if err != nil || !isSuper {
				p.destroyImpersonatedSession(req)
				return nil, revokedImpersonationError(req)
			}
			req = WithImpersonatorRequest(req, impID)
			ctx = WithImpersonatorID(ctx, impID)
		}

		if !isAdminRequest(req) {
			if impersonating && isWorkspaceWriteBlockedDuringImpersonation(req) {
				return nil, forbiddenError("Workspace and billing changes are disabled while impersonating another user.", ErrForbidden)
			}
			return next.Handle(req)
		}

		uid, authenticated := p.currentUserID(ctx, req)
		if !authenticated {
			return nil, unauthenticatedError()
		}

		// While impersonating, only POST /admin/stop-impersonating is allowed (and
		// the impersonator's super-admin status was already verified above).
		if impersonating {
			if !isStopImpersonatingRequest(req) {
				return nil, forbiddenError("Stop impersonating before accessing admin.", ErrForbidden)
			}
			resp, nextErr := next.Handle(req)
			if resp != nil {
				resp.Header().Set("Cache-Control", "no-store")
			}
			return resp, wrapNoStoreError(nextErr)
		}

		isSuper, err := p.checkSuperAdmin(ctx, uid)
		if err != nil || !isSuper {
			return nil, forbiddenError("Super-admin privileges are required.", ErrForbidden)
		}

		resp, nextErr := next.Handle(req)
		if resp != nil {
			resp.Header().Set("Cache-Control", "no-store")
		}
		return resp, wrapNoStoreError(nextErr)
	})
}

// RequireSuperAdmin is a fail-closed authorization callback intended to be
// wired into every mounted *scaffold.Scaffold[E] admin controller.
func (p *Plugin) RequireSuperAdmin(ctx context.Context) error {
	uid, ok := p.userIDFromCtx(ctx)
	if !ok {
		return unauthenticatedError()
	}
	isSuper, err := p.checkSuperAdmin(ctx, uid)
	if err != nil || !isSuper {
		return forbiddenError("Super-admin privileges are required.", ErrForbidden)
	}
	return nil
}

func (p *Plugin) userIDFromCtx(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	if p.cfg.CurrentUserID != nil {
		if uid, ok := p.cfg.CurrentUserID(ctx); ok {
			return normalizeUserID(uid)
		}
	}
	return userIDFromContext(ctx)
}

func (p *Plugin) currentUserID(ctx context.Context, req *cakehttp.ServerRequest) (string, bool) {
	if req != nil && p.cfg.CurrentUserIDFromRequest != nil {
		if uid, ok := p.cfg.CurrentUserIDFromRequest(req); ok {
			return normalizeUserID(uid)
		}
	}
	return p.userIDFromCtx(ctx)
}

func (p *Plugin) impersonatorID(req *cakehttp.ServerRequest) (string, bool) {
	if req == nil || p.cfg.ImpersonatorID == nil {
		return "", false
	}
	id, ok := p.cfg.ImpersonatorID(req)
	if !ok {
		return "", false
	}
	return normalizeUserID(id)
}

func (p *Plugin) checkSuperAdmin(ctx context.Context, userID string) (bool, error) {
	uid := strings.TrimSpace(userID)
	if uid == "" || p.cfg.IsSuperAdmin == nil {
		return false, ErrForbidden
	}
	isSuper, err := p.cfg.IsSuperAdmin(ctx, uid)
	if err != nil || !isSuper {
		return false, err
	}
	return true, nil
}

func (p *Plugin) destroyImpersonatedSession(req *cakehttp.ServerRequest) {
	if req == nil {
		return
	}
	if p.cfg.DestroySession != nil {
		if err := p.cfg.DestroySession(req); err != nil {
			p.logger.ErrorContext(req.Context(), "admin: destroy impersonated session failed", "error", err)
		}
		return
	}
	if sess := req.Session(); sess != nil {
		_ = sess.Start()
		sess.Delete("Auth")
		sess.Delete("AuthImpersonate")
		sess.SetIdentified(false)
		sess.Destroy()
	}
}

func revokedImpersonationError(req *cakehttp.ServerRequest) error {
	if wantsJSONOrAPI(req) {
		return forbiddenError("Super-admin privileges are required.", ErrForbidden)
	}
	return &routing.RedirectError{
		Location: routing.URL("/auth/login", true),
		Status:   http.StatusFound,
		Headers:  http.Header{"Cache-Control": {"no-store"}},
	}
}

func wantsJSONOrAPI(req *cakehttp.ServerRequest) bool {
	if req == nil {
		return false
	}
	for _, raw := range requestPathCandidates(req) {
		clean := strings.ToLower(cleanNormalizedPath(raw))
		if clean == "/api" || strings.HasPrefix(clean, "/api/") || strings.HasSuffix(clean, ".json") {
			return true
		}
	}
	if hr := req.HTTPRequest(); hr != nil {
		return cakehttp.WantsJSONError(hr)
	}
	return false
}

func (p *Plugin) now() time.Time {
	if p.cfg.Now != nil {
		return p.cfg.Now().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

func (p *Plugin) conn() (*database.Connection, error) {
	raw, err := datasource.Get(p.cfg.ConnectionName)
	if err != nil {
		return nil, err
	}
	conn, ok := raw.(*database.Connection)
	if !ok || conn == nil {
		return nil, fmt.Errorf("admin: datasource %q is not a *database.Connection", p.cfg.ConnectionName)
	}
	return conn, nil
}

func (p *Plugin) emitAudit(ctx context.Context, actorID, verb, object string, meta map[string]any) {
	if p.cfg.Audit == nil {
		return
	}
	if err := p.cfg.Audit(ctx, "", actorID, verb, object, meta); err != nil && !errors.Is(err, context.Canceled) {
		p.logger.ErrorContext(ctx, "admin: audit callback failed", "verb", verb, "error", err)
	}
}

func isAdminRequest(req *cakehttp.ServerRequest) bool {
	if req == nil {
		return false
	}
	if rp, ok := routing.RequestParams(req); ok && rp != nil {
		if strings.EqualFold(rp.Plugin, PluginName) {
			return true
		}
		prefix := strings.ToLower(strings.TrimSpace(rp.Prefix))
		if prefix == "admin" || strings.HasPrefix(prefix, "admin/") {
			return true
		}
	}
	for _, raw := range requestPathCandidates(req) {
		if matchesNormalizedAdminPath(raw) {
			return true
		}
	}
	return false
}

func isStopImpersonatingRequest(req *cakehttp.ServerRequest) bool {
	if req == nil || !req.IsMethod(http.MethodPost) {
		return false
	}
	for _, raw := range requestPathCandidates(req) {
		clean := cleanNormalizedPath(raw)
		if !strings.EqualFold(clean, "/admin/stop-impersonating") {
			return false
		}
	}
	return len(requestPathCandidates(req)) > 0
}

func requestPathCandidates(req *cakehttp.ServerRequest) []string {
	var candidates []string
	add := func(s string) {
		if s == "" {
			return
		}
		s, _, _ = strings.Cut(s, "?")
		s, _, _ = strings.Cut(s, "#")
		if s != "" && !slices.Contains(candidates, s) {
			candidates = append(candidates, s)
		}
	}
	add(req.Path())
	add(req.RequestTarget())
	if hr := req.HTTPRequest(); hr != nil && hr.URL != nil {
		add(hr.URL.RawPath)
		add(hr.URL.Path)
	}
	return candidates
}

func matchesNormalizedAdminPath(raw string) bool {
	return matchesNormalizedPrefix(raw, "/admin")
}

func matchesNormalizedPrefix(raw, prefix string) bool {
	lowerPrefix := strings.ToLower(prefix)
	cur := raw
	for range 3 {
		normalized := collapseSlashes(strings.ReplaceAll(cur, "\\", "/"))
		if hasPathPrefix(normalized, lowerPrefix) || hasPathPrefix(path.Clean(normalized), lowerPrefix) {
			return true
		}
		next, err := url.PathUnescape(cur)
		if err != nil || next == cur {
			break
		}
		cur = next
	}
	return false
}

func isWorkspaceWriteBlockedDuringImpersonation(req *cakehttp.ServerRequest) bool {
	if req == nil || isSafeHTTPMethod(req) {
		return false
	}
	if rp, ok := routing.RequestParams(req); ok && rp != nil {
		matched := strings.ToLower(strings.TrimSpace(rp.MatchedRoute))
		if matched == "/w" || strings.HasPrefix(matched, "/w/") ||
			matched == "/workspaces" || strings.HasPrefix(matched, "/workspaces/") ||
			matched == "/invites/accept" ||
			strings.EqualFold(rp.Plugin, "Tenancy") {
			return true
		}
	}
	for _, raw := range requestPathCandidates(req) {
		if matchesNormalizedPrefix(raw, "/w") ||
			matchesNormalizedPrefix(raw, "/workspaces") ||
			strings.EqualFold(cleanNormalizedPath(raw), "/invites/accept") {
			return true
		}
	}
	return false
}

func isSafeHTTPMethod(req *cakehttp.ServerRequest) bool {
	if req == nil {
		return true
	}
	isSafe := func(m string) bool {
		switch strings.ToUpper(strings.TrimSpace(m)) {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			return true
		default:
			return false
		}
	}
	if !isSafe(req.Method()) {
		return false
	}
	if orig := req.OriginalMethod(); orig != "" && !isSafe(orig) {
		return false
	}
	return true
}

func hasPathPrefix(p, lowerPrefix string) bool {
	lower := strings.ToLower(p)
	return lower == lowerPrefix || strings.HasPrefix(lower, lowerPrefix+"/")
}

func cleanNormalizedPath(raw string) string {
	cur := raw
	for range 3 {
		next, err := url.PathUnescape(cur)
		if err != nil || next == cur {
			break
		}
		cur = next
	}
	return path.Clean(collapseSlashes(strings.ReplaceAll(cur, "\\", "/")))
}

func collapseSlashes(s string) string {
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	return s
}

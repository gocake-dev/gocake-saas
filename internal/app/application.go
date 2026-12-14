package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gocake-dev/gocake/authentication"
	"github.com/gocake-dev/gocake/cakeerror"
	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/command"
	"github.com/gocake-dev/gocake/console"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/core"
	"github.com/gocake-dev/gocake/database"
	"github.com/gocake-dev/gocake/datasource"
	"github.com/gocake-dev/gocake/deploy"
	"github.com/gocake-dev/gocake/event"
	"github.com/gocake-dev/gocake/jobs"
	"github.com/gocake-dev/gocake/mailer"
	"github.com/gocake-dev/gocake/migrations"
	"github.com/gocake-dev/gocake/realtime"
	"github.com/gocake-dev/gocake/routing"
	"github.com/gocake-dev/gocake/utility"
	"github.com/gocake-dev/gocake/view"

	"github.com/gocake-dev/gocake-saas/plugins/activity"
	"github.com/gocake-dev/gocake-saas/plugins/admin"
	"github.com/gocake-dev/gocake-saas/plugins/auth"
	"github.com/gocake-dev/gocake-saas/plugins/billing"
	"github.com/gocake-dev/gocake-saas/plugins/tenancy"
	"github.com/gocake-dev/gocake-saas/templates"
	"github.com/gocake-dev/gocake-saas/webroot"

	// Register SQLite, MySQL/MariaDB, and PostgreSQL database drivers.
	_ "github.com/gocake-dev/gocake/database"
)

const (
	defaultAppName               = "GoCake SaaS"
	realtimeEventsMigrationID    = int64(20260103000000)
	defaultTrustedProxyLookups   = "TRUSTED_PROXIES"
	defaultDevEmbeddedWorkerFlag = "EMBEDDED_WORKER"
	defaultAuthRateLimit         = 20
	defaultAuthRateLimitWindow   = time.Minute
)

// Option configures an Application constructed by New.
type Option func(*Application)

// WithAppName sets the display name passed to controllers and templates.
func WithAppName(name string) Option {
	return func(a *Application) {
		if strings.TrimSpace(name) != "" {
			a.appName = name
		}
	}
}

// WithLogger sets the structured logger used by HTTP, health, jobs, and realtime.
func WithLogger(logger *slog.Logger) Option {
	return func(a *Application) {
		if logger != nil {
			a.logger = logger
		}
	}
}

// WithPlugins registers one or more core.Plugin instances during New.
func WithPlugins(plugins ...core.Plugin) Option {
	return func(a *Application) {
		for _, p := range plugins {
			if p != nil {
				a.pendingPlugins = append(a.pendingPlugins, p)
			}
		}
	}
}

// WithCSRFExemptPaths adds exact request paths (such as webhook endpoints)
// exempted from both CSRF and CrossOriginProtection checks.
func WithCSRFExemptPaths(paths ...string) Option {
	return func(a *Application) {
		a.AddCSRFExemptPaths(paths...)
	}
}

// WithTrustedOrigins adds allowed cross-origin origins ("scheme://host[:port]")
// for CrossOriginProtectionMiddleware.
func WithTrustedOrigins(origins ...string) Option {
	return func(a *Application) {
		a.trustedOrigins = append(a.trustedOrigins, origins...)
	}
}

// WithMailerTransport injects an explicit mailer.Transport (such as
// mailer.NewMemoryTransport() in tests), bypassing MAILER_URL resolution.
func WithMailerTransport(tr mailer.Transport) Option {
	return func(a *Application) {
		a.mailerTransport = tr
		a.customMailer = tr != nil
	}
}

// WithDBPollBroker configures realtime.Hub to use realtime.DBPollBroker
// backed by the default SQL connection instead of the single-node MemoryBroker.
func WithDBPollBroker(opts ...realtime.DBPollOption) Option {
	return func(a *Application) {
		a.useDBPoll = true
		a.dbPollOpts = append(a.dbPollOpts, opts...)
	}
}

// WithSecuritySalt injects an explicit security salt without relying on
// SECURITY_SALT or dev fallback salt files.
func WithSecuritySalt(salt string) Option {
	return func(a *Application) {
		if trimmed := strings.TrimSpace(salt); trimmed != "" {
			a.securitySalt = trimmed
			a.customSalt = true
		}
	}
}

// WithOptionalSecuritySalt allows constructing and bootstrapping an Application
// for non-serving CLI commands (such as inspect, routes, dev launcher, or
// migrations) when SECURITY_SALT is unset and DEBUG=false, without creating
// tmp/security-salt.
func WithOptionalSecuritySalt() Option {
	return func(a *Application) {
		a.allowMissingSalt = true
	}
}

// WithSessionHandler configures the HTTP session store used by ServerConfig.
func WithSessionHandler(handler cakehttp.SessionHandler) Option {
	return func(a *Application) {
		if handler != nil {
			a.sessionHandler = handler
		}
	}
}

// WithAuthConfig overrides the default configuration passed to plugins/auth.
func WithAuthConfig(cfg auth.Config) Option {
	return func(a *Application) {
		cp := cfg
		a.authConfig = &cp
	}
}

// WithTenancyConfig overrides the default configuration passed to plugins/tenancy.
func WithTenancyConfig(cfg tenancy.Config) Option {
	return func(a *Application) {
		cp := cfg
		a.tenancyConfig = &cp
	}
}

// WithActivityConfig overrides the default configuration passed to plugins/activity.
func WithActivityConfig(cfg activity.Config) Option {
	return func(a *Application) {
		cp := cfg
		a.activityConfig = &cp
	}
}

// WithBillingConfig overrides the default configuration passed to plugins/billing.
func WithBillingConfig(cfg billing.Config) Option {
	return func(a *Application) {
		cp := cfg
		a.billingConfig = &cp
	}
}

// WithAdminConfig overrides the default configuration passed to plugins/admin.
func WithAdminConfig(cfg admin.Config) Option {
	return func(a *Application) {
		cp := cfg
		a.adminConfig = &cp
	}
}

// WithAllowDevBillingInProd permits booting with DevBillingProvider when
// DEBUG=false (for tests and non-serving CLI inspection/migration commands).
func WithAllowDevBillingInProd() Option {
	return func(a *Application) {
		a.allowDevBillingInProd = true
	}
}

// WithDeployCheckMode configures Bootstrap and Console for `cake deploy check`
// so invalid/unset production environment variables are reported in the
// structured CheckReport rather than aborting Bootstrap prematurely.
func WithDeployCheckMode() Option {
	return func(a *Application) {
		a.deployCheckMode = true
	}
}

// WithRawBodyPaths registers exact request paths that bypass BodyParserMiddleware
// so raw request bytes remain intact for cryptographic webhook signature verification.
func WithRawBodyPaths(paths ...string) Option {
	return func(a *Application) {
		a.AddRawBodyPaths(paths...)
	}
}

// WithAuthRateLimit configures the per-IP/route rate limiter on authentication
// POST endpoints (login, register, forgot-password, reset-password,
// resend-verification). Passing limit < 0 disables auth rate limiting; zero
// values use defaults (20 requests per minute).
func WithAuthRateLimit(limit int, window time.Duration) Option {
	return func(a *Application) {
		if limit < 0 {
			a.authRateLimitDisabled = true
			return
		}
		if limit > 0 {
			a.authRateLimit = limit
		}
		if window > 0 {
			a.authRateWindow = window
		}
	}
}

// Application is the GoCake SaaS HTTP & console application shell.
type Application struct {
	*cakehttp.BaseApplication

	appName          string
	debug            bool
	logger           *slog.Logger
	routes           *routing.RouteCollection
	controllers      *controller.Factory
	templates        *view.Templates
	migrations       *migrations.Source
	transportFactory *mailer.TransportFactoryStore
	mailerTransport  mailer.Transport
	customMailer     bool
	mailerConfigErr  error

	securitySalt          string
	customSalt            bool
	allowMissingSalt      bool
	fullBaseURL           string
	configuredDB          bool
	sessionHandler        cakehttp.SessionHandler
	authConfig            *auth.Config
	authPlugin            *auth.Plugin
	tenancyConfig         *tenancy.Config
	tenancyPlugin         *tenancy.Plugin
	activityConfig        *activity.Config
	activityPlugin        *activity.Plugin
	billingConfig         *billing.Config
	billingPlugin         *billing.Plugin
	adminConfig           *admin.Config
	adminPlugin           *admin.Plugin
	allowDevBillingInProd bool
	deployCheckMode       bool

	jobRegistry  *jobs.Registry
	jobConn      *database.Connection
	jobQueue     *jobs.Queue
	jobWorker    *jobs.Worker
	jobScheduler *jobs.Scheduler

	hub        *realtime.Hub
	useDBPoll  bool
	dbPollOpts []realtime.DBPollOption

	csrfExemptPaths       map[string]bool
	rawBodyPaths          map[string]bool
	trustedOrigins        []string
	crossOriginMW         *cakehttp.CrossOriginProtectionMiddleware
	authRateLimitDisabled bool
	authRateLimit         int
	authRateWindow        time.Duration
	authRateLimitMW       *cakehttp.RateLimitMiddleware

	pendingPlugins   []core.Plugin
	wiredBootstrap   map[string]bool
	wiredEvents      map[string]bool
	wiredMigrations  map[string]bool
	wiredTemplates   map[string]bool
	wiredControllers map[string]bool
	wiredRoutes      map[string]bool
	wiredJobs        map[string]bool
	wiredRealtime    map[string]bool
}

var (
	_ cakehttp.Application            = (*Application)(nil)
	_ cakehttp.BootstrapApplication   = (*Application)(nil)
	_ console.Application             = (*Application)(nil)
	_ console.RouteCollectionProvider = (*Application)(nil)
	_ controller.FactoryProvider      = (*Application)(nil)

	_ core.Plugin               = (*auth.Plugin)(nil)
	_ MigrationsPlugin          = (*auth.Plugin)(nil)
	_ TemplatesPlugin           = (*auth.Plugin)(nil)
	_ ControllersPlugin         = (*auth.Plugin)(nil)
	_ JobsPlugin                = (*auth.Plugin)(nil)
	_ routing.RoutesPlugin      = (*auth.Plugin)(nil)
	_ cakehttp.MiddlewarePlugin = (*auth.Plugin)(nil)

	_ core.Plugin               = (*tenancy.Plugin)(nil)
	_ MigrationsPlugin          = (*tenancy.Plugin)(nil)
	_ TemplatesPlugin           = (*tenancy.Plugin)(nil)
	_ ControllersPlugin         = (*tenancy.Plugin)(nil)
	_ JobsPlugin                = (*tenancy.Plugin)(nil)
	_ routing.RoutesPlugin      = (*tenancy.Plugin)(nil)
	_ cakehttp.MiddlewarePlugin = (*tenancy.Plugin)(nil)
	_ tenancy.UserDirectory     = (*auth.Plugin)(nil)

	_ core.Plugin          = (*activity.Plugin)(nil)
	_ MigrationsPlugin     = (*activity.Plugin)(nil)
	_ TemplatesPlugin      = (*activity.Plugin)(nil)
	_ ControllersPlugin    = (*activity.Plugin)(nil)
	_ JobsPlugin           = (*activity.Plugin)(nil)
	_ RealtimePlugin       = (*activity.Plugin)(nil)
	_ routing.RoutesPlugin = (*activity.Plugin)(nil)
	_ activity.Audit       = (*activity.Plugin)(nil)

	_ core.Plugin          = (*billing.Plugin)(nil)
	_ MigrationsPlugin     = (*billing.Plugin)(nil)
	_ TemplatesPlugin      = (*billing.Plugin)(nil)
	_ ControllersPlugin    = (*billing.Plugin)(nil)
	_ JobsPlugin           = (*billing.Plugin)(nil)
	_ routing.RoutesPlugin = (*billing.Plugin)(nil)

	_ core.Plugin               = (*admin.Plugin)(nil)
	_ TemplatesPlugin           = (*admin.Plugin)(nil)
	_ ControllersPlugin         = (*admin.Plugin)(nil)
	_ console.ConsolePlugin     = (*admin.Plugin)(nil)
	_ routing.RoutesPlugin      = (*admin.Plugin)(nil)
	_ cakehttp.MiddlewarePlugin = (*admin.Plugin)(nil)
)

// New constructs an Application with embedded assets, embedded templates,
// default Home routing, framework migrations, job registry, and optional plugins.
func New(opts ...Option) (*Application, error) {
	return NewWithContext(context.Background(), opts...)
}

// NewWithContext constructs an Application like New while propagating ctx
// through production configuration checks.
func NewWithContext(ctx context.Context, opts ...Option) (*Application, error) {
	view.RegisterViewClass("App", appHTMLView{})
	registerSaasTemplateSet()

	debug := parseEnvBool(os.Getenv("DEBUG"))
	routes := routing.NewRouteCollection()
	tmpl := view.NewTemplates(templates.FS, debug).UseTemplateSet(saasTemplateSetName)
	tmpl.AddHelper("identity", func(v *view.View) any {
		return authentication.NewIdentityHelper(v, authentication.IdentityHelperConfig{})
	})
	controllers := controller.NewFactory().SetTemplates(tmpl)

	app := &Application{
		BaseApplication:  cakehttp.NewBaseApplication("", nil, impersonatorAwareHandler{controllers: controllers}),
		appName:          defaultAppName,
		debug:            debug,
		logger:           slog.Default(),
		routes:           routes,
		controllers:      controllers,
		templates:        tmpl,
		migrations:       migrations.NewSource(),
		transportFactory: mailer.NewTransportFactoryStore(),
		jobRegistry:      jobs.NewRegistry(),
		csrfExemptPaths:  map[string]bool{},
		rawBodyPaths:     map[string]bool{},
		wiredBootstrap:   map[string]bool{},
		wiredEvents:      map[string]bool{},
		wiredMigrations:  map[string]bool{},
		wiredTemplates:   map[string]bool{},
		wiredControllers: map[string]bool{},
		wiredRoutes:      map[string]bool{},
		wiredJobs:        map[string]bool{},
		wiredRealtime:    map[string]bool{},
	}
	tmpl.AddHelper("appNav", func(v *view.View) any {
		return app.newNavHelper(v)
	})

	for _, opt := range opts {
		if opt != nil {
			opt(app)
		}
	}

	if !app.allowMissingSalt {
		if err := app.ensureSecuritySaltConfigured(ctx); err != nil {
			return nil, err
		}
	}

	crossOrigin, err := app.buildCrossOriginMiddleware()
	if err != nil {
		return nil, err
	}
	app.crossOriginMW = crossOrigin

	authRL, err := app.buildAuthRateLimitMiddleware()
	if err != nil {
		return nil, err
	}
	app.authRateLimitMW = authRL

	controllers.Register("Home", func() controller.Controller {
		return &HomeController{AppName: app.appName}
	})

	app.connectBaseRoutes()
	app.registerFrameworkMigrations()

	if err := app.mountDefaultAuthPlugin(); err != nil {
		return nil, err
	}
	if err := app.mountDefaultTenancyPlugin(); err != nil {
		return nil, err
	}
	if err := app.mountDefaultActivityPlugin(); err != nil {
		return nil, err
	}
	if err := app.mountDefaultBillingPlugin(); err != nil {
		return nil, err
	}
	if err := app.mountDefaultAdminPlugin(); err != nil {
		return nil, err
	}

	for _, p := range app.pendingPlugins {
		if p.Name() == auth.PluginName || p.Name() == tenancy.PluginName || p.Name() == activity.PluginName || p.Name() == billing.PluginName || p.Name() == admin.PluginName {
			continue
		}
		if err := app.AddPlugin(p); err != nil {
			return nil, fmt.Errorf("plugin %s: %w", p.Name(), err)
		}
	}
	app.pendingPlugins = nil

	app.wireStaticPluginHooks()
	return app, nil
}

func (a *Application) mountDefaultAuthPlugin() error {
	for _, p := range a.pendingPlugins {
		if p.Name() == auth.PluginName {
			if ap, ok := p.(*auth.Plugin); ok {
				a.authPlugin = ap
				if a.sessionHandler == nil {
					a.sessionHandler = ap.SessionHandler()
				}
			}
			if err := a.AddPlugin(p); err != nil {
				return fmt.Errorf("plugin %s: %w", p.Name(), err)
			}
			return nil
		}
	}

	var cfg auth.Config
	if a.authConfig != nil {
		cfg = *a.authConfig
	}
	if cfg.FromName == "" {
		cfg.FromName = a.appName
	}
	if strings.TrimSpace(cfg.FromEmail) == "" {
		cfg.FromEmail = strings.TrimSpace(os.Getenv("MAIL_FROM"))
	}
	if cfg.Logger == nil {
		cfg.Logger = a.logger
	}
	if cfg.Transport == nil && cfg.TransportFunc == nil {
		cfg.TransportFunc = a.MailerTransport
	}
	customAudit := cfg.Audit
	cfg.Audit = func(ctx context.Context, wsID, actorID, verb, object string, meta map[string]any) error {
		var firstErr error
		if err := a.recordAuthAudit(ctx, wsID, actorID, verb, object, meta); err != nil {
			firstErr = err
		}
		if customAudit != nil {
			if err := customAudit(ctx, wsID, actorID, verb, object, meta); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		return firstErr
	}
	authPlug := auth.New(cfg)
	a.authPlugin = authPlug
	if err := a.AddPlugin(authPlug); err != nil {
		return fmt.Errorf("plugin %s: %w", authPlug.Name(), err)
	}
	if a.sessionHandler == nil {
		a.sessionHandler = authPlug.SessionHandler()
	}
	return nil
}

func (a *Application) mountDefaultTenancyPlugin() error {
	for _, p := range a.pendingPlugins {
		if p.Name() == tenancy.PluginName {
			if tp, ok := p.(*tenancy.Plugin); ok {
				a.tenancyPlugin = tp
			}
			if err := a.AddPlugin(p); err != nil {
				return fmt.Errorf("plugin %s: %w", p.Name(), err)
			}
			return nil
		}
	}

	var cfg tenancy.Config
	if a.tenancyConfig != nil {
		cfg = *a.tenancyConfig
	}
	if cfg.FromName == "" {
		cfg.FromName = a.appName
	}
	if strings.TrimSpace(cfg.FromEmail) == "" {
		cfg.FromEmail = strings.TrimSpace(os.Getenv("MAIL_FROM"))
	}
	if cfg.Logger == nil {
		cfg.Logger = a.logger
	}
	if cfg.CurrentUserID == nil {
		cfg.CurrentUserID = auth.CurrentUserID
	}
	if cfg.CurrentUserIDFromRequest == nil {
		cfg.CurrentUserIDFromRequest = auth.CurrentUserIDFromRequest
	}
	if cfg.WithUserID == nil {
		cfg.WithUserID = auth.WithUserID
	}
	if cfg.Users == nil && a.authPlugin != nil {
		cfg.Users = a.authPlugin
	}
	if cfg.Transport == nil && cfg.TransportFunc == nil {
		cfg.TransportFunc = a.MailerTransport
	}
	if cfg.JobQueue == nil && cfg.JobQueueFunc == nil {
		cfg.JobQueueFunc = a.JobQueue
	}
	customAudit := cfg.Audit
	cfg.Audit = func(ctx context.Context, wsID, actorID, verb, object string, meta map[string]any) error {
		var firstErr error
		if err := a.recordTenancyAudit(ctx, wsID, actorID, verb, object, meta); err != nil {
			firstErr = err
		}
		if customAudit != nil {
			if err := customAudit(ctx, wsID, actorID, verb, object, meta); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		return firstErr
	}
	tenancyPlug := tenancy.New(cfg)
	a.tenancyPlugin = tenancyPlug
	if err := a.AddPlugin(tenancyPlug); err != nil {
		return fmt.Errorf("plugin %s: %w", tenancyPlug.Name(), err)
	}
	return nil
}

func (a *Application) mountDefaultActivityPlugin() error {
	for _, p := range a.pendingPlugins {
		if p.Name() == activity.PluginName {
			if ap, ok := p.(*activity.Plugin); ok {
				a.activityPlugin = ap
			}
			if err := a.AddPlugin(p); err != nil {
				return fmt.Errorf("plugin %s: %w", p.Name(), err)
			}
			return nil
		}
	}

	var cfg activity.Config
	if a.activityConfig != nil {
		cfg = *a.activityConfig
	}
	if cfg.FromName == "" {
		cfg.FromName = a.appName
	}
	if strings.TrimSpace(cfg.FromEmail) == "" {
		cfg.FromEmail = strings.TrimSpace(os.Getenv("MAIL_FROM"))
	}
	if cfg.Logger == nil {
		cfg.Logger = a.logger
	}
	if cfg.CurrentUserID == nil {
		cfg.CurrentUserID = auth.CurrentUserID
	}
	if cfg.CurrentUserIDFromRequest == nil {
		cfg.CurrentUserIDFromRequest = auth.CurrentUserIDFromRequest
	}
	if cfg.Tenant == nil {
		cfg.Tenant = func(ctx context.Context) (string, string, string, bool) {
			ws, mem, ok := tenancy.CurrentWorkspace(ctx)
			if !ok || ws == nil {
				return "", "", "", false
			}
			role := ""
			if mem != nil {
				role = mem.Role
			}
			return ws.ID, ws.Slug, role, true
		}
	}
	if cfg.TenantFromRequest == nil {
		cfg.TenantFromRequest = func(req *cakehttp.ServerRequest) (string, string, string, bool) {
			ws, mem, ok := tenancy.CurrentFromRequest(req)
			if !ok || ws == nil {
				return "", "", "", false
			}
			role := ""
			if mem != nil {
				role = mem.Role
			}
			return ws.ID, ws.Slug, role, true
		}
	}
	if cfg.IsMember == nil && a.tenancyPlugin != nil {
		cfg.IsMember = a.tenancyPlugin.IsMember
	}
	if cfg.WorkspaceDigestTargets == nil {
		cfg.WorkspaceDigestTargets = a.workspaceDigestTargets
	}
	if cfg.Hub == nil && cfg.HubFunc == nil {
		cfg.HubFunc = a.Hub
	}
	if cfg.Transport == nil && cfg.TransportFunc == nil {
		cfg.TransportFunc = a.MailerTransport
	}
	if cfg.JobQueue == nil && cfg.JobQueueFunc == nil {
		cfg.JobQueueFunc = a.JobQueue
	}

	activityPlug := activity.New(cfg)
	a.activityPlugin = activityPlug
	if err := a.AddPlugin(activityPlug); err != nil {
		return fmt.Errorf("plugin %s: %w", activityPlug.Name(), err)
	}
	return nil
}

func (a *Application) mountDefaultBillingPlugin() error {
	for _, p := range a.pendingPlugins {
		if p.Name() == billing.PluginName {
			if bp, ok := p.(*billing.Plugin); ok {
				a.billingPlugin = bp
				a.AddCSRFExemptPaths(bp.WebhookPath())
				a.AddRawBodyPaths(bp.WebhookPath())
				if err := a.ensureBillingConfigured(); err != nil {
					return err
				}
				if a.tenancyPlugin != nil && (a.tenancyConfig == nil || a.tenancyConfig.SeatLimit == nil) {
					a.tenancyPlugin.SetSeatLimit(bp.SeatLimit)
				}
			}
			if err := a.AddPlugin(p); err != nil {
				return fmt.Errorf("plugin %s: %w", p.Name(), err)
			}
			return nil
		}
	}

	var cfg billing.Config
	if a.billingConfig != nil {
		cfg = *a.billingConfig
	}
	if cfg.Logger == nil {
		cfg.Logger = a.logger
	}
	if cfg.CurrentUserID == nil {
		cfg.CurrentUserID = auth.CurrentUserID
	}
	if cfg.CurrentUserIDFromRequest == nil {
		cfg.CurrentUserIDFromRequest = auth.CurrentUserIDFromRequest
	}
	if cfg.WithUserID == nil {
		cfg.WithUserID = auth.WithUserID
	}
	if cfg.Tenant == nil {
		cfg.Tenant = func(ctx context.Context) (wsID, slug, role string, ok bool) {
			ws, mem, found := tenancy.CurrentWorkspace(ctx)
			if !found || ws == nil {
				return "", "", "", false
			}
			if mem != nil {
				role = mem.Role
			}
			return ws.ID, ws.Slug, role, true
		}
	}
	if cfg.TenantFromRequest == nil {
		cfg.TenantFromRequest = func(req *cakehttp.ServerRequest) (wsID, slug, role string, ok bool) {
			ws, mem, found := tenancy.CurrentFromRequest(req)
			if !found || ws == nil {
				return "", "", "", false
			}
			if mem != nil {
				role = mem.Role
			}
			return ws.ID, ws.Slug, role, true
		}
	}
	if cfg.SeatUsage == nil && a.tenancyPlugin != nil {
		tp := a.tenancyPlugin
		cfg.SeatUsage = func(ctx context.Context, wsID string) (int, error) {
			mems, err := tp.Store().ListMemberships(ctx, wsID)
			if err != nil {
				return 0, err
			}
			invites, err := tp.Store().ListPendingInvites(ctx, wsID)
			if err != nil {
				return 0, err
			}
			return len(mems) + len(invites), nil
		}
	}
	if cfg.JobQueue == nil && cfg.JobQueueFunc == nil {
		cfg.JobQueueFunc = a.JobQueue
	}
	customAudit := cfg.Audit
	cfg.Audit = func(ctx context.Context, wsID, actorID, verb, object string, meta map[string]any) error {
		var firstErr error
		if err := a.recordTenancyAudit(ctx, wsID, actorID, verb, object, meta); err != nil {
			firstErr = err
		}
		if customAudit != nil {
			if err := customAudit(ctx, wsID, actorID, verb, object, meta); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		return firstErr
	}
	if cfg.Provider == nil {
		if strings.TrimSpace(cfg.StripeSecretKey) == "" {
			cfg.StripeSecretKey = strings.TrimSpace(os.Getenv("STRIPE_SECRET_KEY"))
		}
		if strings.TrimSpace(cfg.StripeWebhookSecret) == "" {
			cfg.StripeWebhookSecret = strings.TrimSpace(os.Getenv("STRIPE_WEBHOOK_SECRET"))
		}
		if strings.TrimSpace(cfg.StripeAPIBaseURL) == "" {
			cfg.StripeAPIBaseURL = strings.TrimSpace(os.Getenv("STRIPE_API_BASE_URL"))
		}
		if strings.TrimSpace(cfg.DevWebhookSecret) == "" {
			cfg.DevWebhookSecret = strings.TrimSpace(os.Getenv("BILLING_DEV_WEBHOOK_SECRET"))
		}
		pricePro := strings.TrimSpace(os.Getenv("STRIPE_PRICE_PRO"))
		priceTeam := strings.TrimSpace(os.Getenv("STRIPE_PRICE_TEAM"))
		if pricePro != "" || priceTeam != "" {
			merged := make(map[string]string, len(cfg.StripePriceIDs)+2)
			for k, v := range cfg.StripePriceIDs {
				merged[k] = v
			}
			if pricePro != "" && merged[billing.PlanPro] == "" {
				merged[billing.PlanPro] = pricePro
			}
			if priceTeam != "" && merged[billing.PlanTeam] == "" {
				merged[billing.PlanTeam] = priceTeam
			}
			cfg.StripePriceIDs = merged
		}
	}

	billingPlug := billing.New(cfg)
	a.billingPlugin = billingPlug
	if err := a.ensureBillingConfigured(); err != nil {
		return err
	}
	a.AddCSRFExemptPaths(billingPlug.WebhookPath())
	a.AddRawBodyPaths(billingPlug.WebhookPath())
	if err := a.AddPlugin(billingPlug); err != nil {
		return fmt.Errorf("plugin %s: %w", billingPlug.Name(), err)
	}
	if a.tenancyPlugin != nil && (a.tenancyConfig == nil || a.tenancyConfig.SeatLimit == nil) {
		a.tenancyPlugin.SetSeatLimit(billingPlug.SeatLimit)
	}
	return nil
}

const (
	adminAuthSessionKey        = "Auth"
	adminImpersonateSessionKey = "AuthImpersonate"
)

func (a *Application) mountDefaultAdminPlugin() error {
	for _, p := range a.pendingPlugins {
		if p.Name() == admin.PluginName {
			if ap, ok := p.(*admin.Plugin); ok {
				a.adminPlugin = ap
				a.mountDefaultAdminResources(ap)
			}
			if err := a.AddPlugin(p); err != nil {
				return fmt.Errorf("plugin %s: %w", p.Name(), err)
			}
			return nil
		}
	}

	var cfg admin.Config
	if a.adminConfig != nil {
		cfg = *a.adminConfig
	}
	if cfg.Logger == nil {
		cfg.Logger = a.logger
	}
	if cfg.CurrentUserID == nil {
		cfg.CurrentUserID = auth.CurrentUserID
	}
	if cfg.CurrentUserIDFromRequest == nil {
		cfg.CurrentUserIDFromRequest = auth.CurrentUserIDFromRequest
	}
	if cfg.IsSuperAdmin == nil && a.authPlugin != nil {
		ap := a.authPlugin
		cfg.IsSuperAdmin = func(ctx context.Context, userID string) (bool, error) {
			isSuper, err := ap.IsSuperAdmin(ctx, userID)
			if errors.Is(err, auth.ErrUserNotFound) {
				return false, fmt.Errorf("%w: %w", admin.ErrUserNotFound, err)
			}
			return isSuper, err
		}
	}
	if cfg.SetSuperAdminByEmail == nil && a.authPlugin != nil {
		ap := a.authPlugin
		cfg.SetSuperAdminByEmail = func(ctx context.Context, email string, grant bool) error {
			err := ap.SetSuperAdminByEmail(ctx, email, grant)
			if errors.Is(err, auth.ErrUserNotFound) {
				return fmt.Errorf("%w: %w", admin.ErrUserNotFound, err)
			}
			return err
		}
	}
	if cfg.Impersonate == nil {
		cfg.Impersonate = a.adminImpersonate
	}
	if cfg.StopImpersonating == nil {
		cfg.StopImpersonating = a.adminStopImpersonating
	}
	if cfg.ImpersonatorID == nil {
		cfg.ImpersonatorID = a.adminImpersonatorID
	}
	if cfg.DestroySession == nil {
		cfg.DestroySession = a.adminDestroySession
	}
	customAudit := cfg.Audit
	cfg.Audit = func(ctx context.Context, wsID, actorID, verb, object string, meta map[string]any) error {
		var firstErr error
		if err := a.recordAdminAudit(ctx, wsID, actorID, verb, object, meta); err != nil {
			firstErr = err
		}
		if customAudit != nil {
			if err := customAudit(ctx, wsID, actorID, verb, object, meta); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		return firstErr
	}

	adminPlug := admin.New(cfg)
	a.adminPlugin = adminPlug
	a.mountDefaultAdminResources(adminPlug)
	if err := a.AddPlugin(adminPlug); err != nil {
		return fmt.Errorf("plugin %s: %w", adminPlug.Name(), err)
	}
	return nil
}

func (a *Application) mountDefaultAdminResources(adminPlug *admin.Plugin) {
	if adminPlug == nil {
		return
	}
	if a.authPlugin != nil {
		ap := a.authPlugin
		adminPlug.Mount("users", "Users", func() controller.Controller {
			return ap.NewAdminUsersController(adminPlug.RequireSuperAdmin)
		})
	}
	if a.tenancyPlugin != nil {
		tp := a.tenancyPlugin
		adminPlug.Mount("workspaces", "Workspaces", func() controller.Controller {
			return tp.NewAdminWorkspacesController(adminPlug.RequireSuperAdmin)
		})
	}
	if a.billingPlugin != nil {
		bp := a.billingPlugin
		adminPlug.Mount("subscriptions", "Subscriptions", func() controller.Controller {
			return bp.NewAdminSubscriptionsController(adminPlug.RequireSuperAdmin)
		})
	}
}

func (a *Application) adminImpersonatorID(req *cakehttp.ServerRequest) (string, bool) {
	if req == nil || req.Session() == nil {
		return "", false
	}
	raw := req.Session().Read(adminImpersonateSessionKey)
	if raw == nil {
		return "", false
	}
	s := strings.TrimSpace(fmt.Sprint(raw))
	if s == "" || s == "<nil>" {
		return "", false
	}
	return s, true
}

func (a *Application) adminImpersonate(req *cakehttp.ServerRequest, targetUserID string) error {
	if req == nil || req.Session() == nil {
		return errors.New("admin: active session is required for impersonation")
	}
	actorID, ok := auth.CurrentUserIDFromRequest(req)
	if !ok {
		return admin.ErrUnauthenticated
	}
	targetID := strings.TrimSpace(targetUserID)
	if targetID == "" {
		return admin.ErrUserNotFound
	}
	if targetID == actorID {
		return admin.ErrSelfImpersonation
	}
	if a.authPlugin != nil {
		isSuper, err := a.authPlugin.IsSuperAdmin(req.Context(), targetID)
		if err != nil {
			if errors.Is(err, auth.ErrUserNotFound) {
				return fmt.Errorf("%w: %w", admin.ErrUserNotFound, err)
			}
			return err
		}
		if isSuper {
			return admin.ErrCannotImpersonateSuperAdmin
		}
	}

	sess := req.Session()
	if err := sess.Start(); err != nil {
		return err
	}
	if sess.Check(adminImpersonateSessionKey) {
		return admin.ErrAlreadyImpersonating
	}
	sess.Write(adminImpersonateSessionKey, actorID)
	sess.Write(adminAuthSessionKey, targetID)
	sess.SetIdentified(true)
	sess.Renew()
	return sess.Err()
}

func (a *Application) adminStopImpersonating(req *cakehttp.ServerRequest) error {
	if req == nil || req.Session() == nil {
		return admin.ErrNotImpersonating
	}
	sess := req.Session()
	if err := sess.Start(); err != nil {
		return err
	}
	impersonatorID, ok := a.adminImpersonatorID(req)
	if !ok {
		return admin.ErrNotImpersonating
	}
	sess.Write(adminAuthSessionKey, impersonatorID)
	sess.Delete(adminImpersonateSessionKey)
	sess.SetIdentified(true)
	sess.Renew()
	return sess.Err()
}

func (a *Application) adminDestroySession(req *cakehttp.ServerRequest) error {
	if req == nil || req.Session() == nil {
		return nil
	}
	sess := req.Session()
	if err := sess.Start(); err != nil {
		sess.Destroy()
		return err
	}
	sess.Delete(adminAuthSessionKey)
	sess.Delete(adminImpersonateSessionKey)
	sess.SetIdentified(false)
	sess.Destroy()
	return sess.Err()
}

// Admin returns the mounted admin plugin instance, or nil if replaced by a
// non-*admin.Plugin plugin under the Admin name.
func (a *Application) Admin() *admin.Plugin {
	return a.adminPlugin
}

func withImpersonatorMeta(ctx context.Context, meta map[string]any) map[string]any {
	impID, ok := admin.ImpersonatorIDFromContext(ctx)
	if !ok || impID == "" {
		return meta
	}
	out := make(map[string]any, len(meta)+1)
	for k, v := range meta {
		out[k] = v
	}
	if _, exists := out["impersonator_id"]; !exists {
		out["impersonator_id"] = impID
	}
	return out
}

func (a *Application) recordAdminAudit(ctx context.Context, wsID, actorID, verb, object string, meta map[string]any) error {
	enriched := withImpersonatorMeta(ctx, meta)
	a.logger.InfoContext(ctx, "admin audit event", "verb", verb, "actor_id", actorID, "object", object)
	if a.activityPlugin == nil {
		return nil
	}
	targetWS := strings.TrimSpace(wsID)
	if targetWS == "" {
		targetWS = activity.SystemWorkspaceID
	}
	return a.activityPlugin.Record(ctx, targetWS, actorID, verb, object, enriched)
}

// Auth returns the mounted authentication plugin instance, or nil if replaced
// by a non-*auth.Plugin plugin under the Auth name.
func (a *Application) Auth() *auth.Plugin {
	return a.authPlugin
}

// Tenancy returns the mounted tenancy plugin instance, or nil if replaced by a
// non-*tenancy.Plugin plugin under the Tenancy name.
func (a *Application) Tenancy() *tenancy.Plugin {
	return a.tenancyPlugin
}

// Activity returns the mounted activity plugin instance, or nil if replaced by a
// non-*activity.Plugin plugin under the Activity name.
func (a *Application) Activity() *activity.Plugin {
	return a.activityPlugin
}

// Billing returns the mounted billing plugin instance, or nil if replaced by a
// non-*billing.Plugin plugin under the Billing name.
func (a *Application) Billing() *billing.Plugin {
	return a.billingPlugin
}

func (a *Application) recordTenancyAudit(ctx context.Context, wsID, actorID, verb, object string, meta map[string]any) error {
	if a.activityPlugin == nil {
		return nil
	}
	return a.activityPlugin.Record(ctx, wsID, actorID, verb, object, withImpersonatorMeta(ctx, meta))
}

func (a *Application) recordAuthAudit(ctx context.Context, wsID, actorID, verb, object string, meta map[string]any) error {
	if a.activityPlugin == nil {
		return nil
	}
	// Never fan out account-level (workspace-less) auth events into workspaces
	// the actor belongs to; that would leak personal auth metadata (e.g., API
	// token names or login activity) to other workspaces' members.
	if strings.TrimSpace(wsID) == "" {
		return nil
	}
	return a.activityPlugin.Record(ctx, wsID, actorID, verb, object, withImpersonatorMeta(ctx, meta))
}

func (a *Application) workspaceDigestTargets(ctx context.Context) ([]activity.DigestWorkspace, error) {
	if a.tenancyPlugin == nil || a.authPlugin == nil {
		return nil, nil
	}
	wsTbl := a.tenancyPlugin.Workspaces()
	workspaces, err := wsTbl.Find().OrderByAsc(wsTbl.AliasField("name")).All(ctx)
	if err != nil || len(workspaces) == 0 {
		return nil, err
	}
	memTbl := a.tenancyPlugin.Memberships()
	mems, err := memTbl.Find().
		Where(map[string]any{memTbl.AliasField("role") + " IN": []string{tenancy.RoleOwner, tenancy.RoleAdmin}}).
		All(ctx)
	if err != nil {
		return nil, err
	}

	emailByUser := make(map[string]string)
	recipientsByWS := make(map[string][]string)
	for _, m := range mems {
		email, cached := emailByUser[m.UserID]
		if !cached {
			resolved, lookupErr := a.authPlugin.EmailByID(ctx, m.UserID)
			if lookupErr != nil {
				if errors.Is(lookupErr, auth.ErrUserNotFound) {
					emailByUser[m.UserID] = ""
					continue
				}
				return nil, lookupErr
			}
			// Only send digest emails to verified email addresses so unverified
			// accounts cannot be used as a daily email relay.
			verifiedUID, verifyErr := a.authPlugin.IDByVerifiedEmail(ctx, resolved)
			if verifyErr != nil {
				if errors.Is(verifyErr, auth.ErrUserNotFound) || errors.Is(verifyErr, auth.ErrEmailNotVerified) {
					emailByUser[m.UserID] = ""
					continue
				}
				return nil, verifyErr
			}
			if verifiedUID != m.UserID {
				emailByUser[m.UserID] = ""
				continue
			}
			email = resolved
			emailByUser[m.UserID] = email
		}
		if strings.TrimSpace(email) != "" {
			recipientsByWS[m.WorkspaceID] = append(recipientsByWS[m.WorkspaceID], email)
		}
	}

	out := make([]activity.DigestWorkspace, 0, len(workspaces))
	for _, ws := range workspaces {
		out = append(out, activity.DigestWorkspace{
			ID:         ws.ID,
			Slug:       ws.Slug,
			Name:       ws.Name,
			Recipients: recipientsByWS[ws.ID],
		})
	}
	return out, nil
}

func (a *Application) connectBaseRoutes() {
	b := routing.NewRouteBuilder(a.routes, "/", nil)
	b.SetRouteClass(routing.DashedRouteClass)
	b.Connect("/", map[string]string{
		"controller": "Home",
		"action":     "index",
	}, routing.RouteOptions{Name: "home"})
}

func (a *Application) registerFrameworkMigrations() {
	jobs.RegisterMigrations(a.migrations)
	// realtime.MigrationVersion and jobs.CronLocksMigrationVersion both use
	// 20260102000000 upstream, so register CreateRealtimeEventsTable under
	// 20260103000000 on the unified application migration source.
	a.migrations.Add(realtimeEventsMigrationID, &realtime.CreateRealtimeEventsTable{})
}

// AddCSRFExemptPaths registers exact paths (e.g. "/webhooks/stripe") exempted
// from both CSRF and CrossOriginProtection checks.
func (a *Application) AddCSRFExemptPaths(paths ...string) {
	for _, p := range paths {
		if p != "" && strings.HasPrefix(p, "/") {
			a.csrfExemptPaths[p] = true
		}
	}
}

// AddRawBodyPaths registers exact paths that bypass BodyParserMiddleware so raw
// request bytes remain intact for webhook HMAC verification.
func (a *Application) AddRawBodyPaths(paths ...string) {
	for _, p := range paths {
		if p != "" && strings.HasPrefix(p, "/") {
			a.rawBodyPaths[p] = true
		}
	}
}

func (a *Application) ensureBillingConfigured() error {
	if a.billingPlugin == nil || a.deployCheckMode {
		return nil
	}
	if a.allowDevBillingInProd {
		return a.billingPlugin.ValidateProviderConfig()
	}
	return a.billingPlugin.ValidateProductionConfig(a.debug)
}

// SetSessionHandler configures the HTTP session store used by ServerConfig.
func (a *Application) SetSessionHandler(handler cakehttp.SessionHandler) {
	a.sessionHandler = handler
}

// Logger returns the application's structured logger.
func (a *Application) Logger() *slog.Logger {
	return a.logger
}

// RouteCollection returns the application's route collection for console tooling.
func (a *Application) RouteCollection() *routing.RouteCollection {
	return a.routes
}

// ControllerFactory returns the application's controller factory for `cake inspect`.
func (a *Application) ControllerFactory() *controller.Factory {
	return a.controllers
}

// Templates returns the application's template loader.
func (a *Application) Templates() *view.Templates {
	return a.templates
}

// Migrations returns the application's migration source.
func (a *Application) Migrations() *migrations.Source {
	return a.migrations
}

// JobRegistry returns the application's background job handler registry.
func (a *Application) JobRegistry() *jobs.Registry {
	return a.jobRegistry
}

// JobQueue returns the database-backed background job queue (populated after Bootstrap).
func (a *Application) JobQueue() *jobs.Queue {
	return a.jobQueue
}

// JobWorker returns the background job worker (populated after Bootstrap).
func (a *Application) JobWorker() *jobs.Worker {
	return a.jobWorker
}

// JobScheduler returns the distributed cron scheduler (populated after Bootstrap).
func (a *Application) JobScheduler() *jobs.Scheduler {
	return a.jobScheduler
}

// Hub returns the realtime pub/sub hub (populated after InitRealtime).
func (a *Application) Hub() *realtime.Hub {
	return a.hub
}

// MailerTransport returns the configured mailer transport (populated after Bootstrap).
func (a *Application) MailerTransport() mailer.Transport {
	return a.mailerTransport
}

// TransportFactory returns the application's mailer transport factory store.
func (a *Application) TransportFactory() *mailer.TransportFactoryStore {
	return a.transportFactory
}

// ServerConfig returns the HTTP server configuration parsed from environment
// variables, including TRUSTED_PROXIES via cakehttp.ParseTrustedProxies and any
// configured SessionHandler.
func (a *Application) ServerConfig() (cakehttp.ServerConfig, error) {
	cfg, err := cakehttp.ServerConfigFromEnv(os.LookupEnv)
	if err != nil {
		return cakehttp.ServerConfig{}, err
	}
	if raw := os.Getenv(defaultTrustedProxyLookups); strings.TrimSpace(raw) != "" {
		prefixes, err := cakehttp.ParseTrustedProxies(raw)
		if err != nil {
			return cakehttp.ServerConfig{}, fmt.Errorf("%s: %w", defaultTrustedProxyLookups, err)
		}
		cfg.TrustedProxies = prefixes
	}
	if a.sessionHandler != nil {
		cfg.Session.Handler = a.sessionHandler
	}
	if a.shouldSecureCSRFCookie() {
		cfg.Session.Secure = true
	}
	return cfg, nil
}

// Bootstrap configures security salt, base URL, database connection, mailer
// transport, cross-origin protection, plugin services/bootstrap hooks, and jobs.
// Realtime hub initialization is intentionally deferred to InitRealtime so CLI
// commands such as `cake migrations migrate` can run against a fresh database.
func (a *Application) Bootstrap(ctx context.Context) error {
	salt, err := a.resolveSecuritySalt(ctx)
	if err != nil {
		return err
	}
	if salt != "" {
		utility.SetSalt(salt)
	}

	baseURLEnv := "APP_FULL_BASE_URL"
	baseURL := os.Getenv("APP_FULL_BASE_URL")
	if baseURL == "" {
		if fallback := os.Getenv("APP_BASE_URL"); fallback != "" {
			baseURL = fallback
			baseURLEnv = "APP_BASE_URL"
		}
	}
	if err := routing.SetFullBaseURL(baseURL); err != nil {
		if !a.deployCheckMode {
			return fmt.Errorf("%s: %w", baseURLEnv, err)
		}
	} else {
		a.fullBaseURL = baseURL
	}

	if err := a.configureDatabase(); err != nil {
		return err
	}
	if err := a.configureMailer(); err != nil {
		return err
	}

	crossOrigin, err := a.buildCrossOriginMiddleware()
	if err != nil {
		return err
	}
	a.crossOriginMW = crossOrigin

	if err := a.BaseApplication.Bootstrap(ctx); err != nil {
		return err
	}

	a.wireStaticPluginHooks()
	if a.deployCheckMode {
		return nil
	}
	return a.initJobHandles()
}

// InitJobs initializes the DB-backed jobs Queue, Worker, and Scheduler and runs
// RegisterJobs hooks once per loaded plugin.
func (a *Application) InitJobs() error {
	return a.initJobs()
}

// PluginBootstrap runs BootstrapPlugin and EventsPlugin hooks once per loaded
// plugin, wires static hooks for any plugins added during bootstrap, and
// initializes background job registrations.
func (a *Application) PluginBootstrap(ctx context.Context) error {
	// Ensure container (and plugin Services hooks) exist before Bootstrap/RegisterJobs.
	_ = a.ContainerContext(ctx)
	err := forEachPluginHook(a.Plugins(), core.HookBootstrap, a.wiredBootstrap, func(p core.Plugin) error {
		bp, ok := p.(core.BootstrapPlugin)
		if !ok {
			return nil
		}
		if err := bp.Bootstrap(ctx, a.Plugins()); err != nil {
			return fmt.Errorf("plugin %s: bootstrap: %w", p.Name(), err)
		}
		return nil
	})
	if err != nil {
		return err
	}

	_ = forEachPluginHook(a.Plugins(), core.HookEvents, a.wiredEvents, func(p core.Plugin) error {
		if ep, ok := p.(event.EventsPlugin); ok {
			ep.Events(a.EventManager())
		}
		return nil
	})
	a.wireStaticPluginHooks()
	return a.initJobs()
}

func (a *Application) shouldUseDBPoll() bool {
	return a.useDBPoll || strings.EqualFold(strings.TrimSpace(os.Getenv("REALTIME_BROKER")), "dbpoll")
}

// InitRealtime initializes the realtime Hub (using DBPollBroker when configured
// via WithDBPollBroker or REALTIME_BROKER=dbpoll, otherwise MemoryBroker) and
// runs RegisterRealtime hooks for loaded plugins.
func (a *Application) InitRealtime(ctx context.Context) error {
	if a.hub == nil {
		if a.shouldUseDBPoll() {
			conn, err := a.dbConnection()
			if err != nil {
				return err
			}
			opts := append([]realtime.DBPollOption{realtime.WithDBPollLogger(a.logger)}, a.dbPollOpts...)
			broker, err := realtime.NewDBPollBroker(ctx, conn, opts...)
			if err != nil {
				return err
			}
			a.hub = realtime.NewHub(realtime.WithBroker(broker), realtime.WithLogger(a.logger))
		} else {
			a.hub = realtime.NewHub(realtime.WithBroker(realtime.NewMemoryBroker()), realtime.WithLogger(a.logger))
		}
	}
	return pluginRealtime(a.Plugins(), a.hub, a.wiredRealtime)
}

func (a *Application) hasDevSaltFallback() bool {
	return a.debug || strings.TrimSpace(os.Getenv("GOCAKE_DEV_PORT")) != ""
}

func (a *Application) validateSecuritySalt(ctx context.Context, salt string) error {
	trimmed := strings.TrimSpace(salt)
	if trimmed == "" {
		return errors.New("security salt: SECURITY_SALT must be set when DEBUG is false")
	}
	report := deploy.Check(ctx, deploy.CheckOptions{
		LookupEnv: func(key string) (string, bool) {
			if key == "SECURITY_SALT" {
				return trimmed, true
			}
			return "", false
		},
		PingDB:            func(context.Context) error { return nil },
		PendingMigrations: func(context.Context) ([]string, error) { return nil, nil },
	})
	if item, ok := report.Find("security_salt"); ok && item.Status != deploy.StatusPass {
		return fmt.Errorf("security salt: %s", item.Message)
	}
	return nil
}

func (a *Application) ensureSecuritySaltConfigured(ctx context.Context) error {
	if a.hasDevSaltFallback() {
		return nil
	}
	salt := strings.TrimSpace(os.Getenv("SECURITY_SALT"))
	if a.customSalt {
		salt = a.securitySalt
	}
	return a.validateSecuritySalt(ctx, salt)
}

func (a *Application) resolveSecuritySalt(ctx context.Context) (string, error) {
	if a.customSalt {
		if !a.hasDevSaltFallback() && !a.allowMissingSalt {
			if err := a.validateSecuritySalt(ctx, a.securitySalt); err != nil {
				return "", err
			}
		}
		return a.securitySalt, nil
	}
	if env := strings.TrimSpace(os.Getenv("SECURITY_SALT")); env != "" {
		if !a.hasDevSaltFallback() && !a.allowMissingSalt {
			if err := a.validateSecuritySalt(ctx, env); err != nil {
				return "", err
			}
		}
		return env, nil
	}
	if a.hasDevSaltFallback() {
		salt, err := utility.LoadOrCreateDevSalt("tmp/security-salt")
		if err != nil {
			return "", fmt.Errorf("security salt: %w", err)
		}
		return salt, nil
	}
	if a.allowMissingSalt {
		return "", nil
	}
	return "", errors.New("security salt: SECURITY_SALT must be set when DEBUG is false")
}

func (a *Application) buildCrossOriginMiddleware() (*cakehttp.CrossOriginProtectionMiddleware, error) {
	return cakehttp.NewCrossOriginProtectionMiddleware(cakehttp.CrossOriginProtectionConfig{
		TrustedOrigins: slices.Clone(a.trustedOrigins),
		SkipCheck:      a.shouldSkipCSRF,
	})
}

func (a *Application) buildAuthRateLimitMiddleware() (*cakehttp.RateLimitMiddleware, error) {
	if a.authRateLimitDisabled {
		return nil, nil
	}
	limit := a.authRateLimit
	if limit <= 0 {
		limit = defaultAuthRateLimit
	}
	win := a.authRateWindow
	if win <= 0 {
		win = defaultAuthRateLimitWindow
	}
	return cakehttp.NewRateLimitMiddleware(cakehttp.RateLimitConfig{
		Limit:      limit,
		Window:     win,
		Identifier: []string{cakehttp.RateLimitByIP, cakehttp.RateLimitByRoute},
		IPHeader:   []string{cakehttp.ClientIPAddr},
		Message:    "Too many authentication attempts. Please try again later.",
		SkipCheck: func(req *cakehttp.ServerRequest) bool {
			return !isRateLimitedAuthPost(req)
		},
	})
}

func isRateLimitedAuthPost(req *cakehttp.ServerRequest) bool {
	if req == nil || req.IsMethod(http.MethodGet, http.MethodHead, http.MethodOptions) {
		return false
	}
	if rp, ok := routing.RequestParams(req); ok && rp != nil {
		if strings.EqualFold(rp.Controller, "Auth") {
			switch strings.ToLower(strings.TrimSpace(rp.Action)) {
			case "login", "register", "forgotpassword", "resetpassword", "resendverification":
				return true
			}
		}
		if isAuthRateLimitPath(rp.MatchedRoute) {
			return true
		}
	}
	return isAuthRateLimitPath(req.Path())
}

func isAuthRateLimitPath(p string) bool {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return false
	}
	clean := path.Clean("/" + strings.TrimPrefix(strings.ToLower(trimmed), "/"))
	switch clean {
	case "/auth/login",
		"/auth/register",
		"/auth/forgot-password",
		"/auth/reset-password",
		"/auth/resend-verification":
		return true
	default:
		return false
	}
}

func (a *Application) configureDatabase() error {
	if a.deployCheckMode || slices.Contains(datasource.Configured(), "default") {
		return nil
	}
	dsn := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dsn == "" {
		if !a.debug && !a.hasDevSaltFallback() && !a.allowMissingSalt {
			return errors.New("DATABASE_URL must be set when DEBUG is false")
		}
		tmpDir, err := filepath.Abs("tmp")
		if err != nil {
			return err
		}
		if err := os.MkdirAll(tmpDir, 0o750); err != nil {
			return err
		}
		dsn = "sqlite:///" + filepath.Join(tmpDir, "dev.sqlite")
	}
	cfg, err := datasource.ParseDSN(dsn)
	if err != nil {
		return fmt.Errorf("DATABASE_URL: %w", err)
	}
	if err := datasource.SetConfig("default", cfg); err != nil {
		return err
	}
	a.configuredDB = true
	return nil
}

func validateMailerDSN(mailURL string) error {
	trimmed := strings.TrimSpace(mailURL)
	if trimmed == "" {
		return errors.New("MAILER_URL: URL is empty")
	}
	tf := mailer.NewTransportFactoryStore()
	if err := tf.SetConfig("default", trimmed); err != nil {
		return fmt.Errorf("MAILER_URL: %w", err)
	}
	if _, err := tf.Get("default"); err != nil {
		return fmt.Errorf("MAILER_URL: %w", err)
	}
	return nil
}

func (a *Application) configureMailer() error {
	a.mailerConfigErr = nil
	if a.customMailer && a.mailerTransport != nil {
		a.transportFactory.Drop("default")
		return a.transportFactory.SetConfig("default", a.mailerTransport)
	}

	if mailURL := strings.TrimSpace(os.Getenv("MAILER_URL")); mailURL != "" {
		a.transportFactory.Drop("default")
		if err := a.transportFactory.SetConfig("default", mailURL); err != nil {
			if a.deployCheckMode {
				a.mailerConfigErr = fmt.Errorf("MAILER_URL: %w", err)
				return nil
			}
			return fmt.Errorf("MAILER_URL: %w", err)
		}
		tr, err := a.transportFactory.Get("default")
		if err != nil {
			if a.deployCheckMode {
				a.mailerConfigErr = fmt.Errorf("MAILER_URL: %w", err)
				return nil
			}
			return fmt.Errorf("MAILER_URL: %w", err)
		}
		a.mailerTransport = tr
		return nil
	}

	tr := mailer.NewDebugTransport()
	a.transportFactory.Drop("default")
	if err := a.transportFactory.SetConfig("default", tr); err != nil {
		return err
	}
	a.mailerTransport = tr
	return nil
}

func (a *Application) validateProductionBootConfig(ctx context.Context) error {
	if a.debug {
		return nil
	}
	if err := a.ensureSecuritySaltConfigured(ctx); err != nil {
		return err
	}
	dsn := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dsn == "" {
		return errors.New("DATABASE_URL must be set when DEBUG is false")
	}
	if _, err := datasource.ParseDSN(dsn); err != nil {
		return fmt.Errorf("DATABASE_URL: %w", err)
	}

	baseURL := strings.TrimSpace(os.Getenv("APP_FULL_BASE_URL"))
	baseKey := "APP_FULL_BASE_URL"
	if baseURL == "" {
		baseURL = strings.TrimSpace(os.Getenv("APP_BASE_URL"))
		baseKey = "APP_BASE_URL"
	}
	if baseURL == "" {
		return errors.New("APP_FULL_BASE_URL (or APP_BASE_URL) must be set to an https:// URL when DEBUG is false")
	}

	var mailURL string
	if a.customMailer && a.mailerTransport != nil {
		switch a.mailerTransport.(type) {
		case *mailer.DebugTransport:
			return errors.New("MAILER_URL must not use debug transport when DEBUG is false")
		case *mailer.MemoryTransport:
			return errors.New("MAILER_URL must not use memory transport when DEBUG is false")
		}
		mailURL = "custom"
	} else {
		mailURL = strings.TrimSpace(os.Getenv("MAILER_URL"))
		if mailURL == "" {
			return errors.New("MAILER_URL must be set to a delivery transport (e.g. smtp://, resend://) when DEBUG is false")
		}
		if err := validateMailerDSN(mailURL); err != nil {
			return err
		}
	}

	report := deploy.Check(ctx, deploy.CheckOptions{
		Strict:          true,
		MailerTransport: mailURL,
		LookupEnv: func(key string) (string, bool) {
			switch key {
			case "APP_FULL_BASE_URL":
				return baseURL, baseURL != ""
			case "MAILER_URL":
				if mailURL == "custom" {
					return "", false
				}
				return mailURL, mailURL != ""
			default:
				return os.LookupEnv(key)
			}
		},
		PingDB:            func(context.Context) error { return nil },
		PendingMigrations: func(context.Context) ([]string, error) { return nil, nil },
	})
	if item, ok := report.Find("app_full_base_url"); ok && item.Status != deploy.StatusPass {
		return fmt.Errorf("%s: %s", baseKey, item.Message)
	}
	if item, ok := report.Find("mailer_transport"); ok && item.Status != deploy.StatusPass {
		return fmt.Errorf("MAILER_URL: %s", item.Message)
	}
	return a.ensureBillingConfigured()
}

func (a *Application) wireStaticPluginHooks() {
	plugins := a.Plugins()
	pluginTemplates(plugins, a.templates, a.wiredTemplates)
	pluginControllers(plugins, a.controllers, a.wiredControllers)
	pluginMigrations(plugins, a.migrations, a.wiredMigrations)
	pluginRoutes(plugins, routing.NewRouteBuilder(a.routes, "/", nil), a.wiredRoutes)
}

func (a *Application) initJobHandles() error {
	conn, err := a.dbConnection()
	if err != nil {
		return err
	}

	if a.jobConn != conn {
		a.jobConn = conn
		a.jobQueue = jobs.NewQueue(conn)
		a.jobScheduler = jobs.NewScheduler(conn, a.jobQueue, jobs.WithSchedulerLogger(a.logger))
		a.jobWorker = jobs.NewWorker(conn, a.jobRegistry, jobs.WithLogger(a.logger))
	}
	if !a.jobRegistry.Has(mailer.SendJobKind) {
		mailer.RegisterJob(a.jobRegistry, a.mailerTransport, mailer.WithTransportFactory(a.transportFactory))
	}
	return nil
}

func (a *Application) initJobs() error {
	if err := a.initJobHandles(); err != nil {
		return err
	}
	return pluginJobs(a.Plugins(), a.jobQueue, a.jobRegistry, a.jobScheduler, a.wiredJobs)
}

func (a *Application) dbConnection() (*database.Connection, error) {
	raw, err := datasource.Get("default")
	if err != nil {
		return nil, err
	}
	conn, ok := raw.(*database.Connection)
	if !ok || conn == nil {
		return nil, errors.New("default datasource is not a *database.Connection")
	}
	return conn, nil
}

func (a *Application) pingDB(ctx context.Context) error {
	conn, err := a.dbConnection()
	if err != nil {
		return err
	}
	return conn.Connect(ctx)
}

func (a *Application) shouldSkipCSRF(req *cakehttp.ServerRequest) bool {
	if req == nil {
		return false
	}
	if a.csrfExemptPaths[req.Path()] {
		return true
	}
	return auth.IsBearerAPIRequest(req)
}

func (a *Application) shouldSecureCSRFCookie() bool {
	if a.debug {
		return false
	}
	baseURL := strings.TrimSpace(a.fullBaseURL)
	if baseURL == "" {
		baseURL = strings.TrimSpace(routing.FullBaseURL())
	}
	return strings.HasPrefix(strings.ToLower(baseURL), "https://")
}

// Console registers default GoCake commands, jobs commands, and embedded-worker
// aware `server` command.
func (a *Application) Console(commands *console.CommandCollection) *console.CommandCollection {
	// console.CommandRunner calls Plugins().Bootstrap(ctx) immediately before
	// Console(commands); mark those plugins so a subsequent HTTP request inside
	// `cake server` does not run their Bootstrap hook a second time.
	for p := range a.Plugins().With(core.HookBootstrap) {
		a.wiredBootstrap[p.Name()] = true
	}
	a.wireStaticPluginHooks()
	if !a.deployCheckMode {
		if err := a.initJobs(); err != nil {
			a.logger.Error("failed to initialize jobs during console setup", "error", err)
		}
	}
	command.AddDefaultCommands(commands, a, a.routes, a.migrations)
	var conn *database.Connection
	if a.jobQueue != nil {
		conn, _ = a.dbConnection()
	}
	command.AddJobsCommands(commands, conn, a.jobRegistry, a.jobScheduler)
	commands.Add("jobs work", &jobsWorkCommand{
		app:  a,
		work: jobs.NewWorkCommand(conn, a.jobRegistry, a.jobScheduler),
	})
	commands.Add("deploy check", &deployCheckCommand{app: a})
	commands.Add("server", &serverCommand{
		app: a,
		srv: command.NewServerCommand(a),
	})
	return commands
}

// Middleware configures health checks, security headers, per-request CSP
// nonces, error rendering, embedded static assets, body parsing, cross-origin
// protection, CSRF protection, and routing.
func (a *Application) Middleware(queue *cakehttp.MiddlewareQueue) *cakehttp.MiddlewareQueue {
	var crossOriginMW cakehttp.Middleware
	if a.crossOriginMW != nil {
		crossOriginMW = a.crossOriginMW
	} else {
		mw, err := a.buildCrossOriginMiddleware()
		if err != nil {
			a.logger.Error("invalid cross-origin protection configuration", "error", err)
			// Fail closed rather than enqueueing a nil middleware or silently disabling protection.
			crossOriginMW = cakehttp.MiddlewareFunc(func(*cakehttp.ServerRequest, cakehttp.Handler) (*cakehttp.Response, error) {
				return nil, fmt.Errorf("cross-origin protection misconfigured: %w", err)
			})
		} else if mw != nil {
			crossOriginMW = mw
		}
	}

	csp := cakehttp.NewCspMiddlewareFromPolicy(map[string]cakehttp.CSPDirective{
		"default-src":     {Self: true},
		"script-src":      {Self: true},
		"style-src":       {Self: true},
		"img-src":         {Self: true, Allow: []string{"data:"}},
		"font-src":        {Self: true},
		"connect-src":     {Self: true},
		"object-src":      {None: true},
		"base-uri":        {Self: true},
		"form-action":     {Self: true},
		"frame-ancestors": {Self: true},
	}, cakehttp.CspConfig{
		ScriptNonce: true,
	})

	csrf := cakehttp.NewCsrfProtectionMiddleware(cakehttp.DevCsrfConfig(cakehttp.CsrfConfig{
		Secure:    a.shouldSecureCSRFCookie(),
		HTTPOnly:  true,
		SkipCheck: a.shouldSkipCSRF,
	}))

	bodyParser := cakehttp.NewBodyParserMiddleware(cakehttp.BodyParserConfig{})
	bodyParserMW := cakehttp.MiddlewareFunc(func(req *cakehttp.ServerRequest, next cakehttp.Handler) (*cakehttp.Response, error) {
		if req != nil && a.rawBodyPaths[req.Path()] {
			return next.Handle(req)
		}
		return bodyParser.Process(req, next)
	})

	middlewares := []cakehttp.Middleware{
		cakehttp.NewHealthMiddleware(cakehttp.HealthConfig{
			Checks: map[string]cakehttp.HealthCheck{
				"database": a.pingDB,
			},
			ExposeDetails: false,
			Logger:        a.logger,
		}),
		cakehttp.NewSecurityHeadersMiddleware().
			NoSniff().
			SetXFrameOptions(cakehttp.FrameSameOrigin, "").
			SetReferrerPolicy(cakehttp.ReferrerStrictOriginWhenCrossOrigin),
	}
	if !a.debug {
		middlewares = append(middlewares, cakehttp.MiddlewareFunc(func(req *cakehttp.ServerRequest, next cakehttp.Handler) (*cakehttp.Response, error) {
			resp, err := next.Handle(req)
			if resp != nil {
				resp.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			}
			return resp, err
		}))
	}
	middlewares = append(middlewares,
		csp,
		cakeerror.NewMiddleware(cakeerror.Config{
			Templates: a.templates,
			Debug:     a.debug,
			Logger:    a.logger,
		}),
		routing.NewAssetMiddleware(webroot.FS, routing.AssetOptions{}),
		bodyParserMW,
	)
	if crossOriginMW != nil {
		middlewares = append(middlewares, crossOriginMW)
	}
	middlewares = append(middlewares,
		csrf,
		routing.NewRoutingMiddleware(a.routes),
	)
	if a.authRateLimitMW != nil {
		middlewares = append(middlewares, a.authRateLimitMW)
	}
	return queue.Add(middlewares...)
}

// Close releases background resources owned by the application (the realtime
// hub and database connections). Close is safe to call multiple times.
func (a *Application) Close() error {
	var errs []error
	if a.hub != nil {
		if err := a.hub.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	hasConn := a.jobConn != nil
	if a.jobConn != nil {
		if err := a.jobConn.Close(); err != nil {
			errs = append(errs, err)
		}
		a.jobConn = nil
	}
	if a.configuredDB || hasConn {
		datasource.Drop("default")
		a.configuredDB = false
	}
	return errors.Join(errs...)
}

func (a *Application) shouldRunEmbeddedWorker(ctx context.Context) bool {
	if raw := strings.TrimSpace(os.Getenv(defaultDevEmbeddedWorkerFlag)); raw != "" {
		return parseEnvBool(raw)
	}
	if os.Getenv("GOCAKE_DEV_PORT") == "" {
		return false
	}
	conn, err := a.dbConnection()
	if err != nil {
		return false
	}
	adapter, err := migrations.NewAdapter(conn, migrations.DefaultSchemaTable)
	if err != nil {
		return false
	}
	hasTable, err := adapter.HasTable(ctx, jobs.DefaultTable)
	return err == nil && hasTable
}

func parseEnvBool(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	if b, err := strconv.ParseBool(trimmed); err == nil {
		return b
	}
	switch strings.ToLower(trimmed) {
	case "yes", "on":
		return true
	default:
		return false
	}
}

type serverCommand struct {
	console.BaseCommand
	app *Application
	srv *command.ServerCommand
}

func (c *serverCommand) Description() string { return c.srv.Description() }

func (c *serverCommand) BuildOptionParser(p *console.OptionParser) *console.OptionParser {
	return c.srv.BuildOptionParser(p)
}

func (c *serverCommand) Execute(ctx context.Context, args *console.Arguments, io *console.ConsoleIo) (int, error) {
	host, err := args.Option("host")
	if err != nil {
		return console.CodeError, err
	}
	portArg, err := args.Option("port")
	if err != nil {
		return console.CodeError, err
	}
	port, err := strconv.Atoi(portArg)
	if err != nil || port < 0 || port > 65535 {
		io.Error(fmt.Sprintf("Invalid port `%s`: it must be a number from 0 to 65535.", portArg))
		return console.CodeError, nil
	}
	if err := c.app.validateProductionBootConfig(ctx); err != nil {
		io.Error(err.Error())
		return console.CodeError, err
	}

	cfg, err := c.app.ServerConfig()
	if err != nil {
		io.Error(err.Error())
		return console.CodeError, err
	}
	if err := c.app.InitJobs(); err != nil {
		io.Error(err.Error())
		return console.CodeError, err
	}
	if err := c.app.InitRealtime(ctx); err != nil {
		io.Error(err.Error())
		return console.CodeError, err
	}

	var (
		cancelWorker context.CancelFunc
		errCh        chan error
	)
	if c.app.shouldRunEmbeddedWorker(ctx) {
		conn, err := c.app.dbConnection()
		if err != nil {
			_ = c.app.Close()
			return console.CodeError, err
		}
		var workerCtx context.Context
		workerCtx, cancelWorker = context.WithCancel(ctx)
		errCh = make(chan error, 1)
		go func() {
			errCh <- jobs.RunEmbedded(
				workerCtx,
				conn,
				c.app.jobRegistry,
				c.app.jobScheduler,
				jobs.WithLogger(c.app.logger),
			)
		}()
	}

	srv := cakehttp.NewServer(c.app, cfg, c.app.logger)
	execErr := srv.ListenAndServe(ctx, net.JoinHostPort(host, strconv.Itoa(port)), func(addr net.Addr) {
		io.Out(fmt.Sprintf("gocake server is running at http://%s/", addr))
		io.Out("You can exit with <info>`CTRL-C`</info>")
	})

	var workerErr error
	if cancelWorker != nil {
		cancelWorker()
		workerErr = <-errCh
	}

	closeErr := c.app.Close()

	if execErr != nil {
		io.Error(execErr.Error())
		return console.CodeError, execErr
	}
	if workerErr != nil && !errors.Is(workerErr, context.Canceled) {
		return console.CodeError, workerErr
	}
	if closeErr != nil {
		return console.CodeError, closeErr
	}
	return console.CodeSuccess, nil
}

type jobsWorkCommand struct {
	console.BaseCommand
	app  *Application
	work *jobs.WorkCommand
}

func (c *jobsWorkCommand) Description() string { return c.work.Description() }

func (c *jobsWorkCommand) BuildOptionParser(p *console.OptionParser) *console.OptionParser {
	return c.work.BuildOptionParser(p)
}

func (c *jobsWorkCommand) Execute(ctx context.Context, args *console.Arguments, io *console.ConsoleIo) (int, error) {
	if !c.app.debug && !c.app.allowDevBillingInProd {
		if err := c.app.validateProductionBootConfig(ctx); err != nil {
			io.Error(err.Error())
			return console.CodeError, err
		}
	}
	if c.app.shouldUseDBPoll() {
		if err := c.app.InitRealtime(ctx); err != nil {
			io.Error(err.Error())
			return console.CodeError, err
		}
	}
	return c.work.Execute(ctx, args, io)
}

type impersonatorAwareHandler struct {
	controllers *controller.Factory
}

func (h impersonatorAwareHandler) Handle(req *cakehttp.ServerRequest) (*cakehttp.Response, error) {
	ctrl, err := h.controllers.Create(req)
	if err != nil {
		return nil, err
	}
	ctx := req.Context()
	if impID, ok := admin.ImpersonatorIDFromRequest(req); ok {
		ctx = admin.WithImpersonatorID(ctx, impID)
	}
	return controller.Invoke(ctx, ctrl)
}

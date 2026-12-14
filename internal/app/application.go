package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/gocake-dev/gocake/cakeerror"
	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/command"
	"github.com/gocake-dev/gocake/console"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/core"
	"github.com/gocake-dev/gocake/database"
	"github.com/gocake-dev/gocake/datasource"
	"github.com/gocake-dev/gocake/jobs"
	"github.com/gocake-dev/gocake/mailer"
	"github.com/gocake-dev/gocake/migrations"
	"github.com/gocake-dev/gocake/realtime"
	"github.com/gocake-dev/gocake/routing"
	"github.com/gocake-dev/gocake/utility"
	"github.com/gocake-dev/gocake/view"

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

	jobRegistry  *jobs.Registry
	jobConn      *database.Connection
	jobQueue     *jobs.Queue
	jobWorker    *jobs.Worker
	jobScheduler *jobs.Scheduler

	hub        *realtime.Hub
	useDBPoll  bool
	dbPollOpts []realtime.DBPollOption

	csrfExemptPaths map[string]bool
	trustedOrigins  []string
	crossOriginMW   *cakehttp.CrossOriginProtectionMiddleware

	pendingPlugins   []core.Plugin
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
)

// New constructs an Application with embedded assets, embedded templates,
// default Home routing, framework migrations, job registry, and optional plugins.
func New(opts ...Option) *Application {
	view.RegisterViewClass("App", appHTMLView{})

	debug := parseEnvBool(os.Getenv("DEBUG"))
	routes := routing.NewRouteCollection()
	tmpl := view.NewTemplates(templates.FS, debug)
	controllers := controller.NewFactory().SetTemplates(tmpl)

	app := &Application{
		BaseApplication:  cakehttp.NewBaseApplication("", nil, controllers),
		appName:          defaultAppName,
		debug:            debug,
		logger:           slog.New(slog.DiscardHandler),
		routes:           routes,
		controllers:      controllers,
		templates:        tmpl,
		migrations:       migrations.NewSource(),
		transportFactory: mailer.NewTransportFactoryStore(),
		jobRegistry:      jobs.NewRegistry(),
		csrfExemptPaths:  map[string]bool{},
		wiredMigrations:  map[string]bool{},
		wiredTemplates:   map[string]bool{},
		wiredControllers: map[string]bool{},
		wiredRoutes:      map[string]bool{},
		wiredJobs:        map[string]bool{},
		wiredRealtime:    map[string]bool{},
	}

	for _, opt := range opts {
		if opt != nil {
			opt(app)
		}
	}

	controllers.Register("Home", func() controller.Controller {
		return &HomeController{AppName: app.appName}
	})

	app.connectBaseRoutes()
	app.registerFrameworkMigrations()

	for _, p := range app.pendingPlugins {
		_ = app.AddPlugin(p)
	}
	app.pendingPlugins = nil

	app.wireStaticPluginHooks()
	return app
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

// Hub returns the realtime pub/sub hub (populated after Bootstrap).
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
// variables, including TRUSTED_PROXIES via cakehttp.ParseTrustedProxies.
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
	return cfg, nil
}

// Bootstrap configures security salt, base URL, database connection, mailer
// transport, cross-origin protection, jobs, realtime hub, and plugin hooks.
func (a *Application) Bootstrap(ctx context.Context) error {
	salt, err := utility.LoadOrCreateDevSalt("tmp/security-salt")
	if err != nil {
		return fmt.Errorf("security salt: %w", err)
	}
	utility.SetSalt(salt)

	baseURLEnv := "APP_FULL_BASE_URL"
	baseURL := os.Getenv("APP_FULL_BASE_URL")
	if baseURL == "" {
		if fallback := os.Getenv("APP_BASE_URL"); fallback != "" {
			baseURL = fallback
			baseURLEnv = "APP_BASE_URL"
		}
	}
	if err := routing.SetFullBaseURL(baseURL); err != nil {
		return fmt.Errorf("%s: %w", baseURLEnv, err)
	}

	if err := a.configureDatabase(); err != nil {
		return err
	}
	if err := a.configureMailer(); err != nil {
		return err
	}

	crossOrigin, err := cakehttp.NewCrossOriginProtectionMiddleware(cakehttp.CrossOriginProtectionConfig{
		TrustedOrigins: slices.Clone(a.trustedOrigins),
		SkipCheck:      a.shouldSkipCSRF,
	})
	if err != nil {
		return err
	}
	a.crossOriginMW = crossOrigin

	if err := a.BaseApplication.Bootstrap(ctx); err != nil {
		return err
	}

	a.wireStaticPluginHooks()
	return a.wireRuntimePluginHooks(ctx)
}

func (a *Application) configureDatabase() error {
	if slices.Contains(datasource.Configured(), "default") {
		return nil
	}
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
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
	return datasource.SetConfig("default", cfg)
}

func (a *Application) configureMailer() error {
	if a.customMailer && a.mailerTransport != nil {
		a.transportFactory.Drop("default")
		return a.transportFactory.SetConfig("default", a.mailerTransport)
	}

	if mailURL := strings.TrimSpace(os.Getenv("MAILER_URL")); mailURL != "" {
		a.transportFactory.Drop("default")
		if err := a.transportFactory.SetConfig("default", mailURL); err != nil {
			return fmt.Errorf("MAILER_URL: %w", err)
		}
		tr, err := a.transportFactory.Get("default")
		if err != nil {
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

func (a *Application) wireStaticPluginHooks() {
	plugins := a.Plugins()
	for p := range plugins.With(core.HookBootstrap) {
		name := p.Name()
		if !a.wiredTemplates[name] {
			if tp, ok := p.(TemplatesPlugin); ok {
				if tplName, fsys := tp.Templates(); tplName != "" && fsys != nil {
					a.templates.AddPluginTemplates(tplName, fsys)
				}
			}
			a.wiredTemplates[name] = true
		}
		if !a.wiredControllers[name] {
			if cp, ok := p.(ControllersPlugin); ok {
				cp.RegisterControllers(a.controllers)
			}
			a.wiredControllers[name] = true
		}
		if !a.wiredMigrations[name] {
			if mp, ok := p.(MigrationsPlugin); ok {
				mp.RegisterMigrations(a.migrations)
			}
			a.wiredMigrations[name] = true
		}
	}

	routeBuilder := routing.NewRouteBuilder(a.routes, "/", nil)
	for p := range plugins.With(core.HookRoutes) {
		name := p.Name()
		if a.wiredRoutes[name] {
			continue
		}
		if rp, ok := p.(routing.RoutesPlugin); ok {
			rp.Routes(routeBuilder)
		}
		a.wiredRoutes[name] = true
	}
}

func (a *Application) wireRuntimePluginHooks(ctx context.Context) error {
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

	for p := range a.Plugins().With(core.HookJobs) {
		name := p.Name()
		if a.wiredJobs[name] {
			continue
		}
		if jp, ok := p.(JobsPlugin); ok {
			if err := jp.RegisterJobs(a.jobQueue, a.jobRegistry, a.jobScheduler); err != nil {
				return fmt.Errorf("plugin %s: jobs: %w", name, err)
			}
		}
		a.wiredJobs[name] = true
	}

	if a.hub == nil {
		useDBPoll := a.useDBPoll || strings.EqualFold(strings.TrimSpace(os.Getenv("REALTIME_BROKER")), "dbpoll")
		if useDBPoll {
			broker, err := realtime.NewDBPollBroker(ctx, conn, append([]realtime.DBPollOption{realtime.WithDBPollLogger(a.logger)}, a.dbPollOpts...)...)
			if err != nil {
				return err
			}
			a.hub = realtime.NewHub(realtime.WithBroker(broker), realtime.WithLogger(a.logger))
		} else {
			a.hub = realtime.NewHub(realtime.WithBroker(realtime.NewMemoryBroker()), realtime.WithLogger(a.logger))
		}
	}

	for p := range a.Plugins().With(core.HookRealtime) {
		name := p.Name()
		if a.wiredRealtime[name] {
			continue
		}
		if rp, ok := p.(RealtimePlugin); ok {
			if err := rp.RegisterRealtime(a.hub); err != nil {
				return fmt.Errorf("plugin %s: realtime: %w", name, err)
			}
		}
		a.wiredRealtime[name] = true
	}
	return nil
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
	if req == nil || len(a.csrfExemptPaths) == 0 {
		return false
	}
	return a.csrfExemptPaths[req.Path()]
}

// Console registers default GoCake commands, jobs commands, and embedded-worker
// aware `server` command.
func (a *Application) Console(commands *console.CommandCollection) *console.CommandCollection {
	command.AddDefaultCommands(commands, a, a.routes, a.migrations)
	var conn *database.Connection
	if a.jobQueue != nil {
		conn, _ = a.dbConnection()
	}
	command.AddJobsCommands(commands, conn, a.jobRegistry, a.jobScheduler)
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
	crossOrigin := a.crossOriginMW
	if crossOrigin == nil {
		crossOrigin, _ = cakehttp.NewCrossOriginProtectionMiddleware(cakehttp.CrossOriginProtectionConfig{
			TrustedOrigins: slices.Clone(a.trustedOrigins),
			SkipCheck:      a.shouldSkipCSRF,
		})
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
		"frame-ancestors": {Self: true},
	}, cakehttp.CspConfig{
		ScriptNonce: true,
	})

	csrf := cakehttp.NewCsrfProtectionMiddleware(cakehttp.DevCsrfConfig(cakehttp.CsrfConfig{
		HTTPOnly:  true,
		SkipCheck: a.shouldSkipCSRF,
	}))

	return queue.Add(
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
		csp,
		cakeerror.NewMiddleware(cakeerror.Config{
			Templates: a.templates,
			Debug:     a.debug,
			Logger:    a.logger,
		}),
		routing.NewAssetMiddleware(webroot.FS, routing.AssetOptions{}),
		cakehttp.NewBodyParserMiddleware(cakehttp.BodyParserConfig{}),
		crossOrigin,
		csrf,
		routing.NewRoutingMiddleware(a.routes),
	)
}

// Close releases background resources owned by the application (such as the
// realtime hub).
func (a *Application) Close() error {
	if a.hub != nil {
		return a.hub.Close()
	}
	return nil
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
	if !c.app.shouldRunEmbeddedWorker(ctx) {
		return c.srv.Execute(ctx, args, io)
	}
	conn, err := c.app.dbConnection()
	if err != nil {
		return console.CodeError, err
	}
	workerCtx, cancelWorker := context.WithCancel(ctx)
	defer cancelWorker()

	errCh := make(chan error, 1)
	go func() {
		errCh <- jobs.RunEmbedded(
			workerCtx,
			conn,
			c.app.jobRegistry,
			c.app.jobScheduler,
			jobs.WithLogger(c.app.logger),
		)
	}()

	code, execErr := c.srv.Execute(ctx, args, io)
	cancelWorker()
	workerErr := <-errCh
	if execErr != nil {
		return code, execErr
	}
	if workerErr != nil && !errors.Is(workerErr, context.Canceled) {
		return console.CodeError, workerErr
	}
	return code, nil
}

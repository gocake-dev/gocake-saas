package app_test

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/command"
	"github.com/gocake-dev/gocake/console"
	"github.com/gocake-dev/gocake/console/consoletest"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/core"
	"github.com/gocake-dev/gocake/database"
	"github.com/gocake-dev/gocake/datasource"
	"github.com/gocake-dev/gocake/jobs"
	"github.com/gocake-dev/gocake/mailer"
	"github.com/gocake-dev/gocake/migrations"
	"github.com/gocake-dev/gocake/realtime"
	"github.com/gocake-dev/gocake/routing"
	"github.com/gocake-dev/gocake/view"

	"github.com/gocake-dev/gocake-saas/internal/app"
	"github.com/gocake-dev/gocake-saas/plugins/activity"
	"github.com/gocake-dev/gocake-saas/plugins/admin"
	"github.com/gocake-dev/gocake-saas/plugins/auth"
	"github.com/gocake-dev/gocake-saas/plugins/billing"
	"github.com/gocake-dev/gocake-saas/plugins/tenancy"
	"github.com/gocake-dev/gocake-saas/testutil"
)

var (
	scriptNonceRe  = regexp.MustCompile(`<script[^>]+src="/js/htmx\.min\.js"[^>]+nonce="([^"]+)"`)
	hxHeadersRe    = regexp.MustCompile(`hx-headers='([^']+)'`)
	appCSRFInputRe = regexp.MustCompile(`name="_csrfToken"\s+value="([^"]+)"`)
)

// testEchoPlugin exercises every extractable plugin interface in internal/app.
type testEchoPlugin struct {
	*core.BasePlugin
	jobRan     chan string
	rtReceived chan string

	mu    sync.Mutex
	order []string
}

var (
	_ core.ServicesPlugin   = (*testEchoPlugin)(nil)
	_ core.BootstrapPlugin  = (*testEchoPlugin)(nil)
	_ app.MigrationsPlugin  = (*testEchoPlugin)(nil)
	_ app.TemplatesPlugin   = (*testEchoPlugin)(nil)
	_ app.ControllersPlugin = (*testEchoPlugin)(nil)
	_ routing.RoutesPlugin  = (*testEchoPlugin)(nil)
	_ app.JobsPlugin        = (*testEchoPlugin)(nil)
	_ app.RealtimePlugin    = (*testEchoPlugin)(nil)
)

func newTestEchoPlugin(hooks map[core.Hook]bool) *testEchoPlugin {
	return &testEchoPlugin{
		BasePlugin: core.NewBasePlugin(core.PluginOptions{
			Name:  "Echo",
			Hooks: hooks,
		}),
		jobRan:     make(chan string, 4),
		rtReceived: make(chan string, 4),
	}
}

func (p *testEchoPlugin) record(step string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.order = append(p.order, step)
}

func (p *testEchoPlugin) hookOrder() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.order)
}

func (p *testEchoPlugin) Services(_ context.Context, _ *core.Container) error {
	p.record("Services")
	return nil
}

func (p *testEchoPlugin) Bootstrap(_ context.Context, _ *core.PluginCollection) error {
	p.record("Bootstrap")
	return nil
}

func (p *testEchoPlugin) RegisterMigrations(src *migrations.Source) {
	src.Add(20260110000000, &createTestNotesMigration{})
}

func (p *testEchoPlugin) Templates() (string, fs.FS) {
	return "Echo", fstest.MapFS{
		"Echo/ping.html": &fstest.MapFile{Data: []byte(`<p class="echo-ok">pong</p>`)},
	}
}

func (p *testEchoPlugin) RegisterControllers(factory *controller.Factory) {
	factory.Register("Echo", func() controller.Controller {
		return &echoController{}
	})
}

func (p *testEchoPlugin) Routes(routes *routing.RouteBuilder) {
	routes.Connect("/echo", map[string]string{"controller": "Echo", "action": "ping"}, routing.RouteOptions{})
	routes.Connect("/api/ping", map[string]string{"controller": "Echo", "action": "ping"}, routing.RouteOptions{Methods: []string{"POST"}})
	routes.Connect("/webhooks/test", map[string]string{"controller": "Echo", "action": "webhook"}, routing.RouteOptions{})
	routes.Connect("/session-test", map[string]string{"controller": "Echo", "action": "sessionTest"}, routing.RouteOptions{})
}

func (p *testEchoPlugin) RegisterJobs(_ *jobs.Queue, reg *jobs.Registry, _ *jobs.Scheduler) error {
	p.record("RegisterJobs")
	jobs.Register(reg, "echo.ping", func(_ context.Context, payload map[string]string) error {
		p.jobRan <- payload["msg"]
		return nil
	})
	return nil
}

func (p *testEchoPlugin) RegisterRealtime(hub *realtime.Hub) error {
	p.record("RegisterRealtime")
	ch, unsub, err := hub.Subscribe(context.Background(), "echo:events")
	if err != nil {
		return err
	}
	go func() {
		defer unsub()
		for ev := range ch {
			p.rtReceived <- ev.Name
			return
		}
	}()
	return nil
}

type createTestNotesMigration struct {
	migrations.BaseMigration
}

func (m *createTestNotesMigration) Change(ctx context.Context) error {
	return m.Table("test_notes", nil).
		AddColumn("body", migrations.TypeString, migrations.Options{"limit": 120, "null": false}).
		Create(ctx)
}

type echoController struct {
	controller.BaseController
}

func (c *echoController) Ping(_ context.Context) error {
	if err := c.Request().AllowMethod(http.MethodPost); err != nil {
		return err
	}
	c.DisableAutoRender()
	c.Response().SetStatus(http.StatusOK).SetBody("pong")
	return nil
}

func (c *echoController) Webhook(_ context.Context) error {
	if err := c.Request().AllowMethod(http.MethodPost); err != nil {
		return err
	}
	c.DisableAutoRender()
	c.Response().SetStatus(http.StatusOK).SetBody("webhook-ok")
	return nil
}

func (c *echoController) SessionTest(_ context.Context) error {
	c.Request().Session().Write("user", "alice")
	c.DisableAutoRender()
	c.Response().SetStatus(http.StatusOK).SetBody("session-ok")
	return nil
}

func newTestApp(t *testing.T, opts ...app.Option) *app.Application {
	t.Helper()
	base := []app.Option{
		app.WithLogger(slog.New(slog.DiscardHandler)),
		app.WithAllowDevBillingInProd(),
	}
	a, err := app.New(append(base, opts...)...)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

func TestApplicationEndToEndMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		testutil.SetDefaultDSN(t, dsn)
		t.Setenv("SECURITY_SALT", testValidProdSalt)
		t.Setenv("APP_FULL_BASE_URL", "http://127.0.0.1")

		// Run from an empty directory to prove embed.FS serves templates & webroot with no disk files.
		t.Chdir(t.TempDir())

		memMailer := mailer.NewMemoryTransport()
		plug := newTestEchoPlugin(nil)
		a := newTestApp(t,
			app.WithAppName("Acme SaaS"),
			app.WithPlugins(plug),
			app.WithMailerTransport(memMailer),
			app.WithCSRFExemptPaths("/webhooks/test"),
		)

		runCLI := func(args ...string) string {
			t.Helper()
			datasource.Drop("default")
			out := consoletest.NewStubOutput()
			errOut := consoletest.NewStubOutput()
			cio := console.NewConsoleIo(out, errOut, nil)
			code, err := console.NewCommandRunner(a, "cake").Run(context.Background(), append([]string{"cake"}, args...), cio)
			if err != nil || code != console.CodeSuccess {
				t.Fatalf("%s: cake %s: code=%d err=%v out=%s errOut=%s", dialect, strings.Join(args, " "), code, err, out.Output(), errOut.Output())
			}
			return out.Output()
		}

		migrateOut := runCLI("migrations", "migrate", "--no-lock")
		if !strings.Contains(migrateOut, "CreateJobsTable") || !strings.Contains(migrateOut, "CreateRealtimeEventsTable") {
			t.Fatalf("%s: unexpected migrate output:\n%s", dialect, migrateOut)
		}

		inspectOut := runCLI("inspect", "--json")
		var report command.InspectReport
		if err := json.Unmarshal([]byte(inspectOut), &report); err != nil {
			t.Fatalf("%s: invalid inspect JSON: %v\n%s", dialect, err, inspectOut)
		}
		if !report.Migrations.DBReachable || len(report.Migrations.Applied) != 15 || len(report.Migrations.Pending) != 0 {
			t.Fatalf("%s: unexpected migration state: %+v", dialect, report.Migrations)
		}

		datasource.Drop("default")
		if err := a.Bootstrap(context.Background()); err != nil {
			t.Fatalf("%s: Bootstrap: %v", dialect, err)
		}
		if err := a.InitRealtime(context.Background()); err != nil {
			t.Fatalf("%s: InitRealtime: %v", dialect, err)
		}

		srvCfg, err := a.ServerConfig()
		if err != nil {
			t.Fatalf("%s: ServerConfig: %v", dialect, err)
		}
		srv := httptest.NewServer(cakehttp.NewServer(a, srvCfg, slog.New(slog.DiscardHandler)))
		defer srv.Close()

		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Jar: jar}

		// 1. GET / renders layout with CSP nonce, form-action 'self', CSRF hx-headers, and no unsafe-eval.
		resp1, body1 := mustGet(t, client, srv.URL+"/")
		if resp1.StatusCode != http.StatusOK {
			t.Fatalf("%s: GET /: status=%d body=%s", dialect, resp1.StatusCode, body1)
		}
		csp1 := resp1.Header.Get("Content-Security-Policy")
		if strings.Contains(csp1, "unsafe-eval") {
			t.Fatalf("%s: CSP contains unsafe-eval: %q", dialect, csp1)
		}
		if !strings.Contains(csp1, "form-action 'self'") {
			t.Fatalf("%s: CSP missing form-action 'self': %q", dialect, csp1)
		}
		if !strings.Contains(csp1, "script-src 'self' 'nonce-") || strings.Contains(csp1, "script-src 'self' 'unsafe-inline'") {
			t.Fatalf("%s: unexpected script-src in CSP: %q", dialect, csp1)
		}
		nonceMatch1 := scriptNonceRe.FindStringSubmatch(body1)
		if len(nonceMatch1) != 2 || nonceMatch1[1] == "" {
			t.Fatalf("%s: missing script nonce in HTML body:\n%s", dialect, body1)
		}
		nonce1 := html.UnescapeString(nonceMatch1[1])
		if !strings.Contains(csp1, "'nonce-"+nonce1+"'") {
			t.Fatalf("%s: script nonce %q missing from CSP header %q", dialect, nonce1, csp1)
		}
		if !strings.Contains(body1, "Acme SaaS") {
			t.Fatalf("%s: expected appName in landing page body", dialect)
		}
		if !strings.Contains(body1, `/auth/login`) || !strings.Contains(body1, `/auth/register`) {
			t.Fatalf("%s: expected logged-out nav to contain /auth/login and /auth/register:\n%s", dialect, body1)
		}

		hxMatch := hxHeadersRe.FindStringSubmatch(body1)
		if len(hxMatch) != 2 {
			t.Fatalf("%s: missing hx-headers attribute in body:\n%s", dialect, body1)
		}
		var hxHeaders map[string]string
		if err := json.Unmarshal([]byte(html.UnescapeString(hxMatch[1])), &hxHeaders); err != nil {
			t.Fatalf("%s: invalid hx-headers JSON %q: %v", dialect, hxMatch[1], err)
		}
		csrfToken := hxHeaders["X-CSRF-Token"]
		if csrfToken == "" {
			t.Fatalf("%s: empty X-CSRF-Token in hx-headers", dialect)
		}

		// Second GET / must mint a distinct per-request CSP nonce.
		_, body2 := mustGet(t, client, srv.URL+"/")
		nonceMatch2 := scriptNonceRe.FindStringSubmatch(body2)
		if len(nonceMatch2) != 2 || html.UnescapeString(nonceMatch2[1]) == nonce1 {
			t.Fatalf("%s: expected distinct per-request nonces, got %q and %q", dialect, nonce1, nonceMatch2)
		}

		// 2. Health and readiness endpoints.
		healthResp, healthBody := mustGet(t, client, srv.URL+"/healthz")
		if healthResp.StatusCode != http.StatusOK || strings.TrimSpace(healthBody) != `{"status":"ok"}` {
			t.Fatalf("%s: GET /healthz = %d %s", dialect, healthResp.StatusCode, healthBody)
		}
		readyResp, readyBody := mustGet(t, client, srv.URL+"/readyz")
		if readyResp.StatusCode != http.StatusOK {
			t.Fatalf("%s: GET /readyz = %d %s", dialect, readyResp.StatusCode, readyBody)
		}
		var readyPayload struct {
			Status string            `json:"status"`
			Checks map[string]string `json:"checks"`
		}
		if err := json.Unmarshal([]byte(readyBody), &readyPayload); err != nil {
			t.Fatalf("%s: invalid /readyz JSON: %v", dialect, err)
		}
		if readyPayload.Status != "ok" || readyPayload.Checks["database"] != "ok" {
			t.Fatalf("%s: unexpected /readyz payload: %+v", dialect, readyPayload)
		}

		// 3. Embedded static assets serve 200 OK from embed.FS with no disk webroot.
		jsResp, jsBody := mustGet(t, client, srv.URL+"/js/htmx.min.js")
		if jsResp.StatusCode != http.StatusOK || !strings.Contains(jsBody, "htmx") {
			t.Fatalf("%s: GET /js/htmx.min.js = %d len=%d", dialect, jsResp.StatusCode, len(jsBody))
		}
		cssResp, cssBody := mustGet(t, client, srv.URL+"/css/app.css")
		if cssResp.StatusCode != http.StatusOK || !strings.Contains(cssBody, ".htmx-indicator") {
			t.Fatalf("%s: GET /css/app.css = %d len=%d", dialect, cssResp.StatusCode, len(cssBody))
		}

		// 4. CSRF & Cross-Origin protection.
		noCSRFRsp, _ := mustPost(t, client, srv.URL+"/echo", nil)
		if noCSRFRsp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: POST without CSRF token: status=%d, want 403", dialect, noCSRFRsp.StatusCode)
		}

		crossSiteResp, _ := mustPost(t, client, srv.URL+"/echo", map[string]string{
			"X-CSRF-Token":   csrfToken,
			"Sec-Fetch-Site": "cross-site",
		})
		if crossSiteResp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: cross-site POST: status=%d, want 403", dialect, crossSiteResp.StatusCode)
		}

		okPostResp, okPostBody := mustPost(t, client, srv.URL+"/echo", map[string]string{
			"X-CSRF-Token":   csrfToken,
			"Sec-Fetch-Site": "same-origin",
		})
		if okPostResp.StatusCode != http.StatusOK || okPostBody != "pong" {
			t.Fatalf("%s: POST with X-CSRF-Token: status=%d body=%q", dialect, okPostResp.StatusCode, okPostBody)
		}

		// Exact-path SkipCheck allows exempt webhook endpoint and rejects traversal/prefix tricks.
		whResp, whBody := mustPost(t, client, srv.URL+"/webhooks/test", map[string]string{
			"Sec-Fetch-Site": "cross-site",
		})
		if whResp.StatusCode != http.StatusOK || whBody != "webhook-ok" {
			t.Fatalf("%s: exempt webhook POST: status=%d body=%q", dialect, whResp.StatusCode, whBody)
		}
		traversalResp, _ := mustPost(t, client, srv.URL+"/webhooks/test/../echo", nil)
		if traversalResp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: traversal path should require CSRF (403), got %d", dialect, traversalResp.StatusCode)
		}

		// /api/* CSRF & CrossOriginProtection skip applies ONLY with Authorization: Bearer ... and no path traversal.
		apiNoBearer, _ := mustPost(t, client, srv.URL+"/api/ping", map[string]string{
			"Sec-Fetch-Site": "cross-site",
		})
		if apiNoBearer.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: POST /api/ping without Bearer token = %d, want 403", dialect, apiNoBearer.StatusCode)
		}
		apiBadBearer, apiBadBody := mustPost(t, client, srv.URL+"/api/ping", map[string]string{
			"Authorization":  "Bearer invalid-token-123",
			"Sec-Fetch-Site": "cross-site",
		})
		if apiBadBearer.StatusCode != http.StatusUnauthorized || !strings.Contains(apiBadBearer.Header.Get("Content-Type"), "application/json") {
			t.Fatalf("%s: POST /api/ping with invalid Bearer = (%d, %q, %s), want 401 JSON", dialect, apiBadBearer.StatusCode, apiBadBearer.Header.Get("Content-Type"), apiBadBody)
		}
		apiTraversal, _ := mustPost(t, client, srv.URL+"/api/../echo", map[string]string{
			"Authorization": "Bearer some-token-123",
		})
		if apiTraversal.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: POST /api/../echo traversal = %d, want 403", dialect, apiTraversal.StatusCode)
		}

		// 5. Jobs + Mailer + Realtime integration across DB dialects.
		msg, err := mailer.NewMessage()
		if err != nil {
			t.Fatalf("%s: NewMessage: %v", dialect, err)
		}
		if _, err := msg.SetFrom("noreply@example.com"); err != nil {
			t.Fatalf("%s: SetFrom: %v", dialect, err)
		}
		if _, err := msg.SetTo("user@example.com"); err != nil {
			t.Fatalf("%s: SetTo: %v", dialect, err)
		}
		msg.SetSubject("Welcome")
		if _, err := msg.SetBody(map[string]string{mailer.MessageText: "Hello from GoCake SaaS"}); err != nil {
			t.Fatalf("%s: SetBody: %v", dialect, err)
		}
		if _, err := mailer.DeliverLater(context.Background(), a.JobQueue(), msg); err != nil {
			t.Fatalf("%s: DeliverLater: %v", dialect, err)
		}
		if _, err := a.JobQueue().Enqueue(context.Background(), "echo.ping", map[string]string{"msg": "hi"}); err != nil {
			t.Fatalf("%s: Enqueue: %v", dialect, err)
		}
		rawConn, err := datasource.Get("default")
		if err != nil {
			t.Fatal(err)
		}
		conn := rawConn.(*database.Connection)
		processed, err := jobs.RunAllPending(context.Background(), conn, a.JobRegistry())
		if err != nil || processed != 2 {
			t.Fatalf("%s: RunAllPending = (%d, %v), want (2, nil)", dialect, processed, err)
		}
		memMailer.AssertSent(t)
		select {
		case gotMsg := <-plug.jobRan:
			if gotMsg != "hi" {
				t.Fatalf("%s: job payload = %q, want hi", dialect, gotMsg)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: timed out waiting for echo.ping job", dialect)
		}

		if err := a.Hub().Publish(context.Background(), "echo:events", realtime.Event{Name: "ping.created"}); err != nil {
			t.Fatalf("%s: Hub.Publish: %v", dialect, err)
		}
		select {
		case gotEv := <-plug.rtReceived:
			if gotEv != "ping.created" {
				t.Fatalf("%s: realtime event = %q, want ping.created", dialect, gotEv)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: timed out waiting for realtime event", dialect)
		}
	})
}

func TestReadyzHidesDBErrorDetails(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "broken.sqlite")
	testutil.SetDefaultDSN(t, "sqlite:///"+dbPath)
	t.Setenv("SECURITY_SALT", testValidProdSalt)

	a := newTestApp(t)
	if err := a.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	// Drop the configured datasource so pingDB returns a detailed missing-config error.
	datasource.Drop("default")

	srv := httptest.NewServer(cakehttp.NewServer(a, cakehttp.ServerConfig{}, slog.New(slog.DiscardHandler)))
	defer srv.Close()

	resp, body := mustGet(t, srv.Client(), srv.URL+"/readyz")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz on broken DB: status=%d body=%s", resp.StatusCode, body)
	}
	var payload struct {
		Status string            `json:"status"`
		Checks map[string]string `json:"checks"`
	}
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if payload.Status != "unhealthy" || payload.Checks["database"] != "unhealthy" {
		t.Fatalf("unexpected /readyz unhealthy payload: %+v", payload)
	}
	for _, leaked := range []string{"datasource", "default", "error:", "sqlite"} {
		if strings.Contains(strings.ToLower(body), leaked) {
			t.Fatalf("/readyz leaked raw error fragment %q in body: %s", leaked, body)
		}
	}
}

func TestBaseURLEnvAndServerConfig(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "config.sqlite")
	testutil.SetDefaultDSN(t, "sqlite:///"+dbPath)
	t.Setenv("SECURITY_SALT", testValidProdSalt)
	t.Cleanup(func() {
		_ = routing.SetFullBaseURL("")
	})

	a := newTestApp(t)

	t.Setenv("APP_FULL_BASE_URL", "https://full.example.com")
	t.Setenv("APP_BASE_URL", "https://legacy.example.com")
	if err := a.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap with APP_FULL_BASE_URL: %v", err)
	}
	if got := routing.FullBaseURL(); got != "https://full.example.com" {
		t.Fatalf("FullBaseURL = %q, want https://full.example.com", got)
	}

	datasource.Drop("default")
	t.Setenv("APP_FULL_BASE_URL", "")
	t.Setenv("APP_BASE_URL", "https://legacy.example.com")
	if err := a.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap fallback APP_BASE_URL: %v", err)
	}
	if got := routing.FullBaseURL(); got != "https://legacy.example.com" {
		t.Fatalf("FullBaseURL fallback = %q, want https://legacy.example.com", got)
	}

	t.Setenv("TRUSTED_PROXIES", "10.0.0.0/8, 192.168.1.10")
	cfg, err := a.ServerConfig()
	if err != nil {
		t.Fatalf("ServerConfig valid TRUSTED_PROXIES: %v", err)
	}
	if len(cfg.TrustedProxies) != 2 {
		t.Fatalf("len(TrustedProxies) = %d, want 2", len(cfg.TrustedProxies))
	}

	t.Setenv("TRUSTED_PROXIES", "not-an-ip")
	if _, err := a.ServerConfig(); err == nil {
		t.Fatal("expected error for invalid TRUSTED_PROXIES")
	}
}

func TestDBPollBrokerAndPluginHelpers(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "dbpoll.sqlite")
	testutil.SetDefaultDSN(t, "sqlite:///"+dbPath)
	t.Setenv("SECURITY_SALT", testValidProdSalt)

	a := newTestApp(t, app.WithDBPollBroker(realtime.WithDBPollEnsureSchema(true)))
	if err := a.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if a.Hub() != nil {
		t.Fatal("expected Hub() to be nil after Bootstrap until InitRealtime is called")
	}
	if err := a.InitRealtime(context.Background()); err != nil {
		t.Fatalf("InitRealtime with DBPollBroker: %v", err)
	}

	ch, unsub, err := a.Hub().Subscribe(context.Background(), "tenant:1")
	if err != nil {
		t.Fatalf("Hub.Subscribe: %v", err)
	}
	defer unsub()

	if err := a.Hub().Publish(context.Background(), "tenant:1", realtime.Event{Name: "invoice.paid"}); err != nil {
		t.Fatalf("Hub.Publish: %v", err)
	}
	select {
	case ev := <-ch:
		if ev.Name != "invoice.paid" {
			t.Fatalf("event name = %q, want invoice.paid", ev.Name)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for DBPollBroker event")
	}

	// Verify standalone plugin runner helpers respect disabled hooks.
	disabled := newTestEchoPlugin(map[core.Hook]bool{
		core.HookBootstrap: false,
		core.HookJobs:      false,
		core.HookRealtime:  false,
	})
	pc := core.NewPluginCollection(core.AppConfig())
	if err := pc.Add(disabled); err != nil {
		t.Fatal(err)
	}
	src := migrations.NewSource()
	app.PluginMigrations(pc, src)
	if len(src.Migrations()) != 0 {
		t.Fatalf("expected 0 migrations when HookBootstrap disabled, got %d", len(src.Migrations()))
	}
	tmpl := view.NewTemplates(fstest.MapFS{}, false)
	app.PluginTemplates(pc, tmpl)
	if tmpl.HasTemplate("Echo/ping") {
		t.Fatal("expected Echo plugin templates not registered when HookBootstrap disabled")
	}
	reg := jobs.NewRegistry()
	if err := app.PluginJobs(pc, nil, reg, nil); err != nil {
		t.Fatal(err)
	}
	if reg.Has("echo.ping") {
		t.Fatal("expected echo.ping job not registered when HookJobs disabled")
	}
	if err := app.PluginRealtime(pc, a.Hub()); err != nil {
		t.Fatal(err)
	}
}

func TestMigrationsMigrateWithDBPollOnFreshSQLite(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "fresh-dbpoll.sqlite")
	testutil.SetDefaultDSN(t, "sqlite:///"+dbPath)
	t.Setenv("REALTIME_BROKER", "dbpoll")

	a := newTestApp(t, app.WithSecuritySalt(testValidProdSalt))

	out := consoletest.NewStubOutput()
	errOut := consoletest.NewStubOutput()
	cio := console.NewConsoleIo(out, errOut, nil)
	code, err := console.NewCommandRunner(a, "cake").Run(
		context.Background(),
		[]string{"cake", "migrations", "migrate", "--no-lock"},
		cio,
	)
	if err != nil || code != console.CodeSuccess {
		t.Fatalf("cake migrations migrate with REALTIME_BROKER=dbpoll: code=%d err=%v out=%s errOut=%s", code, err, out.Output(), errOut.Output())
	}
	if !strings.Contains(out.Output(), "CreateRealtimeEventsTable") {
		t.Fatalf("expected CreateRealtimeEventsTable in output:\n%s", out.Output())
	}
	if a.Hub() != nil {
		t.Fatal("expected Hub() to remain nil after CLI migrations migrate")
	}

	// After migrations create gocake_realtime_events, InitRealtime starts DBPollBroker cleanly.
	if err := a.InitRealtime(context.Background()); err != nil {
		t.Fatalf("InitRealtime after migrations: %v", err)
	}
	if a.Hub() == nil {
		t.Fatal("expected non-nil Hub after InitRealtime")
	}
	if _, ok := a.Hub().Broker().(*realtime.DBPollBroker); !ok {
		t.Fatalf("expected *realtime.DBPollBroker, got %T", a.Hub().Broker())
	}
	ch, unsub, err := a.Hub().Subscribe(context.Background(), "orders:1")
	if err != nil {
		t.Fatalf("Hub.Subscribe: %v", err)
	}
	defer unsub()
	if err := a.Hub().Publish(context.Background(), "orders:1", realtime.Event{Name: "order.created"}); err != nil {
		t.Fatalf("Hub.Publish: %v", err)
	}
	select {
	case ev := <-ch:
		if ev.Name != "order.created" {
			t.Fatalf("event name = %q, want order.created", ev.Name)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for DBPollBroker event after migrations")
	}
}

type recordingHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *recordingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *recordingHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r.Clone())
	return nil
}
func (h *recordingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *recordingHandler) WithGroup(string) slog.Handler      { return h }

func TestDefaultLoggerDoesNotDiscardErrors(t *testing.T) {
	orig := slog.Default()
	rec := &recordingHandler{}
	slog.SetDefault(slog.New(rec))
	t.Cleanup(func() { slog.SetDefault(orig) })

	a, err := app.New(
		app.WithSecuritySalt(testValidProdSalt),
		app.WithAllowDevBillingInProd(),
	)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })

	a.Logger().Error("boom", "code", 500)

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.records) != 1 || rec.records[0].Message != "boom" {
		t.Fatalf("expected error log to reach slog.Default(), got %+v", rec.records)
	}
}

func TestSecuritySaltProductionGuard(t *testing.T) {
	tmpDir := t.TempDir()
	t.Chdir(tmpDir)
	t.Setenv("SECURITY_SALT", "")
	t.Setenv("GOCAKE_DEV_PORT", "")

	// DEBUG=false with empty SECURITY_SALT must return an explicit error and never write tmp/security-salt.
	t.Setenv("DEBUG", "false")
	if _, err := app.New(); err == nil {
		t.Fatal("expected New() with DEBUG=false and empty SECURITY_SALT to return an error")
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "tmp", "security-salt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("tmp/security-salt must not be created when DEBUG=false (stat err=%v)", err)
	}

	// Empty DEBUG also defaults to false.
	t.Setenv("DEBUG", "")
	if _, err := app.New(); err == nil {
		t.Fatal("expected New() with unset DEBUG and empty SECURITY_SALT to return an error")
	}

	// Weak/short/placeholder salts must ALSO fail closed when DEBUG=false.
	for _, weakSalt := range []string{
		"short-salt",
		"test-salt-at-least-32-characters-long-for-hmac-99",
		"replace-with-at-least-32-random-bytes",
	} {
		t.Setenv("SECURITY_SALT", weakSalt)
		if _, err := app.New(app.WithAllowDevBillingInProd()); err == nil {
			t.Fatalf("expected weak salt %q rejected in DEBUG=false", weakSalt)
		}
		if _, err := app.New(app.WithSecuritySalt(weakSalt), app.WithAllowDevBillingInProd()); err == nil {
			t.Fatalf("expected weak explicit WithSecuritySalt(%q) rejected in DEBUG=false", weakSalt)
		}
	}
	t.Setenv("SECURITY_SALT", "")

	// Explicit WithSecuritySalt succeeds in DEBUG=false without writing tmp/security-salt.
	a, err := app.New(
		app.WithSecuritySalt(testValidProdSalt),
		app.WithAllowDevBillingInProd(),
	)
	if err != nil {
		t.Fatalf("New with WithSecuritySalt: %v", err)
	}
	testutil.SetDefaultDSN(t, "sqlite:///"+filepath.Join(tmpDir, "salt-opt.sqlite"))
	if err := a.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap with WithSecuritySalt: %v", err)
	}
	_ = a.Close()
	if _, err := os.Stat(filepath.Join(tmpDir, "tmp", "security-salt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("tmp/security-salt must not be created with WithSecuritySalt (stat err=%v)", err)
	}

	// DEBUG=true permits dev salt creation.
	t.Setenv("DEBUG", "true")
	devApp, err := app.New()
	if err != nil {
		t.Fatalf("New with DEBUG=true: %v", err)
	}
	t.Cleanup(func() { _ = devApp.Close() })
	if err := devApp.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap with DEBUG=true: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "tmp", "security-salt")); err != nil {
		t.Fatalf("expected tmp/security-salt in DEBUG=true mode: %v", err)
	}

	// GOCAKE_DEV_PORT != "" permits dev fallback even when DEBUG=false.
	t.Setenv("DEBUG", "false")
	t.Setenv("GOCAKE_DEV_PORT", "8765")
	devPortApp, err := app.New(app.WithAllowDevBillingInProd())
	if err != nil {
		t.Fatalf("New with GOCAKE_DEV_PORT: %v", err)
	}
	_ = devPortApp.Close()
}

func TestAddPluginErrorsHookOrderingAndMiddlewareSafety(t *testing.T) {
	// Duplicate plugin names must fail loudly in New.
	p1 := newTestEchoPlugin(nil)
	p2 := newTestEchoPlugin(nil)
	if _, err := app.New(
		app.WithSecuritySalt(testValidProdSalt),
		app.WithAllowDevBillingInProd(),
		app.WithPlugins(p1, p2),
	); err == nil || !errors.Is(err, core.ErrPluginExists) {
		t.Fatalf("expected ErrPluginExists on duplicate plugins, got %v", err)
	}

	// Invalid trusted origin must fail in New instead of producing a nil middleware.
	if _, err := app.New(
		app.WithSecuritySalt(testValidProdSalt),
		app.WithAllowDevBillingInProd(),
		app.WithTrustedOrigins("not-a-valid-origin"),
	); err == nil {
		t.Fatal("expected error for invalid trusted origin in New")
	}

	// Services and Bootstrap hooks must run BEFORE RegisterJobs and RegisterRealtime.
	dbPath := filepath.Join(t.TempDir(), "order.sqlite")
	testutil.SetDefaultDSN(t, "sqlite:///"+dbPath)
	orderedPlug := newTestEchoPlugin(nil)
	a := newTestApp(t,
		app.WithSecuritySalt(testValidProdSalt),
		app.WithPlugins(orderedPlug),
	)
	if err := a.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if err := a.PluginBootstrap(context.Background()); err != nil {
		t.Fatalf("PluginBootstrap: %v", err)
	}
	// Repeating PluginBootstrap must be idempotent (HTTP Server.Run calls it per request).
	if err := a.PluginBootstrap(context.Background()); err != nil {
		t.Fatalf("second PluginBootstrap: %v", err)
	}
	if err := a.InitRealtime(context.Background()); err != nil {
		t.Fatalf("InitRealtime: %v", err)
	}
	wantOrder := []string{"Services", "Bootstrap", "RegisterJobs", "RegisterRealtime"}
	if got := orderedPlug.hookOrder(); !slices.Equal(got, wantOrder) {
		t.Fatalf("plugin hook order = %v, want %v", got, wantOrder)
	}

	// CLI runner lifecycle (`cake version`) must invoke plugin Bootstrap and Services exactly once,
	// even if PluginBootstrap is later invoked by `cake server` handling an HTTP request.
	cliPlug := newTestEchoPlugin(nil)
	cliApp := newTestApp(t,
		app.WithSecuritySalt(testValidProdSalt),
		app.WithPlugins(cliPlug),
	)
	cliOut := consoletest.NewStubOutput()
	cliErr := consoletest.NewStubOutput()
	cliIO := console.NewConsoleIo(cliOut, cliErr, nil)
	if code, err := console.NewCommandRunner(cliApp, "cake").Run(context.Background(), []string{"cake", "version"}, cliIO); err != nil || code != console.CodeSuccess {
		t.Fatalf("cake version failed (code=%d err=%v): %s", code, err, cliErr.Output())
	}
	if err := cliApp.PluginBootstrap(context.Background()); err != nil {
		t.Fatalf("post-CLI PluginBootstrap: %v", err)
	}
	cliHooks := cliPlug.hookOrder()
	bootCount, jobsCount := 0, 0
	bootIdx, jobsIdx := -1, -1
	for i, h := range cliHooks {
		switch h {
		case "Bootstrap":
			bootCount++
			bootIdx = i
		case "RegisterJobs":
			jobsCount++
			jobsIdx = i
		}
	}
	if bootCount != 1 || jobsCount != 1 || bootIdx < 0 || jobsIdx <= bootIdx {
		t.Fatalf("CLI plugin hook order = %v: want exactly 1 Bootstrap before 1 RegisterJobs", cliHooks)
	}
}

type syncStubOutput struct {
	mu sync.Mutex
	*consoletest.StubOutput
}

func (s *syncStubOutput) WriteLines(lines []string, newlines int) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.StubOutput.WriteLines(lines, newlines)
}

func (s *syncStubOutput) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Output()
}

type spySessionHandler struct {
	mu     sync.Mutex
	writes int
	inner  cakehttp.SessionHandler
}

func newSpySessionHandler() *spySessionHandler {
	return &spySessionHandler{inner: cakehttp.NewMemorySessionHandler()}
}

func (s *spySessionHandler) Read(ctx context.Context, id string) ([]byte, bool, error) {
	return s.inner.Read(ctx, id)
}

func (s *spySessionHandler) Write(ctx context.Context, id string, data []byte, w cakehttp.SessionWrite) error {
	s.mu.Lock()
	s.writes++
	s.mu.Unlock()
	return s.inner.Write(ctx, id, data, w)
}

func (s *spySessionHandler) Destroy(ctx context.Context, id string) error {
	return s.inner.Destroy(ctx, id)
}

func (s *spySessionHandler) GC(ctx context.Context, maxLifetime time.Duration) (int, error) {
	return s.inner.GC(ctx, maxLifetime)
}

func (s *spySessionHandler) writeCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writes
}

func TestServerCommandUsesServerConfigAndGracefulShutdown(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "server-cmd.sqlite")
	testutil.SetDefaultDSN(t, "sqlite:///"+dbPath)
	t.Setenv("DEBUG", "true")
	t.Setenv("SECURITY_SALT", testValidProdSalt)
	t.Setenv("TRUSTED_PROXIES", "127.0.0.1/32")
	t.Setenv("EMBEDDED_WORKER", "true")

	sessHandler := newSpySessionHandler()
	plug := newTestEchoPlugin(nil)
	a := newTestApp(t,
		app.WithPlugins(plug),
		app.WithSessionHandler(sessHandler),
	)

	// Migrate first so embedded worker and DBPoll/jobs tables exist.
	migOut := consoletest.NewStubOutput()
	code, err := console.NewCommandRunner(a, "cake").Run(
		context.Background(),
		[]string{"cake", "migrations", "migrate", "--no-lock"},
		console.NewConsoleIo(migOut, consoletest.NewStubOutput(), nil),
	)
	if err != nil || code != console.CodeSuccess {
		t.Fatalf("migrations migrate: code=%d err=%v", code, err)
	}

	out := &syncStubOutput{StubOutput: consoletest.NewStubOutput()}
	errOut := &syncStubOutput{StubOutput: consoletest.NewStubOutput()}
	cio := console.NewConsoleIo(out, errOut, nil)

	srvCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type runRes struct {
		code int
		err  error
	}
	done := make(chan runRes, 1)
	go func() {
		c, runErr := console.NewCommandRunner(a, "cake").Run(
			srvCtx,
			[]string{"cake", "server", "-H", "127.0.0.1", "-p", "0"},
			cio,
		)
		done <- runRes{code: c, err: runErr}
	}()

	var baseURL string
	re := regexp.MustCompile(`running at (http://[^ ]+/)`)
	for deadline := time.Now().Add(10 * time.Second); baseURL == "" && time.Now().Before(deadline); {
		if m := re.FindStringSubmatch(out.text()); m != nil {
			baseURL = strings.TrimRight(m[1], "/")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if baseURL == "" {
		t.Fatalf("server did not start; out=%q err=%q", out.text(), errOut.text())
	}

	// Request with X-Forwarded-Proto: https from trusted proxy 127.0.0.1 should
	// use custom SessionHandler from a.ServerConfig() and mark session cookie Secure.
	req, err := http.NewRequest(http.MethodGet, baseURL+"/session-test", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatalf("GET /session-test: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(bodyBytes) != "session-ok" {
		t.Fatalf("GET /session-test = %d %q", resp.StatusCode, string(bodyBytes))
	}
	if sessHandler.writeCount() == 0 {
		t.Fatal("expected custom SessionHandler from ServerConfig() to be used by cake server")
	}
	foundSecureSession := false
	for _, c := range resp.Cookies() {
		if c.Name == cakehttp.DefaultSessionCookie && c.Secure {
			foundSecureSession = true
		}
	}
	if !foundSecureSession {
		t.Fatalf("expected Secure session cookie via TRUSTED_PROXIES, got cookies=%+v", resp.Cookies())
	}

	// Embedded worker should process enqueued job while server is running.
	if _, err := a.JobQueue().Enqueue(context.Background(), "echo.ping", map[string]string{"msg": "worker-ok"}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	select {
	case got := <-plug.jobRan:
		if got != "worker-ok" {
			t.Fatalf("embedded worker got %q, want worker-ok", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for embedded worker to process job")
	}

	// Cancel context and verify graceful shutdown closes hub and exits cleanly.
	cancel()
	select {
	case res := <-done:
		if res.err != nil || res.code != console.CodeSuccess {
			t.Fatalf("cake server shutdown: code=%d err=%v errOut=%s", res.code, res.err, errOut.text())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for cake server shutdown")
	}
	if err := a.Hub().Publish(context.Background(), "echo:events", realtime.Event{Name: "after.close"}); !errors.Is(err, realtime.ErrHubClosed) {
		t.Fatalf("expected ErrHubClosed after shutdown, got %v", err)
	}
}

func TestSecureCSRFCookieOnHTTPSBaseURLAndIdempotentClose(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "https-csrf.sqlite")
	testutil.SetDefaultDSN(t, "sqlite:///"+dbPath)
	t.Setenv("SECURITY_SALT", testValidProdSalt)
	t.Setenv("APP_FULL_BASE_URL", "https://app.example.com")
	t.Setenv("DEBUG", "false")
	t.Cleanup(func() {
		_ = routing.SetFullBaseURL("")
	})

	a := newTestApp(t)
	if err := a.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if err := a.InitRealtime(context.Background()); err != nil {
		t.Fatalf("InitRealtime: %v", err)
	}

	srv := httptest.NewServer(cakehttp.NewServer(a, cakehttp.ServerConfig{}, slog.New(slog.DiscardHandler)))
	defer srv.Close()

	resp, _ := mustGet(t, srv.Client(), srv.URL+"/")
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self'") {
		t.Fatalf("CSP missing form-action 'self': %q", csp)
	}
	var csrfCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if strings.HasPrefix(c.Name, "csrfToken") {
			csrfCookie = c
		}
	}
	if csrfCookie == nil || !csrfCookie.Secure {
		t.Fatalf("expected Secure CSRF cookie when DEBUG=false and APP_FULL_BASE_URL=https://..., got %+v", csrfCookie)
	}

	// Close is idempotent and closes hub + DB cleanly.
	if err := a.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := a.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := a.Hub().Publish(context.Background(), "t", realtime.Event{Name: "x"}); !errors.Is(err, realtime.ErrHubClosed) {
		t.Fatalf("expected ErrHubClosed after Close(), got %v", err)
	}
}

func TestApplicationAuthE2EMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		testutil.SetDefaultDSN(t, dsn)
		t.Setenv("SECURITY_SALT", testValidProdSalt)
		t.Setenv("APP_FULL_BASE_URL", "http://127.0.0.1")
		t.Cleanup(func() {
			_ = routing.SetFullBaseURL("")
		})

		migApp := newTestApp(t, app.WithAppName("Auth SaaS"))
		migOut := consoletest.NewStubOutput()
		code, err := console.NewCommandRunner(migApp, "cake").Run(
			context.Background(),
			[]string{"cake", "migrations", "migrate", "--no-lock"},
			console.NewConsoleIo(migOut, consoletest.NewStubOutput(), nil),
		)
		if err != nil || code != console.CodeSuccess {
			t.Fatalf("%s: migrate code=%d err=%v out=%s", dialect, code, err, migOut.Output())
		}
		_ = migApp.Close()

		memMailer := mailer.NewMemoryTransport()
		a := newTestApp(t,
			app.WithAppName("Auth SaaS"),
			app.WithMailerTransport(memMailer),
			app.WithPlugins(newTestEchoPlugin(map[core.Hook]bool{
				core.HookJobs:     false,
				core.HookRealtime: false,
			})),
		)
		if a.Auth() == nil {
			t.Fatal("expected default auth plugin mounted")
		}

		datasource.Drop("default")
		if err := a.Bootstrap(context.Background()); err != nil {
			t.Fatalf("%s: Bootstrap: %v", dialect, err)
		}
		if err := a.InitJobs(); err != nil {
			t.Fatalf("%s: InitJobs: %v", dialect, err)
		}
		if !a.JobRegistry().Has(auth.PasswordResetRequestJobKind) || !a.JobRegistry().Has(auth.SessionCleanupJobKind) {
			t.Fatalf("%s: missing expected auth jobs in registry: %v", dialect, a.JobRegistry().Kinds())
		}
		var hasSessionCron bool
		for _, cj := range a.JobScheduler().Jobs() {
			if cj.Name == "auth.prune_sessions" && cj.Expr == "0 * * * *" && cj.Kind == auth.SessionCleanupJobKind {
				hasSessionCron = true
			}
		}
		if !hasSessionCron {
			t.Fatalf("%s: expected auth.prune_sessions hourly cron schedule, got %+v", dialect, a.JobScheduler().Jobs())
		}
		srvCfg, err := a.ServerConfig()
		if err != nil {
			t.Fatalf("%s: ServerConfig: %v", dialect, err)
		}
		if _, ok := srvCfg.Session.Handler.(*auth.UserSessionHandler); !ok {
			t.Fatalf("%s: expected ServerConfig().Session.Handler to be *auth.UserSessionHandler, got %T", dialect, srvCfg.Session.Handler)
		}

		srv := httptest.NewServer(cakehttp.NewServer(a, srvCfg, slog.New(slog.DiscardHandler)))
		defer srv.Close()

		newClient := func() *http.Client {
			jar, jarErr := cookiejar.New(nil)
			if jarErr != nil {
				t.Fatal(jarErr)
			}
			return &http.Client{
				Jar: jar,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
		}

		browserA := newClient()
		browserB := newClient()
		ctx := context.Background()

		const base = "http://127.0.0.1"

		// Unauthenticated /dashboard redirects to /auth/login?redirect=%2Fdashboard.
		unauthDash, _ := mustGet(t, browserA, srv.URL+"/dashboard")
		if unauthDash.StatusCode != http.StatusFound || unauthDash.Header.Get("Location") != base+"/auth/login?redirect=%2Fdashboard" {
			t.Fatalf("%s: unauth /dashboard = %d Location=%q", dialect, unauthDash.StatusCode, unauthDash.Header.Get("Location"))
		}

		// Register via app shell with mass-assignment attempt.
		_, regPage := mustGet(t, browserA, srv.URL+"/auth/register")
		regCSRF := extractInputCSRF(t, regPage)
		regResp, regBody := mustPostForm(t, browserA, srv.URL+"/auth/register", map[string]string{
			"_csrfToken":     regCSRF,
			"name":           "Alice",
			"email":          "  Alice@Example.com ",
			"password":       "correct-password-123",
			"is_super_admin": "true",
		})
		if regResp.StatusCode != http.StatusFound || regResp.Header.Get("Location") != base+"/auth/login" {
			t.Fatalf("%s: POST /auth/register = %d Location=%q body=%s", dialect, regResp.StatusCode, regResp.Header.Get("Location"), regBody)
		}

		rawConn, err := datasource.Get("default")
		if err != nil {
			t.Fatal(err)
		}
		conn := rawConn.(*database.Connection)
		processed, err := jobs.RunAllPending(ctx, conn, a.JobRegistry())
		if err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending verify = (%d, %v)", dialect, processed, err)
		}
		memMailer.AssertCount(t, 1)
		memMailer.AssertSentTo(t, "alice@example.com")

		alice, err := a.Auth().UserStore().FindByEmail(ctx, "alice@example.com")
		if err != nil || alice == nil {
			t.Fatalf("%s: FindByEmail: (%+v, %v)", dialect, alice, err)
		}
		if _, err := a.Auth().IDByVerifiedEmail(ctx, "alice@example.com"); !errors.Is(err, auth.ErrEmailNotVerified) {
			t.Fatalf("%s: IDByVerifiedEmail before verify = %v, want ErrEmailNotVerified", dialect, err)
		}
		if isAdmin, err := a.Auth().IsSuperAdmin(ctx, alice.ID); err != nil || isAdmin {
			t.Fatalf("%s: IsSuperAdmin = (%v, %v), want (false, nil)", dialect, isAdmin, err)
		}

		// Open verify link: GET renders confirmation form with Cache-Control: no-store without verifying;
		// POST consumes token and confirms verified lookup.
		verifyTok := extractLinkToken(t, memMailer.Last().GetBodyText(), base+"/auth/verify?token=")
		verifyGetResp, verifyGetBody := mustGet(t, browserA, srv.URL+"/auth/verify?token="+verifyTok)
		if verifyGetResp.StatusCode != http.StatusOK {
			t.Fatalf("%s: GET /auth/verify = %d body=%s", dialect, verifyGetResp.StatusCode, verifyGetBody)
		}
		if cc := verifyGetResp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s: GET /auth/verify Cache-Control = %q, want no-store", dialect, cc)
		}
		if _, err := a.Auth().IDByVerifiedEmail(ctx, "alice@example.com"); !errors.Is(err, auth.ErrEmailNotVerified) {
			t.Fatalf("%s: GET /auth/verify should not verify email, got %v", dialect, err)
		}
		verifyResp, _ := mustPostForm(t, browserA, srv.URL+"/auth/verify", map[string]string{
			"_csrfToken": extractInputCSRF(t, verifyGetBody),
			"token":      verifyTok,
		})
		if verifyResp.StatusCode != http.StatusFound || verifyResp.Header.Get("Location") != base+"/auth/login" {
			t.Fatalf("%s: POST /auth/verify = %d Location=%q", dialect, verifyResp.StatusCode, verifyResp.Header.Get("Location"))
		}
		if cc := verifyResp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s: POST /auth/verify Cache-Control = %q, want no-store", dialect, cc)
		}
		if verifiedID, err := a.Auth().IDByVerifiedEmail(ctx, "ALICE@example.com"); err != nil || verifiedID != alice.ID {
			t.Fatalf("%s: IDByVerifiedEmail after verify = (%q, %v), want %q", dialect, verifiedID, err, alice.ID)
		}
		if gotEmail, err := a.Auth().EmailByID(ctx, alice.ID); err != nil || gotEmail != "alice@example.com" {
			t.Fatalf("%s: EmailByID = (%q, %v), want alice@example.com", dialect, gotEmail, err)
		}

		// Sign in Browser A and Browser B; verify nav switches to Dashboard + logout form; check open redirect protection.
		doAppLogin := func(cl *http.Client, pw, redirectParam string) (*http.Response, string) {
			loginURL := srv.URL + "/auth/login"
			if redirectParam != "" {
				loginURL += "?redirect=" + redirectParam
			}
			_, formHTML := mustGet(t, cl, loginURL)
			return mustPostForm(t, cl, loginURL, map[string]string{
				"_csrfToken": extractInputCSRF(t, formHTML),
				"email":      "Alice@Example.com",
				"password":   pw,
			})
		}

		badResp, _ := doAppLogin(browserA, "wrong-password-123", "")
		if badResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: wrong password login = %d, want 401", dialect, badResp.StatusCode)
		}
		evilLogin, _ := doAppLogin(browserA, "correct-password-123", "https://evil.example/phish")
		if evilLogin.StatusCode != http.StatusFound || evilLogin.Header.Get("Location") != base+"/dashboard" {
			t.Fatalf("%s: open redirect = %d Location=%q", dialect, evilLogin.StatusCode, evilLogin.Header.Get("Location"))
		}
		okB, _ := doAppLogin(browserB, "correct-password-123", "")
		if okB.StatusCode != http.StatusFound {
			t.Fatalf("%s: Browser B login = %d", dialect, okB.StatusCode)
		}

		homeResp, homeBody := mustGet(t, browserA, srv.URL+"/")
		if homeResp.StatusCode != http.StatusOK || !strings.Contains(homeBody, "/dashboard") || !strings.Contains(homeBody, "/auth/logout") || strings.Contains(homeBody, `href="/auth/login"`) {
			t.Fatalf("%s: logged-in home nav unexpected (%d):\n%s", dialect, homeResp.StatusCode, homeBody)
		}

		// GET /auth/logout rejected; POST /auth/logout works; then log Browser A back in for reset invalidation test.
		getLogout, _ := mustGet(t, browserA, srv.URL+"/auth/logout")
		if getLogout.StatusCode != http.StatusNotFound && getLogout.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s: GET /auth/logout = %d", dialect, getLogout.StatusCode)
		}
		postLogout, _ := mustPostForm(t, browserA, srv.URL+"/auth/logout", map[string]string{
			"_csrfToken": extractInputCSRF(t, homeBody),
		})
		if postLogout.StatusCode != http.StatusFound || postLogout.Header.Get("Location") != base+"/auth/login" {
			t.Fatalf("%s: POST /auth/logout = %d Location=%q", dialect, postLogout.StatusCode, postLogout.Header.Get("Location"))
		}
		if r, _ := mustGet(t, browserA, srv.URL+"/dashboard"); r.StatusCode != http.StatusFound {
			t.Fatalf("%s: expected /dashboard after logout to redirect, got %d", dialect, r.StatusCode)
		}
		okA, _ := doAppLogin(browserA, "correct-password-123", "")
		if okA.StatusCode != http.StatusFound {
			t.Fatalf("%s: Browser A re-login = %d", dialect, okA.StatusCode)
		}

		// Password reset via anonymous browser invalidates BOTH Browser A and Browser B sessions.
		memMailer.Reset()
		anon := newClient()
		_, forgotHTML := mustGet(t, anon, srv.URL+"/auth/forgot-password")
		forgotCSRF := extractInputCSRF(t, forgotHTML)
		fExist, _ := mustPostForm(t, anon, srv.URL+"/auth/forgot-password", map[string]string{
			"_csrfToken": forgotCSRF,
			"email":      "alice@example.com",
		})
		fMissing, _ := mustPostForm(t, anon, srv.URL+"/auth/forgot-password", map[string]string{
			"_csrfToken": forgotCSRF,
			"email":      "doesnotexist@example.com",
		})
		if fExist.StatusCode != http.StatusFound || fMissing.StatusCode != http.StatusFound ||
			fExist.Header.Get("Location") != fMissing.Header.Get("Location") {
			t.Fatalf("%s: forgot-password responses differ: %v vs %v", dialect, fExist.Header.Get("Location"), fMissing.Header.Get("Location"))
		}

		processed, err = jobs.RunAllPending(ctx, conn, a.JobRegistry())
		if err != nil || processed != 3 {
			t.Fatalf("%s: RunAllPending reset = (%d, %v), want (3, nil)", dialect, processed, err)
		}
		resetTok := extractLinkToken(t, memMailer.Last().GetBodyText(), base+"/auth/reset-password?token=")
		resetGetResp, resetHTML := mustGet(t, anon, srv.URL+"/auth/reset-password?token="+resetTok)
		if cc := resetGetResp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s: GET /auth/reset-password Cache-Control = %q, want no-store", dialect, cc)
		}
		resetDone, _ := mustPostForm(t, anon, srv.URL+"/auth/reset-password", map[string]string{
			"_csrfToken": extractInputCSRF(t, resetHTML),
			"token":      resetTok,
			"password":   "updated-password-456",
		})
		if resetDone.StatusCode != http.StatusFound || resetDone.Header.Get("Location") != base+"/auth/login" {
			t.Fatalf("%s: complete reset = %d Location=%q", dialect, resetDone.StatusCode, resetDone.Header.Get("Location"))
		}
		if cc := resetDone.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s: POST /auth/reset-password Cache-Control = %q, want no-store", dialect, cc)
		}

		for label, cl := range map[string]*http.Client{"A": browserA, "B": browserB} {
			r, _ := mustGet(t, cl, srv.URL+"/dashboard")
			if r.StatusCode != http.StatusFound || !strings.HasPrefix(r.Header.Get("Location"), base+"/auth/login") {
				t.Fatalf("%s: browser %s survived reset! status=%d Location=%q", dialect, label, r.StatusCode, r.Header.Get("Location"))
			}
		}

		oldLogin, _ := doAppLogin(browserA, "correct-password-123", "")
		if oldLogin.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: old password still worked: %d", dialect, oldLogin.StatusCode)
		}
		newLogin, _ := doAppLogin(browserA, "updated-password-456", "")
		if newLogin.StatusCode != http.StatusFound {
			t.Fatalf("%s: new password login failed: %d", dialect, newLogin.StatusCode)
		}

		// Personal API token creation in app shell + Bearer auth + /api/me + POST /api/ping CSRF skip.
		_, tokensHTML := mustGet(t, browserA, srv.URL+"/auth/tokens")
		tokCreateResp, tokCreateBody := mustPostForm(t, browserA, srv.URL+"/auth/tokens", map[string]string{
			"_csrfToken": extractInputCSRF(t, tokensHTML),
			"name":       "App Shell Token",
		})
		if tokCreateResp.StatusCode != http.StatusCreated {
			t.Fatalf("%s: POST /auth/tokens = %d body=%s", dialect, tokCreateResp.StatusCode, tokCreateBody)
		}
		rawAPITok := extractTokenSecret(t, tokCreateBody)

		// Browser session cookie alone on /api/me MUST fail with 401 JSON.
		cookieMeResp, cookieMeBody := mustGet(t, browserA, srv.URL+"/api/me")
		if cookieMeResp.StatusCode != http.StatusUnauthorized || !strings.Contains(cookieMeResp.Header.Get("Content-Type"), "application/json") {
			t.Fatalf("%s: GET /api/me with session cookie only = (%d, %q, %s), want 401 JSON", dialect, cookieMeResp.StatusCode, cookieMeResp.Header.Get("Content-Type"), cookieMeBody)
		}

		// Valid Bearer token works on GET /api/me and POST /api/ping without CSRF token or cookie.
		apiClient := newClient()
		meReq, err := http.NewRequest(http.MethodGet, srv.URL+"/api/me", nil)
		if err != nil {
			t.Fatal(err)
		}
		meReq.Header.Set("Authorization", "Bearer "+rawAPITok)
		meResp, err := apiClient.Do(meReq)
		if err != nil {
			t.Fatalf("%s: GET /api/me bearer: %v", dialect, err)
		}
		meBytes, _ := io.ReadAll(meResp.Body)
		_ = meResp.Body.Close()
		if meResp.StatusCode != http.StatusOK || !strings.Contains(string(meBytes), `"email":"alice@example.com"`) {
			t.Fatalf("%s: GET /api/me bearer = %d body=%s", dialect, meResp.StatusCode, string(meBytes))
		}

		postPingResp, postPingBody := mustPost(t, apiClient, srv.URL+"/api/ping", map[string]string{
			"Authorization":  "Bearer " + rawAPITok,
			"Sec-Fetch-Site": "cross-site",
		})
		if postPingResp.StatusCode != http.StatusOK || postPingBody != "pong" {
			t.Fatalf("%s: POST /api/ping with valid Bearer = %d body=%q", dialect, postPingResp.StatusCode, postPingBody)
		}
	})
}

var appTokenSecretRe = regexp.MustCompile(`<code class="token-secret">([^<]+)</code>`)

func extractTokenSecret(t *testing.T, body string) string {
	t.Helper()
	m := appTokenSecretRe.FindStringSubmatch(body)
	if len(m) != 2 || strings.TrimSpace(m[1]) == "" {
		t.Fatalf("missing token-secret in HTML:\n%s", body)
	}
	return html.UnescapeString(strings.TrimSpace(m[1]))
}

func TestApplicationTenancyE2EMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		testutil.SetDefaultDSN(t, dsn)
		t.Setenv("SECURITY_SALT", testValidProdSalt)
		t.Setenv("APP_FULL_BASE_URL", "http://127.0.0.1")
		t.Cleanup(func() {
			_ = routing.SetFullBaseURL("")
		})

		migApp := newTestApp(t, app.WithAppName("Tenancy SaaS"))
		migOut := consoletest.NewStubOutput()
		code, err := console.NewCommandRunner(migApp, "cake").Run(
			context.Background(),
			[]string{"cake", "migrations", "migrate", "--no-lock"},
			console.NewConsoleIo(migOut, consoletest.NewStubOutput(), nil),
		)
		if err != nil || code != console.CodeSuccess {
			t.Fatalf("%s: migrate code=%d err=%v out=%s", dialect, code, err, migOut.Output())
		}
		_ = migApp.Close()

		memMailer := mailer.NewMemoryTransport()
		var (
			auditMu sync.Mutex
			audits  []string
		)
		a := newTestApp(t,
			app.WithAppName("Tenancy SaaS"),
			app.WithMailerTransport(memMailer),
			app.WithTenancyConfig(tenancy.Config{
				Audit: func(_ context.Context, wsID, actorID, verb, object string, _ map[string]any) error {
					auditMu.Lock()
					audits = append(audits, verb+":"+wsID+":"+actorID+":"+object)
					auditMu.Unlock()
					return nil
				},
			}),
		)
		if a.Tenancy() == nil {
			t.Fatal("expected default tenancy plugin mounted")
		}

		datasource.Drop("default")
		if err := a.Bootstrap(context.Background()); err != nil {
			t.Fatalf("%s: Bootstrap: %v", dialect, err)
		}
		if err := a.InitJobs(); err != nil {
			t.Fatalf("%s: InitJobs: %v", dialect, err)
		}
		srvCfg, err := a.ServerConfig()
		if err != nil {
			t.Fatalf("%s: ServerConfig: %v", dialect, err)
		}
		srv := httptest.NewServer(cakehttp.NewServer(a, srvCfg, slog.New(slog.DiscardHandler)))
		defer srv.Close()

		newClient := func() *http.Client {
			jar, jarErr := cookiejar.New(nil)
			if jarErr != nil {
				t.Fatal(jarErr)
			}
			return &http.Client{
				Jar: jar,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
		}

		ctx := context.Background()
		const base = "http://127.0.0.1"
		rawConn, err := datasource.Get("default")
		if err != nil {
			t.Fatal(err)
		}
		conn := rawConn.(*database.Connection)

		registerVerifyLogin := func(name, email string) (*http.Client, string) {
			t.Helper()
			cl := newClient()
			_, regHTML := mustGet(t, cl, srv.URL+"/auth/register")
			mustPostForm(t, cl, srv.URL+"/auth/register", map[string]string{
				"_csrfToken": extractInputCSRF(t, regHTML),
				"name":       name,
				"email":      email,
				"password":   "super-secret-pass-123",
			})
			if _, jErr := jobs.RunAllPending(ctx, conn, a.JobRegistry()); jErr != nil {
				t.Fatalf("%s: RunAllPending register %s: %v", dialect, email, jErr)
			}
			verifyTok := extractLinkToken(t, memMailer.Last().GetBodyText(), base+"/auth/verify?token=")
			_, verHTML := mustGet(t, cl, srv.URL+"/auth/verify?token="+verifyTok)
			mustPostForm(t, cl, srv.URL+"/auth/verify", map[string]string{
				"_csrfToken": extractInputCSRF(t, verHTML),
				"token":      verifyTok,
			})
			_, loginHTML := mustGet(t, cl, srv.URL+"/auth/login")
			loginResp, _ := mustPostForm(t, cl, srv.URL+"/auth/login", map[string]string{
				"_csrfToken": extractInputCSRF(t, loginHTML),
				"email":      email,
				"password":   "super-secret-pass-123",
			})
			if loginResp.StatusCode != http.StatusFound {
				t.Fatalf("%s: login %s failed: %d", dialect, email, loginResp.StatusCode)
			}
			u, fErr := a.Auth().UserStore().FindByEmail(ctx, email)
			if fErr != nil || u == nil {
				t.Fatalf("%s: FindByEmail(%s): (%+v, %v)", dialect, email, u, fErr)
			}
			return cl, u.ID
		}

		aliceClient, aliceID := registerVerifyLogin("Alice Owner", "alice-tenancy@example.com")
		bobClient, bobID := registerVerifyLogin("Bob Member", "bob-tenancy@example.com")
		memMailer.Reset()

		// Nav shows Workspaces when signed in.
		_, dashBody := mustGet(t, aliceClient, srv.URL+"/dashboard")
		if !strings.Contains(dashBody, `href="/workspaces"`) {
			t.Fatalf("%s: expected Workspaces link in signed-in nav:\n%s", dialect, dashBody)
		}

		// Alice creates workspace Alpha via HTTP POST /workspaces; Bob creates Beta.
		_, wsPage := mustGet(t, aliceClient, srv.URL+"/workspaces")
		createAlpha, _ := mustPostForm(t, aliceClient, srv.URL+"/workspaces", map[string]string{
			"_csrfToken": extractInputCSRF(t, wsPage),
			"name":       "Alpha Org",
			"slug":       "alpha-e2e",
		})
		if createAlpha.StatusCode != http.StatusFound || createAlpha.Header.Get("Location") != base+"/w/alpha-e2e" {
			t.Fatalf("%s: create Alpha = %d Location=%q", dialect, createAlpha.StatusCode, createAlpha.Header.Get("Location"))
		}
		_, wsPageB := mustGet(t, bobClient, srv.URL+"/workspaces")
		createBeta, _ := mustPostForm(t, bobClient, srv.URL+"/workspaces", map[string]string{
			"_csrfToken": extractInputCSRF(t, wsPageB),
			"name":       "Beta Org",
			"slug":       "beta-e2e",
		})
		if createBeta.StatusCode != http.StatusFound || createBeta.Header.Get("Location") != base+"/w/beta-e2e" {
			t.Fatalf("%s: create Beta = %d Location=%q", dialect, createBeta.StatusCode, createBeta.Header.Get("Location"))
		}

		// Anti-IDOR: Alice accessing Bob's /w/beta-e2e returns 404 (not 403, not 200).
		idorResp, _ := mustGet(t, aliceClient, srv.URL+"/w/beta-e2e")
		if idorResp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: cross-tenant GET /w/beta-e2e = %d, want 404", dialect, idorResp.StatusCode)
		}
		idorMem, _ := mustGet(t, aliceClient, srv.URL+"/w/beta-e2e/members")
		if idorMem.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: cross-tenant GET /w/beta-e2e/members = %d, want 404", dialect, idorMem.StatusCode)
		}

		// Alice invites Bob to Alpha as admin; invite email enqueued in tx and delivered via worker.
		_, membersHTML := mustGet(t, aliceClient, srv.URL+"/w/alpha-e2e/members")
		invPostResp, invPostBody := mustPostForm(t, aliceClient, srv.URL+"/w/alpha-e2e/invites", map[string]string{
			"_csrfToken": extractInputCSRF(t, membersHTML),
			"email":      "bob-tenancy@example.com",
			"role":       tenancy.RoleAdmin,
		})
		if invPostResp.StatusCode != http.StatusFound {
			t.Fatalf("%s: POST /w/alpha-e2e/invites = %d body=%s", dialect, invPostResp.StatusCode, invPostBody)
		}
		processed, err := jobs.RunAllPending(ctx, conn, a.JobRegistry())
		if err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending invite mail = (%d, %v), want (1, nil)", dialect, processed, err)
		}
		memMailer.AssertSentTo(t, "bob-tenancy@example.com")
		inviteTok := extractLinkToken(t, memMailer.Last().GetBodyText(), base+"/invites/accept?token=")

		// GET confirmation form must not consume invite; Cache-Control: no-store must be set.
		getInv, getInvHTML := mustGet(t, bobClient, srv.URL+"/invites/accept?token="+inviteTok)
		if getInv.StatusCode != http.StatusOK || getInv.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: GET /invites/accept = %d cc=%q", dialect, getInv.StatusCode, getInv.Header.Get("Cache-Control"))
		}
		alphaWS, err := a.Tenancy().Store().FindWorkspaceBySlug(ctx, "alpha-e2e")
		if err != nil || alphaWS == nil {
			t.Fatalf("%s: FindWorkspaceBySlug: %v", dialect, err)
		}
		if isMem, err := a.Tenancy().IsMember(ctx, alphaWS.ID, bobID); err != nil || isMem {
			t.Fatalf("%s: GET /invites/accept should not grant membership: (%v, %v)", dialect, isMem, err)
		}

		// Wrong user (Alice) attempting POST /invites/accept with Bob's token gets 403.
		_, aliceInvHTML := mustGet(t, aliceClient, srv.URL+"/invites/accept?token="+inviteTok)
		wrongUserResp, _ := mustPostForm(t, aliceClient, srv.URL+"/invites/accept", map[string]string{
			"_csrfToken": extractInputCSRF(t, aliceInvHTML),
			"token":      inviteTok,
			"role":       tenancy.RoleOwner,
		})
		if wrongUserResp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: wrong user accept invite = %d, want 403", dialect, wrongUserResp.StatusCode)
		}

		// Bob POSTs acceptance with tampered role=owner; receives server-side role "admin".
		accResp, accBody := mustPostForm(t, bobClient, srv.URL+"/invites/accept", map[string]string{
			"_csrfToken": extractInputCSRF(t, getInvHTML),
			"token":      inviteTok,
			"role":       tenancy.RoleOwner,
		})
		if accResp.StatusCode != http.StatusFound || accResp.Header.Get("Location") != base+"/w/alpha-e2e" {
			t.Fatalf("%s: Bob accept invite = %d Location=%q body=%s", dialect, accResp.StatusCode, accResp.Header.Get("Location"), accBody)
		}
		role, err := a.Tenancy().WorkspaceRole(ctx, alphaWS.ID, bobID)
		if err != nil || role != tenancy.RoleAdmin {
			t.Fatalf("%s: Bob WorkspaceRole = (%q, %v), want admin", dialect, role, err)
		}
		if aliceRole, err := a.Tenancy().WorkspaceRole(ctx, alphaWS.ID, aliceID); err != nil || aliceRole != tenancy.RoleOwner {
			t.Fatalf("%s: Alice WorkspaceRole = (%q, %v), want owner", dialect, aliceRole, err)
		}

		auditMu.Lock()
		auditLen := len(audits)
		auditMu.Unlock()
		if auditLen < 3 {
			t.Fatalf("%s: expected tenancy audit callbacks recorded, got %v", dialect, audits)
		}
	})
}

func TestBillingProductionGuard(t *testing.T) {
	t.Setenv("SECURITY_SALT", testValidProdSalt)
	t.Setenv("GOCAKE_DEV_PORT", "")
	t.Setenv("STRIPE_SECRET_KEY", "")
	t.Setenv("STRIPE_WEBHOOK_SECRET", "")

	// DEBUG=false without Stripe credentials must refuse DevBillingProvider.
	t.Setenv("DEBUG", "false")
	if _, err := app.New(app.WithLogger(slog.New(slog.DiscardHandler))); !errors.Is(err, billing.ErrDevBillingInProduction) {
		t.Fatalf("expected ErrDevBillingInProduction when DEBUG=false without Stripe creds, got %v", err)
	}

	// DEBUG=false with Stripe credentials but missing price IDs must fail closed.
	t.Setenv("STRIPE_SECRET_KEY", "sk_live_or_test_123")
	t.Setenv("STRIPE_WEBHOOK_SECRET", "whsec_live_or_test_123")
	t.Setenv("STRIPE_PRICE_PRO", "")
	t.Setenv("STRIPE_PRICE_TEAM", "")
	if _, err := app.New(app.WithLogger(slog.New(slog.DiscardHandler))); err == nil {
		t.Fatal("expected error when STRIPE_PRICE_PRO / STRIPE_PRICE_TEAM are missing in DEBUG=false")
	}

	// DEBUG=false with full Stripe credentials + price IDs succeeds and uses StripeProvider.
	t.Setenv("STRIPE_PRICE_PRO", "price_guard_pro_123")
	t.Setenv("STRIPE_PRICE_TEAM", "price_guard_team_123")
	stripeApp, err := app.New(app.WithLogger(slog.New(slog.DiscardHandler)))
	if err != nil {
		t.Fatalf("app.New with Stripe creds in DEBUG=false: %v", err)
	}
	if stripeApp.Billing() == nil || stripeApp.Billing().IsDevProvider() {
		t.Fatalf("expected StripeProvider mounted in DEBUG=false, got IsDev=%v", stripeApp.Billing().IsDevProvider())
	}
	_ = stripeApp.Close()

	// Partial Stripe credentials must be rejected even when DEBUG=true.
	t.Setenv("DEBUG", "true")
	t.Setenv("STRIPE_SECRET_KEY", "sk_test_only")
	t.Setenv("STRIPE_WEBHOOK_SECRET", "")
	if _, err := app.New(app.WithLogger(slog.New(slog.DiscardHandler))); err == nil {
		t.Fatal("expected error for partial Stripe config (missing STRIPE_WEBHOOK_SECRET)")
	}

	// DEBUG=true with no Stripe credentials succeeds with DevBillingProvider.
	t.Setenv("STRIPE_SECRET_KEY", "")
	devApp, err := app.New(app.WithLogger(slog.New(slog.DiscardHandler)))
	if err != nil {
		t.Fatalf("app.New in DEBUG=true: %v", err)
	}
	if devApp.Billing() == nil || !devApp.Billing().IsDevProvider() {
		t.Fatal("expected DevBillingProvider in DEBUG=true")
	}
	_ = devApp.Close()
}

func TestApplicationBillingAndSeatLimitE2EMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		testutil.SetDefaultDSN(t, dsn)
		t.Setenv("SECURITY_SALT", testValidProdSalt)
		t.Setenv("APP_FULL_BASE_URL", "http://127.0.0.1")
		t.Setenv("DEBUG", "false")
		t.Cleanup(func() {
			_ = routing.SetFullBaseURL("")
		})

		var (
			stripeMu     sync.Mutex
			stripeStatus = billing.StatusActive
			stripePlan   = billing.PlanPro
			stripeWSID   string
			stripeCustID = "cus_e2e_alpha"
		)
		stripeMock := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1/checkout/sessions":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":  "cs_e2e_1",
					"url": "https://checkout.stripe.com/c/pay/cs_e2e_1",
				})
			case r.Method == http.MethodPost && r.URL.Path == "/v1/billing_portal/sessions":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":  "bps_e2e_1",
					"url": "https://billing.stripe.com/p/session/bps_e2e_1",
				})
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/subscriptions/"):
				stripeMu.Lock()
				st := stripeStatus
				pl := stripePlan
				ws := stripeWSID
				cu := stripeCustID
				stripeMu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":                 strings.TrimPrefix(r.URL.Path, "/v1/subscriptions/"),
					"object":             "subscription",
					"customer":           cu,
					"status":             st,
					"current_period_end": time.Now().Add(30 * 24 * time.Hour).UTC().Unix(),
					"metadata": map[string]string{
						"workspace_id": ws,
						"plan_code":    pl,
					},
					"items": map[string]any{
						"data": []map[string]any{
							{"price": map[string]any{"id": "price_" + pl + "_e2e", "metadata": map[string]string{"plan_code": pl}}},
						},
					},
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer stripeMock.Close()

		const webhookSecret = "whsec_e2e_billing_secret"
		t.Setenv("STRIPE_SECRET_KEY", "sk_test_e2e_billing")
		t.Setenv("STRIPE_WEBHOOK_SECRET", webhookSecret)
		t.Setenv("STRIPE_API_BASE_URL", stripeMock.URL)
		t.Setenv("STRIPE_PRICE_PRO", "price_pro_e2e")
		t.Setenv("STRIPE_PRICE_TEAM", "price_team_e2e")

		migApp := newTestApp(t, app.WithAppName("Billing SaaS"))
		migOut := consoletest.NewStubOutput()
		code, err := console.NewCommandRunner(migApp, "cake").Run(
			context.Background(),
			[]string{"cake", "migrations", "migrate", "--no-lock"},
			console.NewConsoleIo(migOut, consoletest.NewStubOutput(), nil),
		)
		if err != nil || code != console.CodeSuccess {
			t.Fatalf("%s: migrate code=%d err=%v out=%s", dialect, code, err, migOut.Output())
		}
		_ = migApp.Close()

		memMailer := mailer.NewMemoryTransport()
		var (
			auditMu sync.Mutex
			audits  []string
		)
		a := newTestApp(t,
			app.WithAppName("Billing SaaS"),
			app.WithMailerTransport(memMailer),
			app.WithBillingConfig(billing.Config{
				StripeHTTPClient: stripeMock.Client(),
				Audit: func(_ context.Context, wsID, actorID, verb, object string, _ map[string]any) error {
					auditMu.Lock()
					audits = append(audits, verb+":"+wsID+":"+object)
					auditMu.Unlock()
					return nil
				},
			}),
		)
		if a.Billing() == nil || a.Billing().IsDevProvider() {
			t.Fatalf("%s: expected StripeProvider mounted on Billing()", dialect)
		}

		datasource.Drop("default")
		if err := a.Bootstrap(context.Background()); err != nil {
			t.Fatalf("%s: Bootstrap: %v", dialect, err)
		}
		if err := a.InitJobs(); err != nil {
			t.Fatalf("%s: InitJobs: %v", dialect, err)
		}
		if !a.JobRegistry().Has(billing.WebhookProcessJobKind) {
			t.Fatalf("%s: missing %s in job registry", dialect, billing.WebhookProcessJobKind)
		}
		srvCfg, err := a.ServerConfig()
		if err != nil {
			t.Fatalf("%s: ServerConfig: %v", dialect, err)
		}
		srv := httptest.NewServer(cakehttp.NewServer(a, srvCfg, slog.New(slog.DiscardHandler)))
		defer srv.Close()

		newClient := func() *http.Client {
			jar, jarErr := cookiejar.New(nil)
			if jarErr != nil {
				t.Fatal(jarErr)
			}
			return &http.Client{
				Jar: jar,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
		}

		ctx := context.Background()
		const base = "http://127.0.0.1"
		rawConn, err := datasource.Get("default")
		if err != nil {
			t.Fatal(err)
		}
		conn := rawConn.(*database.Connection)

		registerVerifyLogin := func(name, email string) *http.Client {
			t.Helper()
			cl := newClient()
			_, regHTML := mustGet(t, cl, srv.URL+"/auth/register")
			mustPostForm(t, cl, srv.URL+"/auth/register", map[string]string{
				"_csrfToken": extractInputCSRF(t, regHTML),
				"name":       name,
				"email":      email,
				"password":   "super-secret-pass-123",
			})
			if _, jErr := jobs.RunAllPending(ctx, conn, a.JobRegistry()); jErr != nil {
				t.Fatalf("%s: RunAllPending register %s: %v", dialect, email, jErr)
			}
			verifyTok := extractLinkToken(t, memMailer.Last().GetBodyText(), base+"/auth/verify?token=")
			_, verHTML := mustGet(t, cl, srv.URL+"/auth/verify?token="+verifyTok)
			mustPostForm(t, cl, srv.URL+"/auth/verify", map[string]string{
				"_csrfToken": extractInputCSRF(t, verHTML),
				"token":      verifyTok,
			})
			_, loginHTML := mustGet(t, cl, srv.URL+"/auth/login")
			loginResp, _ := mustPostForm(t, cl, srv.URL+"/auth/login", map[string]string{
				"_csrfToken": extractInputCSRF(t, loginHTML),
				"email":      email,
				"password":   "super-secret-pass-123",
			})
			if loginResp.StatusCode != http.StatusFound {
				t.Fatalf("%s: login %s failed: %d", dialect, email, loginResp.StatusCode)
			}
			return cl
		}

		alice := registerVerifyLogin("Alice Owner", "alice-bill@example.com")
		bob := registerVerifyLogin("Bob Member", "bob-bill@example.com")
		memMailer.Reset()

		// Alice creates alpha-bill; Bob creates beta-bill.
		_, wsHTML := mustGet(t, alice, srv.URL+"/workspaces")
		mustPostForm(t, alice, srv.URL+"/workspaces", map[string]string{
			"_csrfToken": extractInputCSRF(t, wsHTML),
			"name":       "Alpha Billing Org",
			"slug":       "alpha-bill",
		})
		_, wsHTMLBob := mustGet(t, bob, srv.URL+"/workspaces")
		mustPostForm(t, bob, srv.URL+"/workspaces", map[string]string{
			"_csrfToken": extractInputCSRF(t, wsHTMLBob),
			"name":       "Beta Billing Org",
			"slug":       "beta-bill",
		})

		alphaWS, err := a.Tenancy().Store().FindWorkspaceBySlug(ctx, "alpha-bill")
		if err != nil || alphaWS == nil {
			t.Fatalf("%s: FindWorkspaceBySlug: (%+v, %v)", dialect, alphaWS, err)
		}
		stripeMu.Lock()
		stripeWSID = alphaWS.ID
		stripeMu.Unlock()

		// Workspace page nav discovers /w/alpha-bill/billing.
		showResp, showBody := mustGet(t, alice, srv.URL+"/w/alpha-bill")
		if showResp.StatusCode != http.StatusOK || !strings.Contains(showBody, `/w/alpha-bill/billing`) {
			t.Fatalf("%s: GET /w/alpha-bill missing billing nav link (%d):\n%s", dialect, showResp.StatusCode, showBody)
		}

		// Anti-IDOR: Alice cannot view or mutate Bob's /w/beta-bill/billing (404).
		if idorGet, _ := mustGet(t, alice, srv.URL+"/w/beta-bill/billing"); idorGet.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: cross-tenant GET /w/beta-bill/billing = %d, want 404", dialect, idorGet.StatusCode)
		}
		_, aliceBillHTML := mustGet(t, alice, srv.URL+"/w/alpha-bill/billing")
		aliceCSRF := extractInputCSRF(t, aliceBillHTML)
		if idorPost, _ := mustPostForm(t, alice, srv.URL+"/w/beta-bill/billing/checkout", map[string]string{
			"_csrfToken": aliceCSRF,
			"plan":       billing.PlanPro,
		}); idorPost.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: cross-tenant POST /w/beta-bill/billing/checkout = %d, want 404", dialect, idorPost.StatusCode)
		}

		// Free plan enforces 3-seat cap: Alice (1) invites Bob (2) and Charlie (3), then 4th invite is BLOCKED!
		_, memHTML := mustGet(t, alice, srv.URL+"/w/alpha-bill/members")
		memCSRF := extractInputCSRF(t, memHTML)
		for _, email := range []string{"bob-bill@example.com", "charlie-bill@example.com"} {
			invResp, invBody := mustPostForm(t, alice, srv.URL+"/w/alpha-bill/invites", map[string]string{
				"_csrfToken": memCSRF,
				"email":      email,
				"role":       tenancy.RoleMember,
			})
			if invResp.StatusCode != http.StatusFound {
				t.Fatalf("%s: invite %s = %d body=%s", dialect, email, invResp.StatusCode, invBody)
			}
		}
		if _, err := jobs.RunAllPending(ctx, conn, a.JobRegistry()); err != nil {
			t.Fatalf("%s: RunAllPending invites: %v", dialect, err)
		}

		// Bob accepts invite to alpha-bill as member, then tries owner-only checkout -> 403 Forbidden.
		bobInvTok := extractLinkToken(t, memMailer.Messages()[0].GetBodyText(), base+"/invites/accept?token=")
		_, accHTML := mustGet(t, bob, srv.URL+"/invites/accept?token="+bobInvTok)
		mustPostForm(t, bob, srv.URL+"/invites/accept", map[string]string{
			"_csrfToken": extractInputCSRF(t, accHTML),
			"token":      bobInvTok,
		})
		bobBillResp, bobBillBody := mustGet(t, bob, srv.URL+"/w/alpha-bill/billing")
		if bobBillResp.StatusCode != http.StatusOK || !strings.Contains(bobBillBody, "3 / 3") {
			t.Fatalf("%s: member GET /w/alpha-bill/billing = (%d, body=%s)", dialect, bobBillResp.StatusCode, bobBillBody)
		}
		_, bobBetaHTML := mustGet(t, bob, srv.URL+"/w/beta-bill/billing")
		bobCSRF := extractInputCSRF(t, bobBetaHTML)
		if bobChk, _ := mustPostForm(t, bob, srv.URL+"/w/alpha-bill/billing/checkout", map[string]string{
			"_csrfToken": bobCSRF,
			"plan":       billing.PlanPro,
		}); bobChk.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: member POST /checkout = %d, want 403", dialect, bobChk.StatusCode)
		}

		// 4th seat on free plan MUST fail with 422 "Workspace seat limit reached."!
		blockedResp, blockedBody := mustPostForm(t, alice, srv.URL+"/w/alpha-bill/invites", map[string]string{
			"_csrfToken": memCSRF,
			"email":      "dave-bill@example.com",
			"role":       tenancy.RoleMember,
		})
		if blockedResp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(blockedBody, "Workspace seat limit reached.") {
			t.Fatalf("%s: 4th seat on free plan = (%d, body=%s), want 422 seat limit", dialect, blockedResp.StatusCode, blockedBody)
		}

		// Owner checkout starts Stripe session and redirects to validated https:// URL.
		chkResp, _ := mustPostForm(t, alice, srv.URL+"/w/alpha-bill/billing/checkout", map[string]string{
			"_csrfToken": aliceCSRF,
			"plan":       billing.PlanPro,
		})
		if chkResp.StatusCode != http.StatusFound || chkResp.Header.Get("Location") != "https://checkout.stripe.com/c/pay/cs_e2e_1" {
			t.Fatalf("%s: owner checkout = (%d, Location=%q)", dialect, chkResp.StatusCode, chkResp.Header.Get("Location"))
		}

		// Post Stripe webhook through real cakehttp.Server (BodyParserMiddleware + CrossOriginProtection + CSRF active).
		postRawWebhook := func(raw []byte, sig string) *http.Response {
			req, reqErr := http.NewRequest(http.MethodPost, srv.URL+billing.WebhookPath, bytes.NewReader(raw))
			if reqErr != nil {
				t.Fatal(reqErr)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Sec-Fetch-Site", "cross-site")
			if sig != "" {
				req.Header.Set("Stripe-Signature", sig)
			}
			resp, doErr := srv.Client().Do(req)
			if doErr != nil {
				t.Fatalf("%s: POST webhook: %v", dialect, doErr)
			}
			_ = resp.Body.Close()
			return resp
		}

		upgradeBody := []byte("{\n  \"id\" : \"evt_e2e_pro_1\",\n  \"type\" : \"checkout.session.completed\",\n  \"data\" : {\n    \"object\" : {\n      \"client_reference_id\" : \"" + alphaWS.ID + "\",\n      \"customer\" : \"cus_e2e_alpha\",\n      \"subscription\" : \"sub_e2e_alpha\",\n      \"status\" : \"complete\",\n      \"payment_status\" : \"paid\",\n      \"metadata\" : { \"workspace_id\" : \"" + alphaWS.ID + "\", \"plan_code\" : \"pro\" }\n    }\n  }\n}")
		upgradeSig := billing.SignWebhookPayload(webhookSecret, upgradeBody, time.Now().UTC())

		// Tampered signature rejected; path traversal rejected by CSRF.
		if badWH := postRawWebhook(append(bytes.Clone(upgradeBody), ' '), upgradeSig); badWH.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: tampered webhook = %d, want 400", dialect, badWH.StatusCode)
		}
		if travResp, _ := mustPost(t, newClient(), srv.URL+"/webhooks/billing/../echo", nil); travResp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: webhook traversal = %d, want 403", dialect, travResp.StatusCode)
		}

		// Valid Stripe webhook -> 200 OK -> background job upgrades plan to Pro (25 seats).
		if okWH := postRawWebhook(upgradeBody, upgradeSig); okWH.StatusCode != http.StatusOK {
			t.Fatalf("%s: valid webhook = %d, want 200", dialect, okWH.StatusCode)
		}
		if processed, err := jobs.RunAllPending(ctx, conn, a.JobRegistry()); err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending upgrade = (%d, %v), want (1, nil)", dialect, processed, err)
		}

		// Replaying the same event_id after completion returns 200 OK and enqueues 0 jobs.
		if dupWH := postRawWebhook(upgradeBody, upgradeSig); dupWH.StatusCode != http.StatusOK {
			t.Fatalf("%s: duplicate webhook = %d, want 200", dialect, dupWH.StatusCode)
		}
		if processedDup, err := jobs.RunAllPending(ctx, conn, a.JobRegistry()); err != nil || processedDup != 0 {
			t.Fatalf("%s: duplicate replay enqueued %d jobs", dialect, processedDup)
		}

		// Billing page reflects Pro (3 / 25), portal opens, AND 4th seat invite now SUCCEEDS!
		_, proBillBody := mustGet(t, alice, srv.URL+"/w/alpha-bill/billing")
		if !strings.Contains(proBillBody, "3 / 25") || !strings.Contains(proBillBody, "Pro") {
			t.Fatalf("%s: expected Pro and 3 / 25 on billing page:\n%s", dialect, proBillBody)
		}
		portalResp, _ := mustPostForm(t, alice, srv.URL+"/w/alpha-bill/billing/portal", map[string]string{
			"_csrfToken": aliceCSRF,
		})
		if portalResp.StatusCode != http.StatusFound || portalResp.Header.Get("Location") != "https://billing.stripe.com/p/session/bps_e2e_1" {
			t.Fatalf("%s: owner portal = (%d, Location=%q)", dialect, portalResp.StatusCode, portalResp.Header.Get("Location"))
		}

		unlockedResp, unlockedBody := mustPostForm(t, alice, srv.URL+"/w/alpha-bill/invites", map[string]string{
			"_csrfToken": memCSRF,
			"email":      "dave-bill@example.com",
			"role":       tenancy.RoleMember,
		})
		if unlockedResp.StatusCode != http.StatusFound {
			t.Fatalf("%s: 4th invite after Pro upgrade = %d body=%s", dialect, unlockedResp.StatusCode, unlockedBody)
		}
		if _, err := jobs.RunAllPending(ctx, conn, a.JobRegistry()); err != nil {
			t.Fatalf("%s: RunAllPending 4th invite: %v", dialect, err)
		}

		// Canceled subscription webhook drops seats back to free (3) and blocks 5th invite.
		stripeMu.Lock()
		stripeStatus = billing.StatusCanceled
		stripeMu.Unlock()
		cancelBody := []byte(`{"id":"evt_e2e_cancel_2","type":"customer.subscription.deleted","data":{"object":{"id":"sub_e2e_alpha","object":"subscription","customer":"cus_e2e_alpha","status":"canceled","metadata":{"workspace_id":"` + alphaWS.ID + `","plan_code":"pro"}}}}`)
		cancelSig := billing.SignWebhookPayload(webhookSecret, cancelBody, time.Now().UTC())
		if cWH := postRawWebhook(cancelBody, cancelSig); cWH.StatusCode != http.StatusOK {
			t.Fatalf("%s: cancel webhook = %d, want 200", dialect, cWH.StatusCode)
		}
		if processed, err := jobs.RunAllPending(ctx, conn, a.JobRegistry()); err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending cancel = (%d, %v)", dialect, processed, err)
		}
		if limit, err := a.Billing().SeatLimit(ctx, alphaWS.ID); err != nil || limit != billing.DefaultFreeSeats {
			t.Fatalf("%s: SeatLimit after cancel = (%d, %v), want 3", dialect, limit, err)
		}
		reBlockedResp, reBlockedBody := mustPostForm(t, alice, srv.URL+"/w/alpha-bill/invites", map[string]string{
			"_csrfToken": memCSRF,
			"email":      "eve-bill@example.com",
			"role":       tenancy.RoleMember,
		})
		if reBlockedResp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(reBlockedBody, "Workspace seat limit reached.") {
			t.Fatalf("%s: 5th invite after cancel = (%d, body=%s), want 422 seat limit", dialect, reBlockedResp.StatusCode, reBlockedBody)
		}

		auditMu.Lock()
		auditCount := len(audits)
		auditMu.Unlock()
		if auditCount < 2 {
			t.Fatalf("%s: expected billing audit callbacks recorded, got %v", dialect, audits)
		}
	})
}

func extractInputCSRF(t *testing.T, body string) string {
	t.Helper()
	m := appCSRFInputRe.FindStringSubmatch(body)
	if len(m) != 2 || m[1] == "" {
		t.Fatalf("missing _csrfToken hidden input:\n%s", body)
	}
	return html.UnescapeString(m[1])
}

func extractLinkToken(t *testing.T, body, prefix string) string {
	t.Helper()
	idx := strings.Index(body, prefix)
	if idx < 0 {
		t.Fatalf("body %q missing %q", body, prefix)
	}
	raw := strings.Fields(body[idx:])[0]
	_, q, ok := strings.Cut(raw, "token=")
	if !ok || q == "" {
		t.Fatalf("missing token in %q", raw)
	}
	return q
}

func mustPostForm(t *testing.T, client *http.Client, targetURL string, fields map[string]string) (*http.Response, string) {
	t.Helper()
	form := url.Values{}
	for k, v := range fields {
		form.Set(k, v)
	}
	req, err := http.NewRequest(http.MethodPost, targetURL, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", targetURL, err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read POST %s: %v", targetURL, err)
	}
	return resp, string(body)
}

func mustGet(t *testing.T, client *http.Client, targetURL string) (*http.Response, string) {
	t.Helper()
	resp, err := client.Get(targetURL)
	if err != nil {
		t.Fatalf("GET %s: %v", targetURL, err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read GET %s: %v", targetURL, err)
	}
	return resp, string(body)
}

func mustPost(t *testing.T, client *http.Client, targetURL string, headers map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, targetURL, nil)
	if err != nil {
		t.Fatalf("NewRequest POST %s: %v", targetURL, err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", targetURL, err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read POST %s: %v", targetURL, err)
	}
	return resp, string(body)
}

func TestApplicationActivityE2EMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		testutil.SetDefaultDSN(t, dsn)
		t.Setenv("SECURITY_SALT", testValidProdSalt)
		t.Setenv("APP_FULL_BASE_URL", "http://127.0.0.1")
		t.Cleanup(func() {
			_ = routing.SetFullBaseURL("")
		})

		migApp := newTestApp(t, app.WithAppName("Activity SaaS"))
		migOut := consoletest.NewStubOutput()
		code, err := console.NewCommandRunner(migApp, "cake").Run(
			context.Background(),
			[]string{"cake", "migrations", "migrate", "--no-lock"},
			console.NewConsoleIo(migOut, consoletest.NewStubOutput(), nil),
		)
		if err != nil || code != console.CodeSuccess {
			t.Fatalf("%s: migrate code=%d err=%v out=%s", dialect, code, err, migOut.Output())
		}
		_ = migApp.Close()

		var (
			clockMu sync.Mutex
			now     = time.Date(2026, 12, 12, 7, 0, 0, 0, time.UTC)
		)
		clock := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}
		setClock := func(ts time.Time) {
			clockMu.Lock()
			now = ts
			clockMu.Unlock()
		}

		memMailer := mailer.NewMemoryTransport()
		a := newTestApp(t,
			app.WithAppName("Activity SaaS"),
			app.WithMailerTransport(memMailer),
			app.WithDBPollBroker(
				realtime.WithDBPollInterval(15*time.Millisecond),
				realtime.WithDBPollRetention(0),
			),
			app.WithActivityConfig(activity.Config{
				Now:             clock,
				StreamHeartbeat: 25 * time.Millisecond,
			}),
		)
		if a.Activity() == nil {
			t.Fatal("expected default activity plugin mounted")
		}

		datasource.Drop("default")
		ctx := context.Background()
		if err := a.Bootstrap(ctx); err != nil {
			t.Fatalf("%s: Bootstrap: %v", dialect, err)
		}
		if err := a.InitJobs(); err != nil {
			t.Fatalf("%s: InitJobs: %v", dialect, err)
		}
		if err := a.InitRealtime(ctx); err != nil {
			t.Fatalf("%s: InitRealtime: %v", dialect, err)
		}

		if !a.JobRegistry().Has(activity.DailyDigestJobKind) {
			t.Fatalf("%s: missing %s in job registry", dialect, activity.DailyDigestJobKind)
		}
		var hasDigestCron bool
		for _, cj := range a.JobScheduler().Jobs() {
			if cj.Name == activity.DailyDigestCronName && cj.Expr == "0 8 * * *" && cj.Kind == activity.DailyDigestJobKind {
				hasDigestCron = true
			}
		}
		if !hasDigestCron {
			t.Fatalf("%s: expected daily digest cron schedule, got %+v", dialect, a.JobScheduler().Jobs())
		}

		srvCfg, err := a.ServerConfig()
		if err != nil {
			t.Fatalf("%s: ServerConfig: %v", dialect, err)
		}
		srv := httptest.NewServer(cakehttp.NewServer(a, srvCfg, slog.New(slog.DiscardHandler)))
		defer srv.Close()

		newClient := func(followRedirects bool) *http.Client {
			jar, jarErr := cookiejar.New(nil)
			if jarErr != nil {
				t.Fatal(jarErr)
			}
			cl := &http.Client{Jar: jar, Timeout: 5 * time.Second}
			if !followRedirects {
				cl.CheckRedirect = func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				}
			}
			return cl
		}

		rawConn, err := datasource.Get("default")
		if err != nil {
			t.Fatal(err)
		}
		conn := rawConn.(*database.Connection)
		const base = "http://127.0.0.1"

		registerVerify := func(name, email string) string {
			t.Helper()
			cl := newClient(false)
			_, regHTML := mustGet(t, cl, srv.URL+"/auth/register")
			mustPostForm(t, cl, srv.URL+"/auth/register", map[string]string{
				"_csrfToken": extractInputCSRF(t, regHTML),
				"name":       name,
				"email":      email,
				"password":   "super-secret-pass-123",
			})
			if _, jErr := jobs.RunAllPending(ctx, conn, a.JobRegistry()); jErr != nil {
				t.Fatalf("%s: RunAllPending register %s: %v", dialect, email, jErr)
			}
			verifyTok := extractLinkToken(t, memMailer.Last().GetBodyText(), base+"/auth/verify?token=")
			_, verHTML := mustGet(t, cl, srv.URL+"/auth/verify?token="+verifyTok)
			mustPostForm(t, cl, srv.URL+"/auth/verify", map[string]string{
				"_csrfToken": extractInputCSRF(t, verHTML),
				"token":      verifyTok,
			})
			u, fErr := a.Auth().UserStore().FindByEmail(ctx, email)
			if fErr != nil || u == nil {
				t.Fatalf("%s: FindByEmail(%s): (%+v, %v)", dialect, email, u, fErr)
			}
			return u.ID
		}

		loginUser := func(cl *http.Client, email string) {
			t.Helper()
			_, loginHTML := mustGet(t, cl, srv.URL+"/auth/login")
			resp, _ := mustPostForm(t, cl, srv.URL+"/auth/login", map[string]string{
				"_csrfToken": extractInputCSRF(t, loginHTML),
				"email":      email,
				"password":   "super-secret-pass-123",
			})
			if resp.StatusCode != http.StatusFound {
				t.Fatalf("%s: login %s failed: %d", dialect, email, resp.StatusCode)
			}
		}

		userAID := registerVerify("Alice Alpha", "alice-act@example.com")
		userBID := registerVerify("Bob Beta", "bob-act@example.com")
		userCID := registerVerify("Carol Member", "carol-act@example.com")
		memMailer.Reset()

		// Seed two isolated workspaces (alpha owned by Alice, beta owned by Bob),
		// plus add Carol as a regular RoleMember in Alpha.
		seeded, err := tenancy.SeedTwoWorkspaces(ctx, conn, userAID, userBID)
		if err != nil {
			t.Fatalf("%s: SeedTwoWorkspaces: %v", dialect, err)
		}
		if _, err := a.Tenancy().Memberships().Save(ctx, &tenancy.Membership{
			WorkspaceID: seeded.Alpha.ID,
			UserID:      userCID,
			Role:        tenancy.RoleMember,
		}); err != nil {
			t.Fatalf("%s: save Carol membership: %v", dialect, err)
		}

		// Record Beta events 1,2,3 at T-48h (outside digest 24h window), then Alpha event 4 at T-30m.
		for i := 1; i <= 3; i++ {
			if err := a.Activity().Record(ctx, seeded.Beta.ID, userBID, "beta.seeded", "obj:"+strconv.Itoa(i), map[string]any{"secret": "beta-only"}); err != nil {
				t.Fatalf("%s: seed beta event %d: %v", dialect, i, err)
			}
		}
		setClock(time.Date(2026, 12, 14, 7, 30, 0, 0, time.UTC))
		if err := a.Activity().Record(ctx, seeded.Alpha.ID, userAID, "alpha.seeded", "doc:4", map[string]any{"note": "alpha-initial"}); err != nil {
			t.Fatalf("%s: seed alpha event 4: %v", dialect, err)
		}

		// Unauthenticated request to /w/alpha/activity redirects to /auth/login.
		anonClient := newClient(false)
		unauthResp, _ := mustGet(t, anonClient, srv.URL+"/w/alpha/activity")
		if unauthResp.StatusCode != http.StatusFound || !strings.HasPrefix(unauthResp.Header.Get("Location"), base+"/auth/login") {
			t.Fatalf("%s: unauth /w/alpha/activity = %d Location=%q", dialect, unauthResp.StatusCode, unauthResp.Header.Get("Location"))
		}

		// Log in Alice (redirects don't need following for SSE; use non-redirect client for login & 404 checks).
		aliceClient := newClient(false)
		loginUser(aliceClient, "alice-act@example.com")

		// Cross-tenant isolation: Alice requesting Beta's activity page or SSE stream gets 404 Not Found.
		betaPageResp, _ := mustGet(t, aliceClient, srv.URL+"/w/beta/activity")
		if betaPageResp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: cross-tenant GET /w/beta/activity = %d, want 404", dialect, betaPageResp.StatusCode)
		}
		betaStreamReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/w/beta/activity/stream", nil)
		betaStreamResp, err := aliceClient.Do(betaStreamReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = betaStreamResp.Body.Close()
		if betaStreamResp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: cross-tenant GET /w/beta/activity/stream = %d, want 404", dialect, betaStreamResp.StatusCode)
		}

		// Cross-tenant Last-Event-ID replay: sending Last-Event-ID: 0 on Alpha returns ONLY Alpha's events (>=4), NEVER Beta's 1..3.
		sseReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/w/alpha/activity/stream", nil)
		sseReq.Header.Set("Last-Event-ID", "0")
		sseResp, err := aliceClient.Do(sseReq)
		if err != nil {
			t.Fatalf("%s: GET /w/alpha/activity/stream: %v", dialect, err)
		}
		if sseResp.StatusCode != http.StatusOK || sseResp.Header.Get("Cache-Control") != "no-cache, no-store" {
			_ = sseResp.Body.Close()
			t.Fatalf("%s: SSE response status=%d cc=%q", dialect, sseResp.StatusCode, sseResp.Header.Get("Cache-Control"))
		}
		sseReader := bufio.NewReader(sseResp.Body)
		replayedFrame, readErr := readAppSSEFrame(sseReader)
		if readErr != nil {
			_ = sseResp.Body.Close()
			t.Fatalf("%s: read replayed SSE frame: %v", dialect, readErr)
		}
		if !strings.Contains(replayedFrame, "alpha.seeded") {
			_ = sseResp.Body.Close()
			t.Fatalf("%s: expected alpha.seeded in replay, got:\n%s", dialect, replayedFrame)
		}
		if strings.Contains(replayedFrame, "beta.seeded") || strings.Contains(replayedFrame, "auth.login") {
			_ = sseResp.Body.Close()
			t.Fatalf("%s: replay leaked cross-tenant or account-level auth event:\n%s", dialect, replayedFrame)
		}

		// Trigger real tenancy action via HTTP (invite Carol/Dave) -> live SSE delivery!
		_, membersHTML := mustGet(t, aliceClient, srv.URL+"/w/alpha/members")
		invResp, invBody := mustPostForm(t, aliceClient, srv.URL+"/w/alpha/invites", map[string]string{
			"_csrfToken": extractInputCSRF(t, membersHTML),
			"email":      "dave-act@example.com",
			"role":       tenancy.RoleMember,
		})
		if invResp.StatusCode != http.StatusFound {
			_ = sseResp.Body.Close()
			t.Fatalf("%s: invite POST = %d body=%s", dialect, invResp.StatusCode, invBody)
		}
		inviteFrame, err := readAppSSEFrame(sseReader)
		if err != nil || !strings.Contains(inviteFrame, "tenancy.invite_created") {
			_ = sseResp.Body.Close()
			t.Fatalf("%s: expected live tenancy.invite_created SSE frame, got %q err=%v", dialect, inviteFrame, err)
		}

		// Cross-hub DBPollBroker test: simulate a second background worker process with its own DB connection + DBPollBroker + Hub.
		cfgWorker, err := datasource.ParseDSN(dsn)
		if err != nil {
			t.Fatal(err)
		}
		if err := datasource.SetConfig("app_worker_conn", cfgWorker); err != nil {
			t.Fatal(err)
		}
		rawWorkerConn, err := datasource.Get("app_worker_conn")
		if err != nil {
			t.Fatal(err)
		}
		workerConn := rawWorkerConn.(*database.Connection)
		t.Cleanup(func() {
			datasource.Drop("app_worker_conn")
			_ = workerConn.Close()
		})
		workerBroker, err := realtime.NewDBPollBroker(ctx, workerConn,
			realtime.WithDBPollInterval(15*time.Millisecond),
			realtime.WithDBPollRetention(0),
		)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = workerBroker.Close() })
		workerHub := realtime.NewHub(realtime.WithBroker(workerBroker))
		t.Cleanup(func() { _ = workerHub.Close() })
		workerActivity := activity.New(activity.Config{
			ConnectionName: "app_worker_conn",
			Hub:            workerHub,
			Now:            clock,
		})

		if err := workerActivity.Record(ctx, seeded.Alpha.ID, userAID, "worker.sync_completed", "sync:1", map[string]any{"rows": 42}); err != nil {
			_ = sseResp.Body.Close()
			t.Fatalf("%s: workerActivity.Record: %v", dialect, err)
		}
		workerFrame, err := readAppSSEFrame(sseReader)
		_ = sseResp.Body.Close()
		if err != nil || !strings.Contains(workerFrame, "worker.sync_completed") {
			t.Fatalf("%s: expected live DBPollBroker frame from worker process, got %q err=%v", dialect, workerFrame, err)
		}

		// GET /w/alpha/activity renders HTML with CSP nonce, HTMX refresh, and all recorded Alpha events (zero Beta events).
		actResp, actHTML := mustGet(t, aliceClient, srv.URL+"/w/alpha/activity")
		if actResp.StatusCode != http.StatusOK {
			t.Fatalf("%s: GET /w/alpha/activity = %d body=%s", dialect, actResp.StatusCode, actHTML)
		}
		if actResp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: activity page Cache-Control = %q, want no-store", dialect, actResp.Header.Get("Cache-Control"))
		}
		actCSP := actResp.Header.Get("Content-Security-Policy")
		actNonceMatch := scriptNonceRe.FindStringSubmatch(actHTML)
		if len(actNonceMatch) != 2 || !strings.Contains(actCSP, "'nonce-"+html.UnescapeString(actNonceMatch[1])+"'") {
			t.Fatalf("%s: missing matching CSP nonce on /w/alpha/activity: csp=%q", dialect, actCSP)
		}
		for _, wantVerb := range []string{"alpha.seeded", "tenancy.invite_created", "worker.sync_completed"} {
			if !strings.Contains(actHTML, wantVerb) {
				t.Fatalf("%s: /w/alpha/activity missing %q:\n%s", dialect, wantVerb, actHTML)
			}
		}
		// Fable M1 regression: account-level auth events must NEVER fan out into workspace feeds.
		if strings.Contains(actHTML, "auth.login") {
			t.Fatalf("%s: /w/alpha/activity leaked account-level auth.login event:\n%s", dialect, actHTML)
		}
		if strings.Contains(actHTML, "beta.seeded") {
			t.Fatalf("%s: /w/alpha/activity leaked Beta event:\n%s", dialect, actHTML)
		}

		// Fable M2 regression: an unverified workspace owner must NEVER receive daily digest emails.
		unverifiedOwner, _, err := a.Auth().UserStore().Register(ctx, map[string]any{
			"name":     "Unverified Owner",
			"email":    "unverified-digest@example.com",
			"password": "super-secret-pass-123",
		})
		if err != nil {
			t.Fatalf("%s: register unverified owner: %v", dialect, err)
		}
		spamWS, _, err := a.Tenancy().Store().CreateWorkspace(ctx, unverifiedOwner.ID, "Unverified Workspace", "unverified-ws")
		if err != nil {
			t.Fatalf("%s: create unverified workspace: %v", dialect, err)
		}
		if err := a.Activity().Record(ctx, spamWS.ID, unverifiedOwner.ID, "spam.event", "obj:1", nil); err != nil {
			t.Fatalf("%s: record unverified workspace event: %v", dialect, err)
		}

		// Daily digest cron test: drain pending invite mail first, then enqueue activity.daily_digest at 08:00 UTC.
		if _, err := jobs.RunAllPending(ctx, conn, a.JobRegistry()); err != nil {
			t.Fatalf("%s: drain invite mail: %v", dialect, err)
		}
		memMailer.Reset()
		setClock(time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC))

		if _, err := a.JobQueue().Enqueue(ctx, activity.DailyDigestJobKind, struct{}{}); err != nil {
			t.Fatalf("%s: Enqueue daily digest: %v", dialect, err)
		}
		processed, err := jobs.RunAllPending(ctx, conn, a.JobRegistry())
		if err != nil || processed != 2 {
			t.Fatalf("%s: RunAllPending digest = (%d, %v), want (2, nil)", dialect, processed, err)
		}
		memMailer.AssertCount(t, 1)
		digestMsg := memMailer.Last()
		digestTo := digestMsg.GetTo()
		if len(digestTo) != 1 || digestTo["alice-act@example.com"] == "" {
			t.Fatalf("%s: expected digest sent ONLY to Alice (Alpha owner), got %+v", dialect, digestTo)
		}
		if !strings.Contains(digestMsg.GetBodyHtml(), "tenancy.invite_created") || strings.Contains(digestMsg.GetBodyHtml(), "beta.seeded") {
			t.Fatalf("%s: unexpected digest HTML content:\n%s", dialect, digestMsg.GetBodyHtml())
		}

		// Close the primary test app cleanly before spinning up shortApp on the same DSN.
		srv.Close()
		if err := a.Close(); err != nil {
			t.Fatalf("%s: a.Close: %v", dialect, err)
		}

		// StreamMaxLifetime cap test on full app shell (150ms).
		shortApp := newTestApp(t,
			app.WithAppName("Short Stream"),
			app.WithMailerTransport(memMailer),
			app.WithActivityConfig(activity.Config{
				StreamMaxLifetime: 150 * time.Millisecond,
				StreamHeartbeat:   20 * time.Millisecond,
			}),
		)
		if err := shortApp.Bootstrap(ctx); err != nil {
			t.Fatal(err)
		}
		if err := shortApp.InitRealtime(ctx); err != nil {
			t.Fatal(err)
		}
		shortCfg, err := shortApp.ServerConfig()
		if err != nil {
			t.Fatal(err)
		}
		shortSrv := httptest.NewServer(cakehttp.NewServer(shortApp, shortCfg, slog.New(slog.DiscardHandler)))
		defer shortSrv.Close()

		shortClient := newClient(false)
		_, shortLoginHTML := mustGet(t, shortClient, shortSrv.URL+"/auth/login")
		loginPost, _ := mustPostForm(t, shortClient, shortSrv.URL+"/auth/login", map[string]string{
			"_csrfToken": extractInputCSRF(t, shortLoginHTML),
			"email":      "alice-act@example.com",
			"password":   "super-secret-pass-123",
		})
		if loginPost.StatusCode != http.StatusFound {
			t.Fatalf("%s: shortApp login = %d", dialect, loginPost.StatusCode)
		}
		start := time.Now()
		capReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, shortSrv.URL+"/w/alpha/activity/stream", nil)
		capResp, err := shortClient.Do(capReq)
		if err != nil {
			t.Fatal(err)
		}
		_, readErr = io.ReadAll(capResp.Body)
		_ = capResp.Body.Close()
		elapsed := time.Since(start)
		if readErr != nil {
			t.Fatalf("%s: capped stream read error: %v", dialect, readErr)
		}
		if elapsed < 100*time.Millisecond || elapsed > 2*time.Second {
			t.Fatalf("%s: capped stream elapsed = %v, want ~150ms", dialect, elapsed)
		}
	})
}

func readAppSSEFrame(r *bufio.Reader) (string, error) {
	var b strings.Builder
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return b.String(), err
		}
		if strings.HasPrefix(line, ":") {
			_, _ = r.ReadString('\n')
			continue
		}
		b.WriteString(line)
		if line == "\n" && b.Len() > 1 {
			return b.String(), nil
		}
	}
}

func TestApplicationAdminE2EMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		testutil.SetDefaultDSN(t, dsn)
		t.Setenv("SECURITY_SALT", testValidProdSalt)
		t.Setenv("APP_FULL_BASE_URL", "http://127.0.0.1")
		t.Cleanup(func() {
			_ = routing.SetFullBaseURL("")
		})

		migApp := newTestApp(t, app.WithAppName("Admin SaaS"))
		migOut := consoletest.NewStubOutput()
		code, err := console.NewCommandRunner(migApp, "cake").Run(
			context.Background(),
			[]string{"cake", "migrations", "migrate", "--no-lock"},
			console.NewConsoleIo(migOut, consoletest.NewStubOutput(), nil),
		)
		if err != nil || code != console.CodeSuccess {
			t.Fatalf("%s: migrate code=%d err=%v out=%s", dialect, code, err, migOut.Output())
		}
		_ = migApp.Close()

		var (
			auditMu sync.Mutex
			audits  []string
		)
		memMailer := mailer.NewMemoryTransport()
		a := newTestApp(t,
			app.WithAppName("Admin SaaS"),
			app.WithMailerTransport(memMailer),
			app.WithAdminConfig(admin.Config{
				Audit: func(_ context.Context, _, actorID, verb, object string, _ map[string]any) error {
					auditMu.Lock()
					audits = append(audits, verb+":"+actorID+":"+object)
					auditMu.Unlock()
					return nil
				},
			}),
		)
		if a.Admin() == nil {
			t.Fatal("expected default admin plugin mounted")
		}

		datasource.Drop("default")
		ctx := context.Background()
		if err := a.Bootstrap(ctx); err != nil {
			t.Fatalf("%s: Bootstrap: %v", dialect, err)
		}
		if err := a.InitJobs(); err != nil {
			t.Fatalf("%s: InitJobs: %v", dialect, err)
		}
		srvCfg, err := a.ServerConfig()
		if err != nil {
			t.Fatalf("%s: ServerConfig: %v", dialect, err)
		}
		srv := httptest.NewServer(cakehttp.NewServer(a, srvCfg, slog.New(slog.DiscardHandler)))
		defer srv.Close()

		newClient := func() *http.Client {
			jar, jarErr := cookiejar.New(nil)
			if jarErr != nil {
				t.Fatal(jarErr)
			}
			return &http.Client{
				Jar: jar,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
		}

		rawConn, err := datasource.Get("default")
		if err != nil {
			t.Fatal(err)
		}
		conn := rawConn.(*database.Connection)
		const base = "http://127.0.0.1"

		registerVerifyLogin := func(name, email string) (*http.Client, *auth.User) {
			t.Helper()
			cl := newClient()
			_, regHTML := mustGet(t, cl, srv.URL+"/auth/register")
			mustPostForm(t, cl, srv.URL+"/auth/register", map[string]string{
				"_csrfToken": extractInputCSRF(t, regHTML),
				"name":       name,
				"email":      email,
				"password":   "super-secret-pass-123",
			})
			if _, jErr := jobs.RunAllPending(ctx, conn, a.JobRegistry()); jErr != nil {
				t.Fatalf("%s: RunAllPending register %s: %v", dialect, email, jErr)
			}
			verifyTok := extractLinkToken(t, memMailer.Last().GetBodyText(), base+"/auth/verify?token=")
			_, verHTML := mustGet(t, cl, srv.URL+"/auth/verify?token="+verifyTok)
			mustPostForm(t, cl, srv.URL+"/auth/verify", map[string]string{
				"_csrfToken": extractInputCSRF(t, verHTML),
				"token":      verifyTok,
			})
			_, loginHTML := mustGet(t, cl, srv.URL+"/auth/login")
			resp, _ := mustPostForm(t, cl, srv.URL+"/auth/login", map[string]string{
				"_csrfToken": extractInputCSRF(t, loginHTML),
				"email":      email,
				"password":   "super-secret-pass-123",
			})
			if resp.StatusCode != http.StatusFound {
				t.Fatalf("%s: login %s failed: %d", dialect, email, resp.StatusCode)
			}
			u, fErr := a.Auth().UserStore().FindByEmail(ctx, email)
			if fErr != nil || u == nil {
				t.Fatalf("%s: FindByEmail(%s): (%+v, %v)", dialect, email, u, fErr)
			}
			return cl, u
		}

		aliceClient, alice := registerVerifyLogin("Alice Admin", "alice-adm@example.com")
		bobClient, bob := registerVerifyLogin("Bob Regular", "bob-adm@example.com")
		charlieClient, charlie := registerVerifyLogin("Charlie Root", "charlie-adm@example.com")
		memMailer.Reset()

		// Seed workspaces and billing subscription for Admin/Workspaces, Admin/Subscriptions, and impersonation checks.
		ws, _, err := a.Tenancy().Store().CreateWorkspace(ctx, alice.ID, "Admin Seed Org", "admin-seed-org")
		if err != nil {
			t.Fatalf("%s: CreateWorkspace: %v", dialect, err)
		}
		bobWS, _, err := a.Tenancy().Store().CreateWorkspace(ctx, bob.ID, "Bob Workspace", "bob-ws")
		if err != nil {
			t.Fatalf("%s: CreateWorkspace bob: %v", dialect, err)
		}
		seededSub := &billing.Subscription{
			WorkspaceID:            ws.ID,
			Provider:               "dev",
			ProviderCustomerID:     "cus_adm_seed",
			ProviderSubscriptionID: "sub_adm_seed",
			PlanCode:               billing.PlanPro,
			Status:                 billing.StatusActive,
		}
		if _, err := a.Billing().Store().Subscriptions().Save(ctx, seededSub); err != nil {
			t.Fatalf("%s: save subscription: %v", dialect, err)
		}

		// Seed one dead job in gocake_jobs.
		qi := conn.QuoteIdentifier
		nowText := time.Now().UTC().Format("2006-01-02 15:04:05.000000")
		if _, err := conn.Execute(ctx, fmt.Sprintf(
			"INSERT INTO %s (%s, %s, %s, %s, %s, %s, %s, %s, %s) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
			qi(jobs.DefaultTable),
			qi("queue"), qi("kind"), qi("payload"), qi("state"),
			qi("attempt"), qi("max_attempts"), qi("run_at"), qi("last_error"), qi("created"),
		), "default", "admin.dead_test", "{}", "dead", 3, 3, nowText, "hard failure", nowText); err != nil {
			t.Fatalf("%s: insert dead job: %v", dialect, err)
		}
		var deadJobID int64
		rows, err := conn.Query(ctx, fmt.Sprintf("SELECT MAX(%s) FROM %s", qi("id"), qi(jobs.DefaultTable)))
		if err != nil {
			t.Fatal(err)
		}
		if rows.Next() {
			_ = rows.Scan(&deadJobID)
		}
		_ = rows.Close()

		// 1. Unauthenticated /admin redirects to /auth/login.
		anonClient := newClient()
		unauthResp, _ := mustGet(t, anonClient, srv.URL+"/admin")
		if unauthResp.StatusCode != http.StatusFound || !strings.HasPrefix(unauthResp.Header.Get("Location"), base+"/auth/login") {
			t.Fatalf("%s: unauth /admin = %d Location=%q", dialect, unauthResp.StatusCode, unauthResp.Header.Get("Location"))
		}

		// 2. Non-admin authenticated user receives 403 Forbidden across all /admin* routes.
		_, dashHTML := mustGet(t, aliceClient, srv.URL+"/dashboard")
		if strings.Contains(dashHTML, `href="/admin"`) {
			t.Fatalf("%s: non-admin dashboard unexpectedly exposed /admin link", dialect)
		}
		aliceCSRF := extractInputCSRF(t, dashHTML)
		for _, path := range []string{"/admin", "/admin/jobs", "/admin/users", "/admin/users/view/" + bob.ID, "/admin/workspaces", "/admin/subscriptions"} {
			r, _ := mustGet(t, aliceClient, srv.URL+path)
			if r.StatusCode != http.StatusForbidden {
				t.Fatalf("%s: regular user GET %s = %d, want 403", dialect, path, r.StatusCode)
			}
			if r.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("%s: 403 on %s missing Cache-Control: no-store (%q)", dialect, path, r.Header.Get("Cache-Control"))
			}
		}
		retryDenied, _ := mustPostForm(t, aliceClient, fmt.Sprintf("%s/admin/jobs/%d/retry", srv.URL, deadJobID), map[string]string{
			"_csrfToken": aliceCSRF,
		})
		if retryDenied.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: regular user POST retry = %d, want 403", dialect, retryDenied.StatusCode)
		}
		impDenied, _ := mustPostForm(t, aliceClient, srv.URL+"/admin/impersonate", map[string]string{
			"_csrfToken": aliceCSRF,
			"user_id":    bob.ID,
		})
		if impDenied.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: regular user POST impersonate = %d, want 403", dialect, impDenied.StatusCode)
		}

		// 3. Grant super-admin via CLI only (`cake admin grant-super-admin`).
		runAdminCLI := func(cliArgs ...string) {
			t.Helper()
			out := consoletest.NewStubOutput()
			errOut := consoletest.NewStubOutput()
			cio := console.NewConsoleIo(out, errOut, nil)
			cliCode, cliErr := console.NewCommandRunner(a, "cake").Run(ctx, append([]string{"cake"}, cliArgs...), cio)
			if cliErr != nil || cliCode != console.CodeSuccess {
				t.Fatalf("%s: cake %s failed: code=%d err=%v out=%s errOut=%s", dialect, strings.Join(cliArgs, " "), cliCode, cliErr, out.Output(), errOut.Output())
			}
		}
		runAdminCLI("admin", "grant-super-admin", alice.Email)
		runAdminCLI("admin", "grant-super-admin", charlie.Email)

		// Now Alice sees Admin nav link and gets 200 OK on all admin routes + Activity workspace nav.
		_, dashAdminHTML := mustGet(t, aliceClient, srv.URL+"/dashboard")
		if !strings.Contains(dashAdminHTML, `href="/admin"`) {
			t.Fatalf("%s: expected /admin nav link for super-admin:\n%s", dialect, dashAdminHTML)
		}
		_, wsHTML := mustGet(t, aliceClient, srv.URL+"/w/"+ws.Slug)
		if !strings.Contains(wsHTML, `href="/w/`+ws.Slug+`/activity"`) {
			t.Fatalf("%s: expected workspace Activity nav link:\n%s", dialect, wsHTML)
		}

		for _, path := range []string{"/admin", "/admin/users", "/admin/workspaces", "/admin/subscriptions", "/admin/jobs"} {
			r, body := mustGet(t, aliceClient, srv.URL+path)
			if r.StatusCode != http.StatusOK {
				t.Fatalf("%s: super-admin GET %s = %d body=%s", dialect, path, r.StatusCode, body)
			}
			if r.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("%s: super-admin GET %s missing Cache-Control: no-store", dialect, path)
			}
			csp := r.Header.Get("Content-Security-Policy")
			nonceMatch := scriptNonceRe.FindStringSubmatch(body)
			if len(nonceMatch) != 2 || !strings.Contains(csp, "'nonce-"+html.UnescapeString(nonceMatch[1])+"'") {
				t.Fatalf("%s: missing matching CSP nonce on %s: csp=%q", dialect, path, csp)
			}
			if strings.Contains(body, "onclick=") {
				t.Fatalf("%s: unexpected inline onclick handler on %s", dialect, path)
			}
		}

		// 4. Scaffold CRUD & mass-assignment defense on Admin/Users.
		editGetResp, editHTML := mustGet(t, aliceClient, srv.URL+"/admin/users/edit/"+bob.ID)
		if editGetResp.StatusCode != http.StatusOK {
			t.Fatalf("%s: GET /admin/users/edit = %d body=%s", dialect, editGetResp.StatusCode, editHTML)
		}
		if strings.Contains(editHTML, `name="is_super_admin"`) || strings.Contains(editHTML, `name="password_hash"`) || strings.Contains(editHTML, `name="email_verified_at"`) || strings.Contains(editHTML, "onclick=") {
			t.Fatalf("%s: unsafe field or inline handler exposed on admin user edit form:\n%s", dialect, editHTML)
		}
		origHash := bob.PasswordHash
		editPostResp, editPostBody := mustPostForm(t, aliceClient, srv.URL+"/admin/users/edit/"+bob.ID, map[string]string{
			"_csrfToken":        extractInputCSRF(t, editHTML),
			"name":              "Bob Edited",
			"is_super_admin":    "true",
			"password_hash":     "hacked-hash",
			"email_verified_at": "",
		})
		if editPostResp.StatusCode != http.StatusFound {
			t.Fatalf("%s: POST /admin/users/edit = %d body=%s", dialect, editPostResp.StatusCode, editPostBody)
		}
		reloadedBob, err := a.Auth().UserStore().FindByID(ctx, bob.ID)
		if err != nil || reloadedBob == nil {
			t.Fatal(err)
		}
		if reloadedBob.Name != "Bob Edited" || reloadedBob.IsSuperAdmin || reloadedBob.PasswordHash != origHash || !reloadedBob.IsVerified() {
			t.Fatalf("%s: mass-assignment defense failed! bob=%+v origHash=%q", dialect, reloadedBob, origHash)
		}

		// Disallowed scaffold actions: users/add, users/delete, workspaces/add, workspaces/delete, and subscriptions/edit return 403.
		if r, _ := mustGet(t, aliceClient, srv.URL+"/admin/users/add"); r.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: GET /admin/users/add = %d, want 403", dialect, r.StatusCode)
		}
		// (M2) Destructive delete on AdminUsersController is disabled and leaves user untouched.
		_, admUsersHTML := mustGet(t, aliceClient, srv.URL+"/admin/users")
		userDelResp, _ := mustPostForm(t, aliceClient, srv.URL+"/admin/users/delete/"+bob.ID, map[string]string{
			"_csrfToken": extractInputCSRF(t, admUsersHTML),
		})
		if userDelResp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: POST /admin/users/delete = %d, want 403", dialect, userDelResp.StatusCode)
		}
		if stillBob, fErr := a.Auth().UserStore().FindByID(ctx, bob.ID); fErr != nil || stillBob == nil {
			t.Fatalf("%s: Bob deleted or missing after 403 delete: (%+v, %v)", dialect, stillBob, fErr)
		}

		// Workspaces scaffold edit succeeds; add & destructive delete are disabled (M3).
		_, wsEditHTML := mustGet(t, aliceClient, srv.URL+"/admin/workspaces/edit/"+ws.ID)
		wsEditResp, _ := mustPostForm(t, aliceClient, srv.URL+"/admin/workspaces/edit/"+ws.ID, map[string]string{
			"_csrfToken": extractInputCSRF(t, wsEditHTML),
			"name":       "Admin Renamed Org",
			"slug":       ws.Slug,
		})
		if wsEditResp.StatusCode != http.StatusFound {
			t.Fatalf("%s: POST /admin/workspaces/edit = %d", dialect, wsEditResp.StatusCode)
		}
		if r, _ := mustGet(t, aliceClient, srv.URL+"/admin/workspaces/add"); r.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: GET /admin/workspaces/add = %d, want 403", dialect, r.StatusCode)
		}
		_, admWSHTML := mustGet(t, aliceClient, srv.URL+"/admin/workspaces")
		wsDelResp, _ := mustPostForm(t, aliceClient, srv.URL+"/admin/workspaces/delete/"+ws.ID, map[string]string{
			"_csrfToken": extractInputCSRF(t, admWSHTML),
		})
		if wsDelResp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: POST /admin/workspaces/delete = %d, want 403", dialect, wsDelResp.StatusCode)
		}
		if stillWS, fErr := a.Tenancy().Store().FindWorkspaceByID(ctx, ws.ID); fErr != nil || stillWS == nil {
			t.Fatalf("%s: workspace missing after 403 delete: (%+v, %v)", dialect, stillWS, fErr)
		}
		if stillMems, mErr := a.Tenancy().Store().ListMemberships(ctx, ws.ID); mErr != nil || len(stillMems) == 0 {
			t.Fatalf("%s: workspace memberships missing after 403 delete: (%+v, %v)", dialect, stillMems, mErr)
		}
		if stillSub, sErr := a.Billing().Store().FindSubscription(ctx, ws.ID); sErr != nil || stillSub == nil || stillSub.ID != seededSub.ID {
			t.Fatalf("%s: workspace subscription missing after 403 delete: (%+v, %v)", dialect, stillSub, sErr)
		}

		// Subscriptions scaffold displays seeded subscription and stays read-only (view=200, edit=403).
		_, subHTML := mustGet(t, aliceClient, srv.URL+"/admin/subscriptions")
		if !strings.Contains(subHTML, "pro") || !strings.Contains(subHTML, "active") {
			t.Fatalf("%s: /admin/subscriptions missing seeded subscription:\n%s", dialect, subHTML)
		}
		if subViewResp, subViewHTML := mustGet(t, aliceClient, srv.URL+"/admin/subscriptions/view/"+seededSub.ID); subViewResp.StatusCode != http.StatusOK || !strings.Contains(subViewHTML, "sub_adm_seed") {
			t.Fatalf("%s: GET /admin/subscriptions/view = %d body=%s", dialect, subViewResp.StatusCode, subViewHTML)
		}
		if subEditResp, _ := mustGet(t, aliceClient, srv.URL+"/admin/subscriptions/edit/"+seededSub.ID); subEditResp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: GET /admin/subscriptions/edit = %d, want 403", dialect, subEditResp.StatusCode)
		}

		// Direct controller defense-in-depth (bypassing prefix middleware): regular user Bob fails 403 on all 3 scaffolds.
		for _, path := range []string{"/admin/users", "/admin/workspaces", "/admin/subscriptions"} {
			r, parseErr := a.RouteCollection().ParseRequest(cakehttp.NewServerRequest(httptest.NewRequest(http.MethodGet, path, nil)))
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			directReq := cakehttp.NewServerRequest(httptest.NewRequest(http.MethodGet, path, nil)).
				WithAttribute(routing.ParamsAttribute, r).
				WithAttribute(routing.RoutesAttribute, a.RouteCollection()).
				WithAttribute("identity", bob)
			if _, dErr := a.ControllerFactory().Handle(directReq); cakehttp.ErrorStatus(dErr) != http.StatusForbidden {
				t.Fatalf("%s: direct scaffold %s without middleware for regular user = %v, want 403", dialect, path, dErr)
			}
		}

		// 5. Jobs Inspector & Retry Panel (including HTMX refresh header).
		hxReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/admin/jobs", nil)
		hxReq.Header.Set("HX-Request", "true")
		hxResp, err := aliceClient.Do(hxReq)
		if err != nil {
			t.Fatal(err)
		}
		hxBytes, _ := io.ReadAll(hxResp.Body)
		_ = hxResp.Body.Close()
		if hxResp.StatusCode != http.StatusOK || !strings.Contains(string(hxBytes), `id="jobs-table-wrap"`) {
			t.Fatalf("%s: HTMX GET /admin/jobs = %d body=%s", dialect, hxResp.StatusCode, string(hxBytes))
		}
		_, jobsHTML := mustGet(t, aliceClient, srv.URL+"/admin/jobs")
		if !strings.Contains(jobsHTML, "admin.dead_test") || !strings.Contains(jobsHTML, "hard failure") || !strings.Contains(jobsHTML, `hx-get="/admin/jobs"`) {
			t.Fatalf("%s: /admin/jobs missing expected content:\n%s", dialect, jobsHTML)
		}
		retryResp, _ := mustPostForm(t, aliceClient, fmt.Sprintf("%s/admin/jobs/%d/retry", srv.URL, deadJobID), map[string]string{
			"_csrfToken": extractInputCSRF(t, jobsHTML),
		})
		if retryResp.StatusCode != http.StatusFound || retryResp.Header.Get("Location") != base+"/admin/jobs" {
			t.Fatalf("%s: POST retry = %d Location=%q", dialect, retryResp.StatusCode, retryResp.Header.Get("Location"))
		}
		var (
			retState   string
			retAttempt int
			retErr     sql.NullString
		)
		jRows, err := conn.Query(ctx, fmt.Sprintf("SELECT %s, %s, %s FROM %s WHERE %s = ?", qi("state"), qi("attempt"), qi("last_error"), qi(jobs.DefaultTable), qi("id")), deadJobID)
		if err != nil {
			t.Fatal(err)
		}
		if jRows.Next() {
			_ = jRows.Scan(&retState, &retAttempt, &retErr)
		}
		_ = jRows.Close()
		if retState != "pending" || retAttempt != 0 || retErr.Valid {
			t.Fatalf("%s: expected retried job pending/0/NULL, got (%q, %d, %+v)", dialect, retState, retAttempt, retErr)
		}

		// 6. Impersonation Guard + Session Rotation + Stop Impersonating.
		sessionCookieValue := func(cl *http.Client) string {
			u, _ := url.Parse(srv.URL)
			for _, c := range cl.Jar.Cookies(u) {
				if c.Name == cakehttp.DefaultSessionCookie {
					return c.Value
				}
			}
			return ""
		}

		_, admIdxHTML := mustGet(t, aliceClient, srv.URL+"/admin")
		admCSRF := extractInputCSRF(t, admIdxHTML)
		preCookie := sessionCookieValue(aliceClient)

		// Cannot impersonate super-admin Charlie (403) or self Alice (403).
		impCharlieResp, _ := mustPostForm(t, aliceClient, srv.URL+"/admin/impersonate", map[string]string{
			"_csrfToken": admCSRF,
			"user_id":    charlie.ID,
		})
		if impCharlieResp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: impersonate super-admin Charlie = %d, want 403", dialect, impCharlieResp.StatusCode)
		}
		impSelfResp, _ := mustPostForm(t, aliceClient, srv.URL+"/admin/impersonate", map[string]string{
			"_csrfToken": admCSRF,
			"user_id":    alice.ID,
		})
		if impSelfResp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: impersonate self Alice = %d, want 403", dialect, impSelfResp.StatusCode)
		}

		// Create one pre-existing API token for Bob so we can verify M1 blocks both creation and revocation.
		_, bobTokHTML := mustGet(t, bobClient, srv.URL+"/auth/tokens")
		bobTokCreateResp, bobTokCreateBody := mustPostForm(t, bobClient, srv.URL+"/auth/tokens", map[string]string{
			"_csrfToken": extractInputCSRF(t, bobTokHTML),
			"name":       "Bob Existing Token",
		})
		if bobTokCreateResp.StatusCode != http.StatusCreated {
			t.Fatalf("%s: Bob create token = %d body=%s", dialect, bobTokCreateResp.StatusCode, bobTokCreateBody)
		}
		bobExistingTok := extractTokenSecret(t, bobTokCreateBody)
		countBobAPITokens := func() int {
			var cnt int
			r, qErr := conn.Query(ctx, "SELECT COUNT(*) FROM gocake_auth_tokens WHERE user_id = ? AND purpose = ?", bob.ID, "api_token")
			if qErr != nil {
				t.Fatal(qErr)
			}
			defer func() { _ = r.Close() }()
			if r.Next() {
				_ = r.Scan(&cnt)
			}
			return cnt
		}
		var bobExistingTokID int64
		tokIDRows, err := conn.Query(ctx, "SELECT id FROM gocake_auth_tokens WHERE user_id = ? AND purpose = ? ORDER BY id DESC", bob.ID, "api_token")
		if err != nil {
			t.Fatal(err)
		}
		if tokIDRows.Next() {
			_ = tokIDRows.Scan(&bobExistingTokID)
		}
		_ = tokIDRows.Close()

		// Impersonate Bob -> redirects to /dashboard + rotates session cookie + shows banner.
		impBobResp, _ := mustPostForm(t, aliceClient, srv.URL+"/admin/impersonate", map[string]string{
			"_csrfToken": admCSRF,
			"user_id":    bob.ID,
		})
		if impBobResp.StatusCode != http.StatusFound || impBobResp.Header.Get("Location") != base+"/dashboard" {
			t.Fatalf("%s: impersonate Bob = %d Location=%q", dialect, impBobResp.StatusCode, impBobResp.Header.Get("Location"))
		}
		impCookie := sessionCookieValue(aliceClient)
		if impCookie == "" || impCookie == preCookie {
			t.Fatalf("%s: session cookie did not rotate on impersonate: pre=%q imp=%q", dialect, preCookie, impCookie)
		}

		// While impersonating Bob: sees impersonation banner on /dashboard, NO /admin nav link, and /admin/users returns 403!
		_, bobDashHTML := mustGet(t, aliceClient, srv.URL+"/dashboard")
		if !strings.Contains(bobDashHTML, "/admin/stop-impersonating") || !strings.Contains(bobDashHTML, "Stop impersonating") {
			t.Fatalf("%s: missing impersonation stop banner on dashboard:\n%s", dialect, bobDashHTML)
		}
		if strings.Contains(bobDashHTML, `href="/admin"`) {
			t.Fatalf("%s: impersonating session must not show Admin link", dialect)
		}
		if r, _ := mustGet(t, aliceClient, srv.URL+"/admin/users"); r.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: impersonating GET /admin/users = %d, want 403", dialect, r.StatusCode)
		}

		// (M1) While impersonating Bob: POST /auth/tokens and POST /auth/tokens/{id}/revoke return 403 and modify 0 tokens.
		_, impTokensHTML := mustGet(t, aliceClient, srv.URL+"/auth/tokens")
		impTokCSRF := extractInputCSRF(t, impTokensHTML)
		impMintResp, impMintBody := mustPostForm(t, aliceClient, srv.URL+"/auth/tokens", map[string]string{
			"_csrfToken": impTokCSRF,
			"name":       "Impersonated Backdoor",
		})
		if impMintResp.StatusCode != http.StatusForbidden || !strings.Contains(impMintBody, "API tokens cannot be modified while impersonating another user.") {
			t.Fatalf("%s: impersonating POST /auth/tokens = (%d, %q), want 403", dialect, impMintResp.StatusCode, impMintBody)
		}
		if cnt := countBobAPITokens(); cnt != 1 {
			t.Fatalf("%s: impersonating POST /auth/tokens created token! count=%d", dialect, cnt)
		}
		impRevokeTokResp, _ := mustPostForm(t, aliceClient, fmt.Sprintf("%s/auth/tokens/%d/revoke", srv.URL, bobExistingTokID), map[string]string{
			"_csrfToken": impTokCSRF,
		})
		if impRevokeTokResp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: impersonating POST /auth/tokens/%d/revoke = %d, want 403", dialect, bobExistingTokID, impRevokeTokResp.StatusCode)
		}
		checkBobTokReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/me", nil)
		checkBobTokReq.Header.Set("Authorization", "Bearer "+bobExistingTok)
		checkBobTokResp, err := newClient().Do(checkBobTokReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = checkBobTokResp.Body.Close()
		if checkBobTokResp.StatusCode != http.StatusOK {
			t.Fatalf("%s: Bob's pre-existing token affected by impersonating revoke attempt: %d", dialect, checkBobTokResp.StatusCode)
		}

		// (M3): While impersonating Bob (who owns bobWS): read-only GET across /w/{slug} works,
		// while unsafe POST on /w/{slug}/invites, /w/{slug}/billing/checkout, and /w/{slug}/settings
		// MUST fail closed with 403 Forbidden and make zero mutations.
		for _, roPath := range []string{
			"/w/" + bobWS.Slug,
			"/w/" + bobWS.Slug + "/members",
			"/w/" + bobWS.Slug + "/billing",
			"/w/" + bobWS.Slug + "/activity",
		} {
			roResp, _ := mustGet(t, aliceClient, srv.URL+roPath)
			if roResp.StatusCode != http.StatusOK {
				t.Fatalf("%s: impersonating read-only GET %s = %d, want 200", dialect, roPath, roResp.StatusCode)
			}
		}
		_, impMembersHTML := mustGet(t, aliceClient, srv.URL+"/w/"+bobWS.Slug+"/members")
		impMemCSRF := extractInputCSRF(t, impMembersHTML)
		impInvResp, _ := mustPostForm(t, aliceClient, srv.URL+"/w/"+bobWS.Slug+"/invites", map[string]string{
			"_csrfToken": impMemCSRF,
			"email":      "imp-evil@example.com",
			"role":       tenancy.RoleOwner,
		})
		if impInvResp.StatusCode != http.StatusForbidden || impInvResp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: impersonating POST /w/%s/invites = (%d, cc=%q), want 403 no-store",
				dialect, bobWS.Slug, impInvResp.StatusCode, impInvResp.Header.Get("Cache-Control"))
		}
		if invs, invErr := a.Tenancy().Store().ListPendingInvites(ctx, bobWS.ID); invErr != nil || len(invs) != 0 {
			t.Fatalf("%s: impersonating POST /invites created invite(s): %+v err=%v", dialect, invs, invErr)
		}
		if _, err := jobs.RunAllPending(ctx, conn, a.JobRegistry()); err != nil {
			t.Fatal(err)
		}
		memMailer.AssertCount(t, 0)

		_, impBillHTML := mustGet(t, aliceClient, srv.URL+"/w/"+bobWS.Slug+"/billing")
		impBillResp, _ := mustPostForm(t, aliceClient, srv.URL+"/w/"+bobWS.Slug+"/billing/checkout", map[string]string{
			"_csrfToken": extractInputCSRF(t, impBillHTML),
			"plan":       billing.PlanTeam,
		})
		if impBillResp.StatusCode != http.StatusForbidden || impBillResp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: impersonating POST /w/%s/billing/checkout = (%d, cc=%q), want 403 no-store",
				dialect, bobWS.Slug, impBillResp.StatusCode, impBillResp.Header.Get("Cache-Control"))
		}
		if sub, subErr := a.Billing().Store().FindSubscription(ctx, bobWS.ID); subErr != nil || sub != nil {
			t.Fatalf("%s: impersonating billing mutation created subscription: %+v err=%v", dialect, sub, subErr)
		}

		// Stop impersonating -> rotates cookie again -> returns to /admin -> /admin/users is 200 OK again!
		stopResp, _ := mustPostForm(t, aliceClient, srv.URL+"/admin/stop-impersonating", map[string]string{
			"_csrfToken": extractInputCSRF(t, bobDashHTML),
		})
		if stopResp.StatusCode != http.StatusFound || stopResp.Header.Get("Location") != base+"/admin" {
			t.Fatalf("%s: POST /admin/stop-impersonating = %d Location=%q", dialect, stopResp.StatusCode, stopResp.Header.Get("Location"))
		}
		restoredCookie := sessionCookieValue(aliceClient)
		if restoredCookie == "" || restoredCookie == impCookie {
			t.Fatalf("%s: session cookie did not rotate on stop-impersonating", dialect)
		}
		if r, _ := mustGet(t, aliceClient, srv.URL+"/admin/users"); r.StatusCode != http.StatusOK {
			t.Fatalf("%s: restored Alice GET /admin/users = %d, want 200", dialect, r.StatusCode)
		}

		// (H2 CLI Revoke): Alice impersonates Bob -> `cake admin revoke-super-admin` runs ->
		// impersonating session is immediately killed (302 -> /auth/login on /dashboard, /w/bob-ws,
		// /auth/tokens, /admin/stop-impersonating, /admin), cannot mint tokens, cannot stay logged in as Bob.
		_, admIdxHTML2 := mustGet(t, aliceClient, srv.URL+"/admin")
		impBobResp2, _ := mustPostForm(t, aliceClient, srv.URL+"/admin/impersonate", map[string]string{
			"_csrfToken": extractInputCSRF(t, admIdxHTML2),
			"user_id":    bob.ID,
		})
		if impBobResp2.StatusCode != http.StatusFound {
			t.Fatalf("%s: second impersonate Bob = %d", dialect, impBobResp2.StatusCode)
		}
		_, bobDashHTML2 := mustGet(t, aliceClient, srv.URL+"/dashboard")
		bobDashCSRF2 := extractInputCSRF(t, bobDashHTML2)
		runAdminCLI("admin", "revoke-super-admin", alice.Email)

		for _, path := range []string{"/dashboard", "/w/" + bobWS.Slug, "/admin"} {
			r, _ := mustGet(t, aliceClient, srv.URL+path)
			if r.StatusCode != http.StatusFound || !strings.HasPrefix(r.Header.Get("Location"), base+"/auth/login") {
				t.Fatalf("%s: revoked impersonator GET %s = (%d, %q), want 302 -> /auth/login", dialect, path, r.StatusCode, r.Header.Get("Location"))
			}
		}
		tokAfterRevokeResp, _ := mustPostForm(t, aliceClient, srv.URL+"/auth/tokens", map[string]string{
			"_csrfToken": bobDashCSRF2,
			"name":       "Post Revoke Token",
		})
		if tokAfterRevokeResp.StatusCode != http.StatusFound || !strings.HasPrefix(tokAfterRevokeResp.Header.Get("Location"), base+"/auth/login") {
			t.Fatalf("%s: revoked impersonator POST /auth/tokens = (%d, %q), want 302 -> /auth/login", dialect, tokAfterRevokeResp.StatusCode, tokAfterRevokeResp.Header.Get("Location"))
		}
		if cnt := countBobAPITokens(); cnt != 1 {
			t.Fatalf("%s: token count changed after revoked impersonation POST /auth/tokens: %d", dialect, cnt)
		}
		stopRevokedResp, _ := mustPostForm(t, aliceClient, srv.URL+"/admin/stop-impersonating", map[string]string{
			"_csrfToken": bobDashCSRF2,
		})
		if stopRevokedResp.StatusCode != http.StatusFound || !strings.HasPrefix(stopRevokedResp.Header.Get("Location"), base+"/auth/login") {
			t.Fatalf("%s: revoked impersonator POST /admin/stop-impersonating = (%d, %q), want 302 -> /auth/login", dialect, stopRevokedResp.StatusCode, stopRevokedResp.Header.Get("Location"))
		}

		// Bob's own independent browser session remains unaffected.
		if bobOwnDash, bobOwnBody := mustGet(t, bobClient, srv.URL+"/dashboard"); bobOwnDash.StatusCode != http.StatusOK || !strings.Contains(bobOwnBody, bob.Email) {
			t.Fatalf("%s: Bob's own session broken after Alice revoke: %d", dialect, bobOwnDash.StatusCode)
		}

		// (H1): Charlie (super-admin) impersonates Bob -> Charlie completes password reset ->
		// Charlie's impersonating session is immediately killed (302 -> /auth/login on /dashboard
		// AND cannot call POST /admin/stop-impersonating).
		_, charlieAdmHTML := mustGet(t, charlieClient, srv.URL+"/admin")
		impBobCharlieResp, _ := mustPostForm(t, charlieClient, srv.URL+"/admin/impersonate", map[string]string{
			"_csrfToken": extractInputCSRF(t, charlieAdmHTML),
			"user_id":    bob.ID,
		})
		if impBobCharlieResp.StatusCode != http.StatusFound {
			t.Fatalf("%s: Charlie impersonate Bob = %d", dialect, impBobCharlieResp.StatusCode)
		}
		_, charlieBobDashHTML := mustGet(t, charlieClient, srv.URL+"/dashboard")
		charlieBobCSRF := extractInputCSRF(t, charlieBobDashHTML)

		memMailer.Reset()
		anonReset := newClient()
		_, forgotHTML := mustGet(t, anonReset, srv.URL+"/auth/forgot-password")
		fResp, _ := mustPostForm(t, anonReset, srv.URL+"/auth/forgot-password", map[string]string{
			"_csrfToken": extractInputCSRF(t, forgotHTML),
			"email":      charlie.Email,
		})
		if fResp.StatusCode != http.StatusFound {
			t.Fatalf("%s: Charlie forgot-password = %d", dialect, fResp.StatusCode)
		}
		if _, jErr := jobs.RunAllPending(ctx, conn, a.JobRegistry()); jErr != nil {
			t.Fatalf("%s: RunAllPending Charlie reset: %v", dialect, jErr)
		}
		charlieResetTok := extractLinkToken(t, memMailer.Last().GetBodyText(), base+"/auth/reset-password?token=")
		_, charlieResetHTML := mustGet(t, anonReset, srv.URL+"/auth/reset-password?token="+charlieResetTok)
		charlieResetDone, _ := mustPostForm(t, anonReset, srv.URL+"/auth/reset-password", map[string]string{
			"_csrfToken": extractInputCSRF(t, charlieResetHTML),
			"token":      charlieResetTok,
			"password":   "charlie-reset-secret-456",
		})
		if charlieResetDone.StatusCode != http.StatusFound || charlieResetDone.Header.Get("Location") != base+"/auth/login" {
			t.Fatalf("%s: Charlie reset-password = %d Location=%q", dialect, charlieResetDone.StatusCode, charlieResetDone.Header.Get("Location"))
		}

		// Charlie's impersonating session is dead on both /dashboard and POST /admin/stop-impersonating.
		if r, _ := mustGet(t, charlieClient, srv.URL+"/dashboard"); r.StatusCode != http.StatusFound || !strings.HasPrefix(r.Header.Get("Location"), base+"/auth/login") {
			t.Fatalf("%s: H1 impersonating session survived password reset on /dashboard! status=%d loc=%q", dialect, r.StatusCode, r.Header.Get("Location"))
		}
		if r, _ := mustPostForm(t, charlieClient, srv.URL+"/admin/stop-impersonating", map[string]string{
			"_csrfToken": charlieBobCSRF,
		}); r.StatusCode != http.StatusFound || !strings.HasPrefix(r.Header.Get("Location"), base+"/auth/login") {
			t.Fatalf("%s: H1 impersonating session survived password reset on /admin/stop-impersonating! status=%d loc=%q", dialect, r.StatusCode, r.Header.Get("Location"))
		}
		if bobOwnDash2, _ := mustGet(t, bobClient, srv.URL+"/dashboard"); bobOwnDash2.StatusCode != http.StatusOK {
			t.Fatalf("%s: Bob's own session broken after Charlie password reset: %d", dialect, bobOwnDash2.StatusCode)
		}

		// (H2 Direct DB Revocation / All-Paths Middleware): Charlie logs back in and impersonates Bob,
		// then is_super_admin is revoked directly in SQL (without calling InvalidateUserSessions).
		// All-paths PrefixMiddleware immediately destroys the session on /w/bob-ws and redirects 302 -> /auth/login.
		_, cLoginHTML := mustGet(t, charlieClient, srv.URL+"/auth/login")
		cLoginResp, _ := mustPostForm(t, charlieClient, srv.URL+"/auth/login", map[string]string{
			"_csrfToken": extractInputCSRF(t, cLoginHTML),
			"email":      charlie.Email,
			"password":   "charlie-reset-secret-456",
		})
		if cLoginResp.StatusCode != http.StatusFound {
			t.Fatalf("%s: Charlie re-login failed: %d", dialect, cLoginResp.StatusCode)
		}
		_, charlieAdmHTML2 := mustGet(t, charlieClient, srv.URL+"/admin")
		impBobCharlieResp2, _ := mustPostForm(t, charlieClient, srv.URL+"/admin/impersonate", map[string]string{
			"_csrfToken": extractInputCSRF(t, charlieAdmHTML2),
			"user_id":    bob.ID,
		})
		if impBobCharlieResp2.StatusCode != http.StatusFound {
			t.Fatalf("%s: Charlie second impersonate Bob = %d", dialect, impBobCharlieResp2.StatusCode)
		}
		if _, err := conn.Execute(ctx, fmt.Sprintf("UPDATE %s SET %s = ? WHERE %s = ?", qi("users"), qi("is_super_admin"), qi("id")), false, charlie.ID); err != nil {
			t.Fatalf("%s: direct SQL revoke super-admin: %v", dialect, err)
		}
		wsRevokedResp, _ := mustGet(t, charlieClient, srv.URL+"/w/"+bobWS.Slug)
		if wsRevokedResp.StatusCode != http.StatusFound || wsRevokedResp.Header.Get("Location") != base+"/auth/login" || wsRevokedResp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: H2 direct DB revoke GET /w/%s = (%d, %q, cc=%q), want 302 -> /auth/login",
				dialect, bobWS.Slug, wsRevokedResp.StatusCode, wsRevokedResp.Header.Get("Location"), wsRevokedResp.Header.Get("Cache-Control"))
		}
		// Session was destroyed on the first request so subsequent requests remain unauthenticated.
		if dashAfterDBRevoke, _ := mustGet(t, charlieClient, srv.URL+"/dashboard"); dashAfterDBRevoke.StatusCode != http.StatusFound || !strings.HasPrefix(dashAfterDBRevoke.Header.Get("Location"), base+"/auth/login") {
			t.Fatalf("%s: H2 session survived after all-paths middleware destruction: %d loc=%q", dialect, dashAfterDBRevoke.StatusCode, dashAfterDBRevoke.Header.Get("Location"))
		}

		auditMu.Lock()
		gotAudits := append([]string(nil), audits...)
		auditMu.Unlock()
		joinedAudits := strings.Join(gotAudits, "\n")
		for _, want := range []string{"admin.super_admin_granted", "admin.job_retried", "admin.impersonate_started", "admin.impersonate_stopped", "admin.super_admin_revoked"} {
			if !strings.Contains(joinedAudits, want) {
				t.Fatalf("%s: missing audit %q in %v", dialect, want, gotAudits)
			}
		}

		// (M3 Durable Audit + Non-Leakage): impersonation events must persist durably in
		// activity_events under SystemWorkspaceID with impersonator_id metadata, and MUST NEVER
		// appear in any tenant workspace activity feed or /w/_system/activity.
		sysEvents, err := a.Activity().Store().ListRecent(ctx, activity.SystemWorkspaceID, 50)
		if err != nil {
			t.Fatalf("%s: ListRecent SystemWorkspaceID: %v", dialect, err)
		}
		var sawImpStart, sawImpStop bool
		for _, ev := range sysEvents {
			meta := activity.DecodeMeta(ev.MetaJSON)
			switch ev.Verb {
			case "admin.impersonate_started":
				if ev.ActorID == alice.ID && meta["impersonator_id"] == alice.ID && meta["target_user_id"] == bob.ID {
					sawImpStart = true
				}
			case "admin.impersonate_stopped":
				if ev.ActorID == alice.ID && meta["impersonator_id"] == alice.ID && meta["target_user_id"] == bob.ID {
					sawImpStop = true
				}
			}
		}
		if !sawImpStart || !sawImpStop {
			t.Fatalf("%s: expected durable admin.impersonate_started/stopped with impersonator_id=%s in activity_events(%s), got %+v",
				dialect, alice.ID, activity.SystemWorkspaceID, sysEvents)
		}
		for _, tenantWSID := range []string{ws.ID, bobWS.ID} {
			wsEvents, listErr := a.Activity().Store().ListRecent(ctx, tenantWSID, 50)
			if listErr != nil {
				t.Fatalf("%s: ListRecent(%s): %v", dialect, tenantWSID, listErr)
			}
			for _, ev := range wsEvents {
				if strings.HasPrefix(ev.Verb, "admin.") {
					t.Fatalf("%s: admin audit event %q leaked into tenant workspace %s!", dialect, ev.Verb, tenantWSID)
				}
			}
		}
		_, bobActHTML := mustGet(t, bobClient, srv.URL+"/w/"+bobWS.Slug+"/activity")
		if strings.Contains(bobActHTML, "admin.impersonate_") {
			t.Fatalf("%s: Bob's /w/%s/activity HTML leaked admin impersonation event:\n%s", dialect, bobWS.Slug, bobActHTML)
		}
		if sysRouteResp, _ := mustGet(t, bobClient, srv.URL+"/w/"+activity.SystemWorkspaceID+"/activity"); sysRouteResp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: GET /w/%s/activity = %d, want 404", dialect, activity.SystemWorkspaceID, sysRouteResp.StatusCode)
		}
	})
}

func TestServerCommandProductionBootFailClosed(t *testing.T) {
	tmpDir := t.TempDir()
	t.Chdir(tmpDir)
	dbPath := filepath.Join(tmpDir, "prod-boot.sqlite")
	validDSN := "sqlite:///" + dbPath

	setFullValidProd := func(t *testing.T) {
		t.Helper()
		datasource.Drop("default")
		t.Cleanup(func() {
			datasource.Drop("default")
			_ = routing.SetFullBaseURL("")
		})
		t.Setenv("DEBUG", "false")
		t.Setenv("GOCAKE_DEV_PORT", "")
		t.Setenv("SECURITY_SALT", testValidProdSalt)
		t.Setenv("APP_FULL_BASE_URL", "https://prod.example.com")
		t.Setenv("APP_BASE_URL", "")
		t.Setenv("DATABASE_URL", validDSN)
		t.Setenv("MAILER_URL", "smtp://user:pass@smtp.example.com:587?tls=true")
		t.Setenv("STRIPE_SECRET_KEY", "sk_test_prod_boot_123")
		t.Setenv("STRIPE_WEBHOOK_SECRET", "whsec_prod_boot_123")
		t.Setenv("STRIPE_PRICE_PRO", "price_prod_pro")
		t.Setenv("STRIPE_PRICE_TEAM", "price_prod_team")
		t.Setenv("STRIPE_API_BASE_URL", "")
	}

	failCases := []struct {
		name      string
		mutateEnv func(t *testing.T)
		wantErr   string
	}{
		{
			name:      "missing_salt",
			mutateEnv: func(t *testing.T) { t.Setenv("SECURITY_SALT", "") },
			wantErr:   "SECURITY_SALT",
		},
		{
			name:      "short_salt",
			mutateEnv: func(t *testing.T) { t.Setenv("SECURITY_SALT", "too-short") },
			wantErr:   "SECURITY_SALT",
		},
		{
			name:      "placeholder_salt",
			mutateEnv: func(t *testing.T) { t.Setenv("SECURITY_SALT", "replace-with-at-least-32-random-bytes") },
			wantErr:   "SECURITY_SALT",
		},
		{
			name:      "missing_database_url",
			mutateEnv: func(t *testing.T) { t.Setenv("DATABASE_URL", "") },
			wantErr:   "DATABASE_URL",
		},
		{
			name:      "missing_base_url",
			mutateEnv: func(t *testing.T) { t.Setenv("APP_FULL_BASE_URL", "") },
			wantErr:   "APP_FULL_BASE_URL",
		},
		{
			name:      "http_base_url",
			mutateEnv: func(t *testing.T) { t.Setenv("APP_FULL_BASE_URL", "http://prod.example.com") },
			wantErr:   "https://",
		},
		{
			name:      "malformed_base_url",
			mutateEnv: func(t *testing.T) { t.Setenv("APP_FULL_BASE_URL", "://not-a-url") },
			wantErr:   "APP_FULL_BASE_URL",
		},
		{
			name:      "missing_mailer_url",
			mutateEnv: func(t *testing.T) { t.Setenv("MAILER_URL", "") },
			wantErr:   "MAILER_URL",
		},
		{
			name:      "debug_mailer_url",
			mutateEnv: func(t *testing.T) { t.Setenv("MAILER_URL", "debug://") },
			wantErr:   "MAILER_URL",
		},
		{
			name:      "memory_mailer_url",
			mutateEnv: func(t *testing.T) { t.Setenv("MAILER_URL", "memory://") },
			wantErr:   "MAILER_URL",
		},
		{
			name:      "bogus_mailer_url",
			mutateEnv: func(t *testing.T) { t.Setenv("MAILER_URL", "bogus://x") },
			wantErr:   "MAILER_URL",
		},
		{
			name:      "malformed_mailer_url",
			mutateEnv: func(t *testing.T) { t.Setenv("MAILER_URL", "://bad-mailer") },
			wantErr:   "MAILER_URL",
		},
		{
			name: "missing_stripe_creds",
			mutateEnv: func(t *testing.T) {
				t.Setenv("STRIPE_SECRET_KEY", "")
				t.Setenv("STRIPE_WEBHOOK_SECRET", "")
			},
			wantErr: "DevBillingProvider",
		},
		{
			name:      "missing_stripe_price_pro",
			mutateEnv: func(t *testing.T) { t.Setenv("STRIPE_PRICE_PRO", "") },
			wantErr:   "STRIPE_PRICE_PRO",
		},
		{
			name:      "http_stripe_api_base_url",
			mutateEnv: func(t *testing.T) { t.Setenv("STRIPE_API_BASE_URL", "http://attacker.example") },
			wantErr:   "STRIPE_API_BASE_URL",
		},
	}

	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			setFullValidProd(t)
			tc.mutateEnv(t)

			a, err := app.New(app.WithLogger(slog.New(slog.DiscardHandler)))
			if err != nil {
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("app.New err = %v, want substring %q", err, tc.wantErr)
				}
				return
			}
			defer func() { _ = a.Close() }()

			out := &syncStubOutput{StubOutput: consoletest.NewStubOutput()}
			errOut := &syncStubOutput{StubOutput: consoletest.NewStubOutput()}
			cio := console.NewConsoleIo(out, errOut, nil)
			code, runErr := console.NewCommandRunner(a, "cake").Run(
				context.Background(),
				[]string{"cake", "server", "-H", "127.0.0.1", "-p", "0"},
				cio,
			)
			if runErr == nil || code == console.CodeSuccess {
				t.Fatalf("expected cake server to fail closed (%s), got code=%d err=%v out=%s", tc.name, code, runErr, out.text())
			}
			if !strings.Contains(runErr.Error(), tc.wantErr) {
				t.Fatalf("server err = %v, want substring %q", runErr, tc.wantErr)
			}
			for _, ephemeral := range []string{"security-salt", "dev.sqlite"} {
				if _, statErr := os.Stat(filepath.Join(tmpDir, "tmp", ephemeral)); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("production failure %s must not create tmp/%s (err=%v)", tc.name, ephemeral, statErr)
				}
			}
		})
	}

	// Complete production env (including APP_BASE_URL HTTPS fallback) boots cleanly and emits HSTS header.
	setFullValidProd(t)
	t.Setenv("APP_FULL_BASE_URL", "")
	t.Setenv("APP_BASE_URL", "https://fallback-prod.example.com")

	migApp, err := app.New(app.WithLogger(slog.New(slog.DiscardHandler)))
	if err != nil {
		t.Fatalf("app.New migrate: %v", err)
	}
	if code, migErr := console.NewCommandRunner(migApp, "cake").Run(
		context.Background(),
		[]string{"cake", "migrations", "migrate", "--no-lock"},
		console.NewConsoleIo(consoletest.NewStubOutput(), consoletest.NewStubOutput(), nil),
	); migErr != nil || code != console.CodeSuccess {
		t.Fatalf("migrate failed: code=%d err=%v", code, migErr)
	}
	_ = migApp.Close()

	datasource.Drop("default")
	srvApp, err := app.New(app.WithLogger(slog.New(slog.DiscardHandler)))
	if err != nil {
		t.Fatalf("app.New prod server: %v", err)
	}
	out := &syncStubOutput{StubOutput: consoletest.NewStubOutput()}
	errOut := &syncStubOutput{StubOutput: consoletest.NewStubOutput()}
	cio := console.NewConsoleIo(out, errOut, nil)
	srvCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type serverRes struct {
		code int
		err  error
	}
	done := make(chan serverRes, 1)
	go func() {
		c, rErr := console.NewCommandRunner(srvApp, "cake").Run(
			srvCtx,
			[]string{"cake", "server", "-H", "127.0.0.1", "-p", "0"},
			cio,
		)
		done <- serverRes{code: c, err: rErr}
	}()

	var listenURL string
	re := regexp.MustCompile(`running at (http://[^ ]+/)`)
	for deadline := time.Now().Add(10 * time.Second); listenURL == "" && time.Now().Before(deadline); {
		if m := re.FindStringSubmatch(out.text()); m != nil {
			listenURL = strings.TrimRight(m[1], "/")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if listenURL == "" {
		t.Fatalf("prod cake server did not start: out=%q err=%q", out.text(), errOut.text())
	}

	resp, err := (&http.Client{}).Get(listenURL + "/auth/login")
	if err != nil {
		t.Fatalf("GET /auth/login on prod server: %v", err)
	}
	_ = resp.Body.Close()
	if got := resp.Header.Get("Strict-Transport-Security"); got != "max-age=31536000; includeSubDomains" {
		t.Fatalf("Strict-Transport-Security = %q, want max-age=31536000; includeSubDomains", got)
	}

	cancel()
	select {
	case res := <-done:
		if res.err != nil || res.code != console.CodeSuccess {
			t.Fatalf("prod server shutdown: code=%d err=%v errOut=%s", res.code, res.err, errOut.text())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for prod server shutdown")
	}
}

func TestAuthPostRateLimitAndHSTS(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "rate-hsts.sqlite")
	testutil.SetDefaultDSN(t, "sqlite:///"+dbPath)
	t.Setenv("SECURITY_SALT", testValidProdSalt)
	t.Setenv("DEBUG", "false")
	t.Cleanup(func() {
		datasource.Drop("default")
		_ = routing.SetFullBaseURL("")
	})

	migApp := newTestApp(t)
	if code, migErr := console.NewCommandRunner(migApp, "cake").Run(
		context.Background(),
		[]string{"cake", "migrations", "migrate", "--no-lock"},
		console.NewConsoleIo(consoletest.NewStubOutput(), consoletest.NewStubOutput(), nil),
	); migErr != nil || code != console.CodeSuccess {
		t.Fatalf("migrate failed: code=%d err=%v", code, migErr)
	}
	_ = migApp.Close()

	// Production (!debug): HSTS present and 21st POST /auth/login returns 429 + Retry-After.
	datasource.Drop("default")
	prodApp := newTestApp(t)
	if err := prodApp.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	prodSrv := httptest.NewServer(cakehttp.NewServer(prodApp, cakehttp.ServerConfig{}, slog.New(slog.DiscardHandler)))
	defer prodSrv.Close()

	jar, _ := cookiejar.New(nil)
	cl := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	getResp, loginHTML := mustGet(t, cl, prodSrv.URL+"/auth/login")
	if got := getResp.Header.Get("Strict-Transport-Security"); got != "max-age=31536000; includeSubDomains" {
		t.Fatalf("DEBUG=false HSTS header = %q, want max-age=31536000; includeSubDomains", got)
	}
	csrf := extractInputCSRF(t, loginHTML)

	for i := 1; i <= 20; i++ {
		resp, _ := mustPostForm(t, cl, prodSrv.URL+"/auth/login", map[string]string{
			"_csrfToken": csrf,
			"email":      "nobody@example.com",
			"password":   "wrong-password-123",
		})
		if resp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("request %d unexpectedly rate limited before default limit 20", i)
		}
	}
	limitedResp, _ := mustPostForm(t, cl, prodSrv.URL+"/auth/login", map[string]string{
		"_csrfToken": csrf,
		"email":      "nobody@example.com",
		"password":   "wrong-password-123",
	})
	if limitedResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("21st POST /auth/login = %d, want 429 Too Many Requests", limitedResp.StatusCode)
	}
	if strings.TrimSpace(limitedResp.Header.Get("Retry-After")) == "" {
		t.Fatal("expected Retry-After header on 429 response")
	}
	if getAfter, _ := mustGet(t, cl, prodSrv.URL+"/auth/login"); getAfter.StatusCode != http.StatusOK {
		t.Fatalf("GET /auth/login should not be blocked by POST rate limiter, got %d", getAfter.StatusCode)
	}

	// Debug mode (DEBUG=true): HSTS must be absent so localhost HTTP dev is never pinned.
	datasource.Drop("default")
	t.Setenv("DEBUG", "true")
	devApp := newTestApp(t)
	if err := devApp.Bootstrap(context.Background()); err != nil {
		t.Fatalf("dev Bootstrap: %v", err)
	}
	devSrv := httptest.NewServer(cakehttp.NewServer(devApp, cakehttp.ServerConfig{}, slog.New(slog.DiscardHandler)))
	defer devSrv.Close()

	devResp, _ := mustGet(t, devSrv.Client(), devSrv.URL+"/auth/login")
	if got := devResp.Header.Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("DEBUG=true unexpectedly emitted Strict-Transport-Security=%q", got)
	}
}

func TestJobsWorkCommandInitializesDBPollRealtimeMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		testutil.SetDefaultDSN(t, dsn)
		t.Setenv("DEBUG", "false")
		t.Setenv("SECURITY_SALT", testValidProdSalt)
		t.Setenv("REALTIME_BROKER", "dbpoll")
		t.Cleanup(func() {
			datasource.Drop("default")
			_ = routing.SetFullBaseURL("")
		})

		ctx := context.Background()
		migApp := newTestApp(t)
		if code, migErr := console.NewCommandRunner(migApp, "cake").Run(
			ctx,
			[]string{"cake", "migrations", "migrate", "--no-lock"},
			console.NewConsoleIo(consoletest.NewStubOutput(), consoletest.NewStubOutput(), nil),
		); migErr != nil || code != console.CodeSuccess {
			t.Fatalf("%s: migrate code=%d err=%v", dialect, code, migErr)
		}
		_ = migApp.Close()

		// Web process subscribes to workspace realtime events using DBPollBroker.
		datasource.Drop("default")
		webApp := newTestApp(t,
			app.WithDBPollBroker(
				realtime.WithDBPollInterval(15*time.Millisecond),
				realtime.WithDBPollRetention(0),
			),
		)
		if err := webApp.Bootstrap(ctx); err != nil {
			t.Fatalf("%s: web Bootstrap: %v", dialect, err)
		}
		if err := webApp.InitJobs(); err != nil {
			t.Fatalf("%s: web InitJobs: %v", dialect, err)
		}
		if err := webApp.InitRealtime(ctx); err != nil {
			t.Fatalf("%s: web InitRealtime: %v", dialect, err)
		}

		ws, _, err := webApp.Tenancy().Store().CreateWorkspace(ctx, "user-worker-rt", "Worker RT", "worker-rt")
		if err != nil {
			t.Fatalf("%s: CreateWorkspace: %v", dialect, err)
		}
		subCh, unsub, err := webApp.Hub().Subscribe(ctx, activity.WorkspaceTopic(ws.ID))
		if err != nil {
			t.Fatalf("%s: Subscribe: %v", dialect, err)
		}
		defer unsub()

		// Seed a DevBillingProvider subscription and webhook job whose worker handler
		// calls billing.emitAudit -> activity.Record -> Hub.Publish across DBPollBroker.
		rawPayload := fmt.Sprintf(`{"id":"evt_worker_rt","type":"customer.subscription.updated","workspace_id":%q,"customer_id":"cus_w","subscription_id":"sub_w","plan_code":"pro","status":"active"}`, ws.ID)
		dup, err := webApp.Billing().Store().RecordWebhookEventAndEnqueue(ctx, webApp.JobQueue(), billing.BillingEvent{
			EventID:     "evt_worker_rt",
			Provider:    billing.ProviderDev,
			EventType:   "customer.subscription.updated",
			WorkspaceID: ws.ID,
			PayloadJSON: rawPayload,
		})
		if err != nil || dup {
			t.Fatalf("%s: RecordWebhookEventAndEnqueue = (%v, %v)", dialect, dup, err)
		}

		// Dedicated worker process runs `cake jobs work --once` with REALTIME_BROKER=dbpoll.
		out := consoletest.NewStubOutput()
		errOut := consoletest.NewStubOutput()
		workerApp := newTestApp(t)
		if dp, ok := workerApp.Billing().Provider().(*billing.DevBillingProvider); ok && dp != nil {
			dp.SetSubscription(billing.ProviderSubscription{
				ID:          "sub_w",
				CustomerID:  "cus_w",
				WorkspaceID: ws.ID,
				PlanCode:    billing.PlanPro,
				Status:      billing.StatusActive,
			})
		}
		code, runErr := console.NewCommandRunner(workerApp, "cake").Run(
			ctx,
			[]string{"cake", "jobs", "work", "--once"},
			console.NewConsoleIo(out, errOut, nil),
		)
		if runErr != nil || code != console.CodeSuccess || !strings.Contains(out.Output(), "Processed 1 job(s).") {
			t.Fatalf("%s: cake jobs work --once = (code=%d err=%v out=%s errOut=%s)", dialect, code, runErr, out.Output(), errOut.Output())
		}
		if workerApp.Hub() == nil {
			t.Fatalf("%s: expected jobs work to initialize Hub when REALTIME_BROKER=dbpoll", dialect)
		}
		if _, isDBPoll := workerApp.Hub().Broker().(*realtime.DBPollBroker); !isDBPoll {
			t.Fatalf("%s: expected *realtime.DBPollBroker on workerApp, got %T", dialect, workerApp.Hub().Broker())
		}

		select {
		case ev := <-subCh:
			dataJSON, _ := json.Marshal(ev.Data)
			if ev.Name != "activity" || !strings.Contains(string(dataJSON), "billing.subscription_updated") {
				t.Fatalf("%s: expected billing.subscription_updated activity event from worker DBPollBroker, got %+v", dialect, ev)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: timed out waiting for DBPollBroker event published by `cake jobs work --once`", dialect)
		}
	})
}

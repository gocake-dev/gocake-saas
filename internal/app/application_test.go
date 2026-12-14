package app_test

import (
	"context"
	"encoding/json"
	"html"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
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
	"github.com/gocake-dev/gocake-saas/internal/testutil"
)

var (
	scriptNonceRe = regexp.MustCompile(`<script[^>]+src="/js/htmx\.min\.js"[^>]+nonce="([^"]+)"`)
	hxHeadersRe   = regexp.MustCompile(`hx-headers='([^']+)'`)
)

// testEchoPlugin exercises every extractable plugin interface in internal/app.
type testEchoPlugin struct {
	*core.BasePlugin
	jobRan     chan string
	rtReceived chan string
}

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
	routes.Connect("/webhooks/test", map[string]string{"controller": "Echo", "action": "webhook"}, routing.RouteOptions{})
}

func (p *testEchoPlugin) RegisterJobs(_ *jobs.Queue, reg *jobs.Registry, _ *jobs.Scheduler) error {
	jobs.Register(reg, "echo.ping", func(_ context.Context, payload map[string]string) error {
		p.jobRan <- payload["msg"]
		return nil
	})
	return nil
}

func (p *testEchoPlugin) RegisterRealtime(hub *realtime.Hub) error {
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

func TestApplicationEndToEndMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		testutil.SetDefaultDSN(t, dsn)
		t.Setenv("SECURITY_SALT", "test-salt-at-least-32-characters-long-for-hmac-99")
		t.Setenv("APP_FULL_BASE_URL", "http://127.0.0.1")

		// Run from an empty directory to prove embed.FS serves templates & webroot with no disk files.
		t.Chdir(t.TempDir())

		memMailer := mailer.NewMemoryTransport()
		plug := newTestEchoPlugin(nil)
		a := app.New(
			app.WithAppName("Acme SaaS"),
			app.WithPlugins(plug),
			app.WithMailerTransport(memMailer),
			app.WithCSRFExemptPaths("/webhooks/test"),
		)
		t.Cleanup(func() { _ = a.Close() })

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
		if !report.Migrations.DBReachable || len(report.Migrations.Applied) != 4 || len(report.Migrations.Pending) != 0 {
			t.Fatalf("%s: unexpected migration state: %+v", dialect, report.Migrations)
		}

		datasource.Drop("default")
		if err := a.Bootstrap(context.Background()); err != nil {
			t.Fatalf("%s: Bootstrap: %v", dialect, err)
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

		// 1. GET / renders layout with CSP nonce, CSRF hx-headers, and no unsafe-eval.
		resp1, body1 := mustGet(t, client, srv.URL+"/")
		if resp1.StatusCode != http.StatusOK {
			t.Fatalf("%s: GET /: status=%d body=%s", dialect, resp1.StatusCode, body1)
		}
		csp1 := resp1.Header.Get("Content-Security-Policy")
		if strings.Contains(csp1, "unsafe-eval") {
			t.Fatalf("%s: CSP contains unsafe-eval: %q", dialect, csp1)
		}
		if !strings.Contains(csp1, "script-src 'self' 'nonce-") || strings.Contains(csp1, "script-src 'self' 'unsafe-inline'") {
			t.Fatalf("%s: unexpected script-src in CSP: %q", dialect, csp1)
		}
		nonceMatch1 := scriptNonceRe.FindStringSubmatch(body1)
		if len(nonceMatch1) != 2 || nonceMatch1[1] == "" {
			t.Fatalf("%s: missing script nonce in HTML body:\n%s", dialect, body1)
		}
		if !strings.Contains(csp1, "'nonce-"+nonceMatch1[1]+"'") {
			t.Fatalf("%s: script nonce %q missing from CSP header %q", dialect, nonceMatch1[1], csp1)
		}
		if !strings.Contains(body1, "Acme SaaS") {
			t.Fatalf("%s: expected appName in landing page body", dialect)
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
		if len(nonceMatch2) != 2 || nonceMatch2[1] == nonceMatch1[1] {
			t.Fatalf("%s: expected distinct per-request nonces, got %q and %q", dialect, nonceMatch1[1], nonceMatch2[1])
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
	t.Setenv("SECURITY_SALT", "test-salt-at-least-32-characters-long-for-hmac-99")

	a := app.New()
	t.Cleanup(func() { _ = a.Close() })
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
	t.Setenv("SECURITY_SALT", "test-salt-at-least-32-characters-long-for-hmac-99")
	t.Cleanup(func() {
		_ = routing.SetFullBaseURL("")
	})

	a := app.New()
	t.Cleanup(func() { _ = a.Close() })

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
	t.Setenv("SECURITY_SALT", "test-salt-at-least-32-characters-long-for-hmac-99")

	a := app.New(app.WithDBPollBroker(realtime.WithDBPollEnsureSchema(true)))
	t.Cleanup(func() { _ = a.Close() })
	if err := a.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap with DBPollBroker: %v", err)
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

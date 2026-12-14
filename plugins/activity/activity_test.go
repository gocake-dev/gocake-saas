package activity_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gocake-dev/gocake/cakeerror"
	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/console"
	"github.com/gocake-dev/gocake/console/consoletest"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/database"
	"github.com/gocake-dev/gocake/datasource"
	"github.com/gocake-dev/gocake/jobs"
	"github.com/gocake-dev/gocake/mailer"
	"github.com/gocake-dev/gocake/migrations"
	"github.com/gocake-dev/gocake/realtime"
	"github.com/gocake-dev/gocake/routing"
	"github.com/gocake-dev/gocake/view"

	"github.com/gocake-dev/gocake-saas/plugins/activity"
	"github.com/gocake-dev/gocake-saas/testutil"
)

type stubTenant struct {
	wsID string
	slug string
	role string
}

type standaloneApp struct {
	middlewares []cakehttp.Middleware
	factory     *controller.Factory
}

func (a *standaloneApp) Middleware(q *cakehttp.MiddlewareQueue) *cakehttp.MiddlewareQueue {
	return q.Add(a.middlewares...)
}

func (a *standaloneApp) Handle(req *cakehttp.ServerRequest) (*cakehttp.Response, error) {
	return a.factory.Handle(req)
}

func configureDefaultConn(t *testing.T, dsn string) *database.Connection {
	t.Helper()
	testutil.SetDefaultDSN(t, dsn)
	cfg, err := datasource.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("ParseDSN: %v", err)
	}
	if err := datasource.SetConfig("default", cfg); err != nil {
		t.Fatalf("SetConfig: %v", err)
	}
	raw, err := datasource.Get("default")
	if err != nil {
		t.Fatalf("datasource.Get: %v", err)
	}
	conn := raw.(*database.Connection)
	t.Cleanup(func() {
		datasource.Drop("default")
		_ = conn.Close()
	})
	return conn
}

func migrateActivityDB(t *testing.T, ctx context.Context, conn *database.Connection) *migrations.Manager {
	t.Helper()
	src := migrations.NewSource()
	jobs.RegisterMigrations(src)
	src.Add(20260103000000, &realtime.CreateRealtimeEventsTable{})
	activity.RegisterMigrations(src)

	adapter, err := migrations.NewAdapter(conn, "")
	if err != nil {
		t.Fatalf("migrations.NewAdapter: %v", err)
	}
	if err := adapter.CreateSchemaTable(ctx); err != nil {
		t.Fatalf("CreateSchemaTable: %v", err)
	}
	cio := console.NewConsoleIo(consoletest.NewStubOutput(), consoletest.NewStubOutput(), nil)
	mgr := migrations.NewManager(adapter, src, cio)
	if err := mgr.Migrate(ctx, migrations.MigrateOptions{}); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return mgr
}

func TestActivityStoreMigrationsAndTransactionsMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		conn := configureDefaultConn(t, dsn)
		mgr := migrateActivityDB(t, ctx, conn)

		var (
			clockMu sync.Mutex
			now     = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
		)
		clock := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}
		advance := func(d time.Duration) {
			clockMu.Lock()
			now = now.Add(d)
			clockMu.Unlock()
		}

		hub := realtime.NewHub(realtime.WithBroker(realtime.NewMemoryBroker()))
		t.Cleanup(func() { _ = hub.Close() })

		plug := activity.New(activity.Config{
			ConnectionName: "default",
			Hub:            hub,
			Now:            clock,
		})

		// Validation rejects empty wsID or verb.
		if err := plug.Record(ctx, "", "u1", "auth.login", "user:u1", nil); !errors.Is(err, activity.ErrInvalidEvent) {
			t.Fatalf("%s: empty wsID err = %v, want ErrInvalidEvent", dialect, err)
		}
		if err := plug.Record(ctx, "ws-1", "u1", "   ", "user:u1", nil); !errors.Is(err, activity.ErrInvalidEvent) {
			t.Fatalf("%s: empty verb err = %v, want ErrInvalidEvent", dialect, err)
		}

		// Subscribe before recording to verify MemoryBroker transaction rollback/commit isolation.
		ch, unsub, err := hub.Subscribe(ctx, activity.WorkspaceTopic("ws-alpha"))
		if err != nil {
			t.Fatal(err)
		}
		defer unsub()

		// Rolled-back transaction neither persists activity_events nor publishes SSE event.
		rollbackSentinel := errors.New("abort tx")
		err = conn.Transactional(ctx, func(txCtx context.Context) error {
			if recErr := plug.Record(txCtx, "ws-alpha", "user-a", "project.deleted", "project:1", nil); recErr != nil {
				return recErr
			}
			return rollbackSentinel
		})
		if !errors.Is(err, rollbackSentinel) {
			t.Fatalf("%s: expected rollbackSentinel, got %v", dialect, err)
		}
		if rows, err := plug.Store().ListRecent(ctx, "ws-alpha", 10); err != nil || len(rows) != 0 {
			t.Fatalf("%s: rolled back event persisted: (%d, %v)", dialect, len(rows), err)
		}
		select {
		case unexpected := <-ch:
			t.Fatalf("%s: received SSE event from rolled-back tx: %+v", dialect, unexpected)
		case <-time.After(40 * time.Millisecond):
		}

		// Committed transaction persists and publishes after commit, redacting sensitive metadata keys.
		err = conn.Transactional(ctx, func(txCtx context.Context) error {
			return plug.Record(txCtx, "ws-alpha", "user-a\r\nevent: spoof", "project.created\n", "project:42\x00", map[string]any{
				"title":    "<script>alert(1)</script>\r\n",
				"password": "super-secret-password",
				"token":    "raw-secret-token",
			})
		})
		if err != nil {
			t.Fatalf("%s: committed Record: %v", dialect, err)
		}
		select {
		case ev := <-ch:
			if ev.Name != "activity" || ev.ID == "" {
				t.Fatalf("%s: unexpected live event: %+v", dialect, ev)
			}
			rawStr, _ := ev.Data.(string)
			if strings.Contains(rawStr, "super-secret-password") || strings.Contains(rawStr, "raw-secret-token") {
				t.Fatalf("%s: sensitive metadata leaked in SSE payload: %s", dialect, rawStr)
			}
			if strings.Contains(rawStr, "<script>") {
				t.Fatalf("%s: raw HTML tag leaked in SSE JSON payload: %s", dialect, rawStr)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: timed out waiting for committed tx event", dialect)
		}

		// Record second event later for ListSince and ListAfterID checks.
		advance(2 * time.Hour)
		if err := plug.Record(ctx, "ws-beta", "user-b", "billing.updated", "sub:1", nil); err != nil {
			t.Fatal(err)
		}
		if err := plug.Record(ctx, "ws-alpha", "user-a", "invite.sent", "invite:9", map[string]any{"role": "admin"}); err != nil {
			t.Fatal(err)
		}

		alphaRecent, err := plug.Store().ListRecent(ctx, "ws-alpha", 10)
		if err != nil || len(alphaRecent) != 2 {
			t.Fatalf("%s: ListRecent(ws-alpha) = (%d, %v), want 2", dialect, len(alphaRecent), err)
		}
		if alphaRecent[0].ID <= alphaRecent[1].ID {
			t.Fatalf("%s: ListRecent not sorted DESC by ID: %+v", dialect, alphaRecent)
		}
		if alphaRecent[1].Verb != "project.created" || alphaRecent[1].ActorID != "user-a  event: spoof" || alphaRecent[1].Object != "project:42" {
			t.Fatalf("%s: unexpected sanitized stored fields: %+v", dialect, alphaRecent[1])
		}

		afterFirst, err := plug.Store().ListAfterID(ctx, "ws-alpha", alphaRecent[1].ID, 10)
		if err != nil || len(afterFirst) != 1 || afterFirst[0].Verb != "invite.sent" {
			t.Fatalf("%s: ListAfterID(ws-alpha, %d) = (%+v, %v)", dialect, alphaRecent[1].ID, afterFirst, err)
		}

		sinceCutoff := clock().Add(-1 * time.Hour)
		recentWindow, err := plug.Store().ListSince(ctx, "ws-alpha", sinceCutoff, 10)
		if err != nil || len(recentWindow) != 1 || recentWindow[0].Verb != "invite.sent" {
			t.Fatalf("%s: ListSince = (%+v, %v), want only invite.sent", dialect, recentWindow, err)
		}

		// Verify reversible rollback drops activity_events cleanly.
		if err := mgr.Rollback(ctx, strconv.FormatInt(activity.MigrationVersionEvents-1, 10), false, false, false); err != nil {
			t.Fatalf("%s: Rollback: %v", dialect, err)
		}
		hasTable, err := mgr.Adapter().HasTable(ctx, activity.DefaultTable)
		if err != nil || hasTable {
			t.Fatalf("%s: expected %s dropped after rollback, hasTable=%v err=%v", dialect, activity.DefaultTable, hasTable, err)
		}
	})
}

func TestActivitySSEIsolationReplayLifetimeAndDBPollMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		connA := configureDefaultConn(t, dsn)
		migrateActivityDB(t, ctx, connA)

		cfgB, err := datasource.ParseDSN(dsn)
		if err != nil {
			t.Fatalf("%s: ParseDSN B: %v", dialect, err)
		}
		if err := datasource.SetConfig("worker_conn", cfgB); err != nil {
			t.Fatalf("%s: SetConfig B: %v", dialect, err)
		}
		rawB, err := datasource.Get("worker_conn")
		if err != nil {
			t.Fatalf("%s: datasource.Get B: %v", dialect, err)
		}
		connB := rawB.(*database.Connection)
		t.Cleanup(func() {
			datasource.Drop("worker_conn")
			_ = connB.Close()
		})

		brokerA, err := realtime.NewDBPollBroker(ctx, connA,
			realtime.WithDBPollInterval(15*time.Millisecond),
			realtime.WithDBPollRetention(0),
		)
		if err != nil {
			t.Fatalf("%s: NewDBPollBroker A: %v", dialect, err)
		}
		t.Cleanup(func() { _ = brokerA.Close() })
		hubA := realtime.NewHub(realtime.WithBroker(brokerA), realtime.WithHeartbeat(25*time.Millisecond))
		t.Cleanup(func() { _ = hubA.Close() })

		brokerB, err := realtime.NewDBPollBroker(ctx, connB,
			realtime.WithDBPollInterval(15*time.Millisecond),
			realtime.WithDBPollRetention(0),
		)
		if err != nil {
			t.Fatalf("%s: NewDBPollBroker B: %v", dialect, err)
		}
		t.Cleanup(func() { _ = brokerB.Close() })
		hubB := realtime.NewHub(realtime.WithBroker(brokerB), realtime.WithHeartbeat(25*time.Millisecond))
		t.Cleanup(func() { _ = hubB.Close() })

		var (
			memMu      sync.RWMutex
			membership = map[string]map[string]string{
				"alpha": {"user-a": "owner"},
				"beta":  {"user-b": "owner"},
			}
		)
		wsIDBySlug := map[string]string{
			"alpha": "ws-alpha-id",
			"beta":  "ws-beta-id",
		}
		slugByWSID := map[string]string{
			"ws-alpha-id": "alpha",
			"ws-beta-id":  "beta",
		}

		isMemberFn := func(_ context.Context, wsID, userID string) (bool, error) {
			slug := slugByWSID[wsID]
			memMu.RLock()
			defer memMu.RUnlock()
			_, ok := membership[slug][userID]
			return ok, nil
		}

		plugA := activity.New(activity.Config{
			ConnectionName:    "default",
			Hub:               hubA,
			StreamMaxLifetime: 5 * time.Second,
			StreamHeartbeat:   25 * time.Millisecond,
			TenantFromRequest: func(req *cakehttp.ServerRequest) (string, string, string, bool) {
				raw, ok := req.Attribute("test.tenant")
				if !ok {
					return "", "", "", false
				}
				tnt, ok := raw.(stubTenant)
				return tnt.wsID, tnt.slug, tnt.role, ok
			},
			CurrentUserIDFromRequest: func(req *cakehttp.ServerRequest) (string, bool) {
				raw, ok := req.Attribute("test.user")
				if !ok {
					return "", false
				}
				uid, _ := raw.(string)
				return uid, uid != ""
			},
			IsMember: isMemberFn,
		})
		plugB := activity.New(activity.Config{
			ConnectionName: "worker_conn",
			Hub:            hubB,
		})

		tmpl := view.NewTemplates(fstest.MapFS{
			"layout/default.html": &fstest.MapFile{Data: []byte(`<!DOCTYPE html><html><body>{{ fetch "content" }}</body></html>`)},
			"layout/error.html":   &fstest.MapFile{Data: []byte(`<!DOCTYPE html><html><body>{{ fetch "content" }}</body></html>`)},
		}, false)
		_, plugFS := plugA.Templates()
		tmpl.AddPluginTemplates(plugA.Name(), plugFS)

		factory := controller.NewFactory().SetTemplates(tmpl)
		plugA.RegisterControllers(factory)
		routes := routing.NewRouteCollection()
		plugA.Routes(routing.NewRouteBuilder(routes, "/", nil))

		csp := cakehttp.NewCspMiddlewareFromPolicy(map[string]cakehttp.CSPDirective{
			"default-src": {Self: true},
			"script-src":  {Self: true},
			"connect-src": {Self: true},
		}, cakehttp.CspConfig{ScriptNonce: true})

		// Test auth + tenant middleware (sets request attributes, returns 404 when not a member).
		authTenantMW := cakehttp.MiddlewareFunc(func(req *cakehttp.ServerRequest, next cakehttp.Handler) (*cakehttp.Response, error) {
			c, err := req.HTTPRequest().Cookie("test_user")
			if err != nil || c.Value == "" {
				return cakehttp.NewResponse().SetStatus(http.StatusUnauthorized).SetBody("unauthorized"), nil
			}
			uid := c.Value
			req = req.WithAttribute("test.user", uid)

			params, ok := routing.RequestParams(req)
			if ok && params != nil {
				slug := params.Named["slug"]
				wsID := wsIDBySlug[slug]
				if wsID == "" {
					return nil, cakehttp.NewNotFoundError("Workspace not found.")
				}
				// Allow bypassing middleware membership check for header-forced defense-in-depth test.
				if req.HeaderLine("X-Test-Skip-Middleware-Member") != "1" {
					memMu.RLock()
					role, isMem := membership[slug][uid]
					memMu.RUnlock()
					if !isMem {
						return nil, cakehttp.NewNotFoundError("Workspace not found.")
					}
					req = req.WithAttribute("test.tenant", stubTenant{wsID: wsID, slug: slug, role: role})
				} else {
					req = req.WithAttribute("test.tenant", stubTenant{wsID: wsID, slug: slug, role: "owner"})
				}
			}
			return next.Handle(req)
		})

		srvApp := &standaloneApp{
			middlewares: []cakehttp.Middleware{
				csp,
				cakeerror.NewMiddleware(cakeerror.Config{Templates: tmpl, Logger: slog.New(slog.DiscardHandler)}),
				routing.NewRoutingMiddleware(routes),
				authTenantMW,
			},
			factory: factory,
		}

		srv := httptest.NewServer(cakehttp.NewServer(srvApp, cakehttp.ServerConfig{
			WriteTimeout:    80 * time.Millisecond,
			ShutdownTimeout: 2 * time.Second,
		}, slog.New(slog.DiscardHandler)))
		defer srv.Close()

		// Seed events 1,2,3 in Beta and event 4 in Alpha BEFORE connecting SSE clients.
		for i := 1; i <= 3; i++ {
			if err := plugB.Record(ctx, "ws-beta-id", "user-b", "beta.event", "obj:"+strconv.Itoa(i), map[string]any{"secret_note": "beta-confidential"}); err != nil {
				t.Fatalf("%s: seed beta %d: %v", dialect, i, err)
			}
		}
		if err := plugB.Record(ctx, "ws-alpha-id", "user-a", "alpha.initial", "<script>alert('xss')</script>", map[string]any{"k": "v"}); err != nil {
			t.Fatalf("%s: seed alpha: %v", dialect, err)
		}

		client := &http.Client{Timeout: 5 * time.Second}
		doGetAs := func(user, path string, headers map[string]string) *http.Response {
			req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
			if reqErr != nil {
				t.Fatal(reqErr)
			}
			if user != "" {
				req.AddCookie(&http.Cookie{Name: "test_user", Value: user})
			}
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			resp, doErr := client.Do(req)
			if doErr != nil {
				t.Fatalf("%s: GET %s: %v", dialect, path, doErr)
			}
			return resp
		}

		// 1. HTML page renders with CSP nonce, no raw XSS, HTMX attribute, and no-store.
		pageResp := doGetAs("user-a", "/w/alpha/activity", nil)
		pageBytes, _ := io.ReadAll(pageResp.Body)
		_ = pageResp.Body.Close()
		pageHTML := string(pageBytes)
		if pageResp.StatusCode != http.StatusOK {
			t.Fatalf("%s: GET /w/alpha/activity = %d body=%s", dialect, pageResp.StatusCode, pageHTML)
		}
		if cc := pageResp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s: page Cache-Control = %q, want no-store", dialect, cc)
		}
		cspHeader := pageResp.Header.Get("Content-Security-Policy")
		nonceRe := regexp.MustCompile(`<script nonce="([^"]+)">`)
		nonceMatch := nonceRe.FindStringSubmatch(pageHTML)
		if len(nonceMatch) != 2 || !strings.Contains(cspHeader, "'nonce-"+html.UnescapeString(nonceMatch[1])+"'") {
			t.Fatalf("%s: expected CSP-matched script nonce in HTML; csp=%q html=%s", dialect, cspHeader, pageHTML)
		}
		if strings.Contains(pageHTML, "<script>alert") {
			t.Fatalf("%s: unescaped script tag rendered in HTML:\n%s", dialect, pageHTML)
		}
		if !strings.Contains(pageHTML, `hx-get="/w/alpha/activity"`) || !strings.Contains(pageHTML, `data-stream-url="/w/alpha/activity/stream"`) {
			t.Fatalf("%s: missing HTMX or stream attribute in HTML:\n%s", dialect, pageHTML)
		}

		// 2. Cross-tenant isolation: User A gets 404 on Beta page AND Beta SSE stream (plus defense-in-depth IsMember check).
		for _, path := range []string{"/w/beta/activity", "/w/beta/activity/stream"} {
			r := doGetAs("user-a", path, nil)
			_ = r.Body.Close()
			if r.StatusCode != http.StatusNotFound {
				t.Fatalf("%s: cross-tenant GET %s = %d, want 404", dialect, path, r.StatusCode)
			}
		}
		defenseResp := doGetAs("user-a", "/w/beta/activity/stream", map[string]string{
			"X-Test-Skip-Middleware-Member": "1",
		})
		_ = defenseResp.Body.Close()
		if defenseResp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: defense-in-depth IsMember check = %d, want 404", dialect, defenseResp.StatusCode)
		}

		// 3. Cross-tenant Last-Event-ID replay: sending Last-Event-ID: 0 (or 1) on Alpha replays ONLY Alpha's event 4, NEVER Beta's 1..3.
		replayResp := doGetAs("user-a", "/w/alpha/activity/stream", map[string]string{
			"Last-Event-ID": "0",
		})
		if replayResp.StatusCode != http.StatusOK {
			_ = replayResp.Body.Close()
			t.Fatalf("%s: GET /w/alpha/activity/stream = %d", dialect, replayResp.StatusCode)
		}
		if cc := replayResp.Header.Get("Cache-Control"); cc != "no-cache, no-store" {
			_ = replayResp.Body.Close()
			t.Fatalf("%s: SSE Cache-Control = %q, want no-cache, no-store", dialect, cc)
		}

		reader := bufio.NewReader(replayResp.Body)
		replayedFrame, err := readSSEFrame(reader)
		if err != nil {
			_ = replayResp.Body.Close()
			t.Fatalf("%s: read replayed frame: %v", dialect, err)
		}
		if !strings.Contains(replayedFrame, "event: activity\n") || !strings.Contains(replayedFrame, "alpha.initial") {
			_ = replayResp.Body.Close()
			t.Fatalf("%s: unexpected replayed frame:\n%s", dialect, replayedFrame)
		}
		replayedData := extractSSEJSON(t, replayedFrame)
		if replayedData["verb"] != "alpha.initial" || replayedData["object"] != "<script>alert('xss')</script>" {
			_ = replayResp.Body.Close()
			t.Fatalf("%s: unexpected replayed JSON payload: %+v", dialect, replayedData)
		}
		if strings.Contains(replayedFrame, "beta.event") || strings.Contains(replayedFrame, "beta-confidential") {
			_ = replayResp.Body.Close()
			t.Fatalf("%s: cross-tenant replay leaked Beta event:\n%s", dialect, replayedFrame)
		}
		if strings.Contains(replayedFrame, "<script>") {
			_ = replayResp.Body.Close()
			t.Fatalf("%s: raw HTML tag in SSE frame:\n%s", dialect, replayedFrame)
		}

		// 4. Live DBPollBroker cross-hub delivery: record via plugB (connB/hubB), receive on SSE stream connected to hubA!
		if err := plugB.Record(ctx, "ws-beta-id", "user-b", "beta.should_not_appear", "obj:x", nil); err != nil {
			t.Fatal(err)
		}
		if err := plugB.Record(ctx, "ws-alpha-id", "user-a", "billing.invoice_paid", "invoice:99", map[string]any{"amount": 4900}); err != nil {
			t.Fatal(err)
		}
		liveFrame, err := readSSEFrame(reader)
		_ = replayResp.Body.Close()
		if err != nil {
			t.Fatalf("%s: read live DBPollBroker frame: %v", dialect, err)
		}
		if !strings.Contains(liveFrame, "billing.invoice_paid") || strings.Contains(liveFrame, "beta.should_not_appear") {
			t.Fatalf("%s: unexpected live frame:\n%s", dialect, liveFrame)
		}
		liveData := extractSSEJSON(t, liveFrame)
		if liveData["verb"] != "billing.invoice_paid" || liveData["object"] != "invoice:99" {
			t.Fatalf("%s: unexpected live JSON payload: %+v", dialect, liveData)
		}

		// Verify invalid Last-Event-ID replays nothing and still streams live events.
		badIDResp := doGetAs("user-a", "/w/alpha/activity/stream", map[string]string{
			"Last-Event-ID": "not-a-number",
		})
		if badIDResp.StatusCode != http.StatusOK {
			_ = badIDResp.Body.Close()
			t.Fatalf("%s: invalid Last-Event-ID status = %d", dialect, badIDResp.StatusCode)
		}
		badIDReader := bufio.NewReader(badIDResp.Body)
		if err := plugB.Record(ctx, "ws-alpha-id", "user-a", "alpha.after_invalid_id", "obj:5", nil); err != nil {
			t.Fatal(err)
		}
		afterInvalidFrame, err := readSSEFrame(badIDReader)
		_ = badIDResp.Body.Close()
		if err != nil || !strings.Contains(afterInvalidFrame, "alpha.after_invalid_id") {
			t.Fatalf("%s: expected live frame after invalid Last-Event-ID, got %q err=%v", dialect, afterInvalidFrame, err)
		}

		// 5. StreamMaxLifetime cap test: stream closes cleanly after ~150ms without leaking subscriptions.
		shortHub := realtime.NewHub(realtime.WithBroker(realtime.NewMemoryBroker()), realtime.WithHeartbeat(20*time.Millisecond))
		t.Cleanup(func() { _ = shortHub.Close() })
		shortPlug := activity.New(activity.Config{
			ConnectionName:    "default",
			Hub:               shortHub,
			StreamMaxLifetime: 150 * time.Millisecond,
			StreamHeartbeat:   20 * time.Millisecond,
			Tenant: func(ctx context.Context) (string, string, string, bool) {
				return "ws-alpha-id", "alpha", "owner", true
			},
			CurrentUserID: func(ctx context.Context) (string, bool) {
				return "user-a", true
			},
			IsMember: isMemberFn,
		})
		shortFactory := controller.NewFactory().SetTemplates(tmpl)
		shortPlug.RegisterControllers(shortFactory)
		shortRoutes := routing.NewRouteCollection()
		shortPlug.Routes(routing.NewRouteBuilder(shortRoutes, "/", nil))
		shortSrv := httptest.NewServer(cakehttp.NewServer(&standaloneApp{
			middlewares: []cakehttp.Middleware{routing.NewRoutingMiddleware(shortRoutes)},
			factory:     shortFactory,
		}, cakehttp.ServerConfig{WriteTimeout: 5 * time.Second}, slog.New(slog.DiscardHandler)))
		defer shortSrv.Close()

		start := time.Now()
		capReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, shortSrv.URL+"/w/alpha/activity/stream", nil)
		capResp, err := client.Do(capReq)
		if err != nil {
			t.Fatalf("%s: GET short stream: %v", dialect, err)
		}
		_, readAllErr := io.ReadAll(capResp.Body)
		_ = capResp.Body.Close()
		elapsed := time.Since(start)
		if readAllErr != nil {
			t.Fatalf("%s: capped stream read error: %v", dialect, readAllErr)
		}
		if elapsed < 100*time.Millisecond || elapsed > 2*time.Second {
			t.Fatalf("%s: stream lifetime elapsed = %v, want ~150ms", dialect, elapsed)
		}
	})
}

func TestActivityDailyDigestCronMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		conn := configureDefaultConn(t, dsn)
		migrateActivityDB(t, ctx, conn)

		var (
			clockMu sync.Mutex
			now     = time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC)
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
		plug := activity.New(activity.Config{
			ConnectionName: "default",
			FromEmail:      "digest@example.com",
			FromName:       "GoCake Digest",
			BaseURL:        "https://app.example.test",
			Transport:      memMailer,
			Now:            clock,
			WorkspaceDigestTargets: func(context.Context) ([]activity.DigestWorkspace, error) {
				return []activity.DigestWorkspace{
					{
						ID:         "ws-alpha",
						Slug:       "alpha",
						Name:       `Alpha <Org>`,
						Recipients: []string{"owner@alpha.example", "admin@alpha.example", "owner@alpha.example", "bad\r\n@evil.test"},
					},
					{
						ID:         "ws-beta",
						Slug:       "beta",
						Name:       "Beta Org",
						Recipients: []string{"owner@beta.example"},
					},
					{
						ID:         "ws-empty-rcpt",
						Slug:       "gamma",
						Name:       "Gamma Org",
						Recipients: nil,
					},
				}, nil
			},
		})

		// Seed an older event (>24h ago) in both Alpha and Beta: must NOT trigger digest or appear in Alpha's digest.
		setClock(time.Date(2026, 12, 12, 7, 0, 0, 0, time.UTC))
		if err := plug.Record(ctx, "ws-alpha", "u1", "old.alpha_event", "doc:old", nil); err != nil {
			t.Fatal(err)
		}
		if err := plug.Record(ctx, "ws-beta", "u2", "old.beta_event", "doc:old", nil); err != nil {
			t.Fatal(err)
		}

		// Seed recent events (<24h ago) ONLY in Alpha and Gamma (not Beta).
		setClock(time.Date(2026, 12, 14, 7, 30, 0, 0, time.UTC))
		if err := plug.Record(ctx, "ws-alpha", "u1", "member.invited", "<script>bob@example.com</script>", map[string]any{"role": "admin"}); err != nil {
			t.Fatal(err)
		}
		if err := plug.Record(ctx, "ws-empty-rcpt", "u3", "gamma.event", "doc:1", nil); err != nil {
			t.Fatal(err)
		}
		setClock(time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC))

		reg := jobs.NewRegistry()
		q := jobs.NewQueue(conn)
		sched := jobs.NewScheduler(conn, q)
		if err := plug.RegisterJobs(q, reg, sched); err != nil {
			t.Fatalf("%s: RegisterJobs: %v", dialect, err)
		}

		if !reg.Has(activity.DailyDigestJobKind) {
			t.Fatalf("%s: missing %s in job registry", dialect, activity.DailyDigestJobKind)
		}
		var foundCron bool
		for _, cj := range sched.Jobs() {
			if cj.Name == activity.DailyDigestCronName && cj.Expr == "0 8 * * *" && cj.Kind == activity.DailyDigestJobKind {
				foundCron = true
			}
		}
		if !foundCron {
			t.Fatalf("%s: expected daily digest cron schedule '0 8 * * *', got %+v", dialect, sched.Jobs())
		}

		if _, err := q.Enqueue(ctx, activity.DailyDigestJobKind, struct{}{}); err != nil {
			t.Fatalf("%s: Enqueue daily digest: %v", dialect, err)
		}
		processed, err := jobs.RunAllPending(ctx, conn, reg)
		if err != nil || processed != 2 {
			t.Fatalf("%s: RunAllPending = (%d, %v), want (2, nil)", dialect, processed, err)
		}

		memMailer.AssertCount(t, 1)
		sent := memMailer.Last()
		to := sent.GetTo()
		if len(to) != 2 || to["owner@alpha.example"] == "" || to["admin@alpha.example"] == "" {
			t.Fatalf("%s: unexpected recipients: %+v", dialect, to)
		}
		htmlBody := sent.GetBodyHtml()
		textBody := sent.GetBodyText()
		if !strings.Contains(htmlBody, "member.invited") || !strings.Contains(textBody, "member.invited") {
			t.Fatalf("%s: digest missing recent event:\nhtml=%s\ntext=%s", dialect, htmlBody, textBody)
		}
		if strings.Contains(htmlBody, "old.alpha_event") || strings.Contains(textBody, "old.alpha_event") {
			t.Fatalf("%s: digest leaked >24h old event:\nhtml=%s\ntext=%s", dialect, htmlBody, textBody)
		}
		if strings.Contains(htmlBody, "<script>") || !strings.Contains(htmlBody, "&lt;script&gt;") {
			t.Fatalf("%s: digest HTML failed to escape <script>:\n%s", dialect, htmlBody)
		}
		if !strings.Contains(htmlBody, "https://app.example.test/w/alpha/activity") {
			t.Fatalf("%s: digest HTML missing activity URL:\n%s", dialect, htmlBody)
		}
	})
}

func extractSSEJSON(t *testing.T, frame string) map[string]any {
	t.Helper()
	var dataLines []string
	for line := range strings.SplitSeq(frame, "\n") {
		if strings.HasPrefix(line, "data: ") {
			dataLines = append(dataLines, strings.TrimPrefix(line, "data: "))
		}
	}
	raw := strings.Join(dataLines, "\n")
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("invalid SSE JSON %q in frame %q: %v", raw, frame, err)
	}
	return out
}

func readSSEFrame(r *bufio.Reader) (string, error) {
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

package admin_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gocake-dev/gocake/authentication"
	"github.com/gocake-dev/gocake/cakeerror"
	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/console"
	"github.com/gocake-dev/gocake/console/consoletest"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/datasource"
	"github.com/gocake-dev/gocake/jobs"
	"github.com/gocake-dev/gocake/migrations"
	"github.com/gocake-dev/gocake/routing"
	"github.com/gocake-dev/gocake/view"

	"github.com/gocake-dev/gocake-saas/plugins/admin"
	"github.com/gocake-dev/gocake-saas/testutil"
)

type stubResourceController struct {
	controller.BaseController
}

func (c *stubResourceController) Index(context.Context) error {
	c.DisableAutoRender()
	c.Response().SetBody("ok-index")
	return nil
}

func (c *stubResourceController) View(_ context.Context, id string) error {
	c.DisableAutoRender()
	c.Response().SetBody("ok-view:" + id)
	return nil
}

func (c *stubResourceController) Add(context.Context) error {
	c.DisableAutoRender()
	c.Response().SetBody("ok-add")
	return nil
}

func (c *stubResourceController) Edit(_ context.Context, id string) error {
	c.DisableAutoRender()
	c.Response().SetBody("ok-edit:" + id)
	return nil
}

func (c *stubResourceController) Delete(_ context.Context, id string) error {
	c.DisableAutoRender()
	c.Response().SetBody("ok-delete:" + id)
	return nil
}

func newAdminTestTemplates(t *testing.T, plug *admin.Plugin) *view.Templates {
	t.Helper()
	appFS := fstest.MapFS{
		"layout/default.html":        &fstest.MapFile{Data: []byte(`<!DOCTYPE html><html><body>{{(flash).Render "flash"}}{{fetch "content"}}</body></html>`)},
		"layout/error.html":          &fstest.MapFile{Data: []byte(`<!DOCTYPE html><html><body>{{fetch "content"}}</body></html>`)},
		"element/flash/default.html": &fstest.MapFile{Data: []byte(`<div class="flash">{{.message}}</div>`)},
		"element/flash/success.html": &fstest.MapFile{Data: []byte(`<div class="flash flash-success">{{.message}}</div>`)},
		"element/flash/error.html":   &fstest.MapFile{Data: []byte(`<div class="flash flash-error">{{.message}}</div>`)},
		"element/flash/info.html":    &fstest.MapFile{Data: []byte(`<div class="flash flash-info">{{.message}}</div>`)},
	}
	tmpl := view.NewTemplates(appFS, false)
	name, subFS := plug.Templates()
	tmpl.AddPluginTemplates(name, subFS)
	return tmpl
}

type adminTestHarness struct {
	plug      *admin.Plugin
	factory   *controller.Factory
	routes    *routing.RouteCollection
	templates *view.Templates
}

func (h *adminTestHarness) Middleware(queue *cakehttp.MiddlewareQueue) *cakehttp.MiddlewareQueue {
	return queue.Add(
		cakeerror.NewMiddleware(cakeerror.Config{Templates: h.templates}),
		routing.NewRoutingMiddleware(h.routes),
		h.plug.PrefixMiddleware(),
	)
}

func (h *adminTestHarness) Handle(req *cakehttp.ServerRequest) (*cakehttp.Response, error) {
	return h.factory.Handle(req)
}

func TestAdminPrefixGateAndTraversal(t *testing.T) {
	superAdmins := map[string]bool{"alice": true}
	var impersonator string
	var forceLookupErr error
	destroyedSessions := 0

	plug := admin.New(admin.Config{
		Logger: slog.New(slog.DiscardHandler),
		CurrentUserID: func(ctx context.Context) (string, bool) {
			if ctx == nil {
				return "", false
			}
			v, _ := ctx.Value(ctxUserKey{}).(string)
			return v, v != ""
		},
		CurrentUserIDFromRequest: func(req *cakehttp.ServerRequest) (string, bool) {
			if req == nil {
				return "", false
			}
			if uid, ok := req.Attribute("uid"); ok {
				if s, ok := uid.(string); ok && s != "" {
					return s, true
				}
			}
			return "", false
		},
		IsSuperAdmin: func(_ context.Context, userID string) (bool, error) {
			if forceLookupErr != nil {
				return false, forceLookupErr
			}
			return superAdmins[userID], nil
		},
		ImpersonatorID: func(_ *cakehttp.ServerRequest) (string, bool) {
			return impersonator, impersonator != ""
		},
		DestroySession: func(_ *cakehttp.ServerRequest) error {
			destroyedSessions++
			impersonator = ""
			return nil
		},
	})

	mw := plug.PrefixMiddleware()
	downstream := cakehttp.HandlerFunc(func(_ *cakehttp.ServerRequest) (*cakehttp.Response, error) {
		return cakehttp.NewResponse().SetStatus(http.StatusOK).SetBody("reached-handler"), nil
	})

	makeReq := func(method, target string, uid string) *cakehttp.ServerRequest {
		t.Helper()
		httpReq := httptest.NewRequest(method, "http://example.test"+target, nil)
		httpReq.RequestURI = target
		req := cakehttp.NewServerRequest(httpReq).WithRequestTarget(target)
		if uid != "" {
			req = req.WithAttribute("uid", uid)
		}
		return req
	}

	// Unauthenticated user on /admin -> authentication.ErrUnauthenticated.
	if _, err := mw.Process(makeReq(http.MethodGet, "/admin", ""), downstream); !errors.Is(err, authentication.ErrUnauthenticated) {
		t.Fatalf("unauthenticated /admin error = %v, want ErrUnauthenticated", err)
	}

	// Non-super-admin blocked across canonical, encoded, double-encoded, double-slash,
	// backslash, and dot-segment traversal paths.
	blockedPaths := []string{
		"/admin",
		"/admin/",
		"/admin/users",
		"/admin/jobs",
		"/%61dmin",
		"/%61dmin/users",
		"/%2561dmin/jobs",
		"//admin",
		"///admin/users",
		"/admin/../",
		"/admin/../users",
		"/foo/../admin",
		"/Admin/Jobs",
		`/admin\users`,
	}
	for _, p := range blockedPaths {
		_, err := mw.Process(makeReq(http.MethodGet, p, "bob"), downstream)
		if err == nil || cakehttp.ErrorStatus(err) != http.StatusForbidden {
			t.Fatalf("regular user on %q: err=%v status=%d, want 403", p, err, cakehttp.ErrorStatus(err))
		}
		_, _, hdrs := cakehttp.PublicError(err)
		if hdrs.Get("Cache-Control") != "no-store" {
			t.Fatalf("403 on %q missing Cache-Control: no-store header (%+v)", p, hdrs)
		}
	}

	// Non-admin lookalike paths pass through unblocked.
	for _, p := range []string{"/administrator", "/dashboard"} {
		resp, err := mw.Process(makeReq(http.MethodGet, p, "bob"), downstream)
		if err != nil || resp == nil || string(resp.Body()) != "reached-handler" {
			t.Fatalf("non-admin path %q failed: resp=%v err=%v", p, resp, err)
		}
	}

	// IsSuperAdmin lookup error fails closed (403), never 200.
	forceLookupErr = errors.New("db unavailable")
	if _, err := mw.Process(makeReq(http.MethodGet, "/admin/users", "alice"), downstream); cakehttp.ErrorStatus(err) != http.StatusForbidden {
		t.Fatalf("IsSuperAdmin error must fail closed with 403, got err=%v status=%d", err, cakehttp.ErrorStatus(err))
	}
	forceLookupErr = nil

	// While impersonating: all /admin routes except POST /admin/stop-impersonating are forbidden.
	impersonator = "alice"
	if _, err := mw.Process(makeReq(http.MethodGet, "/admin", "bob"), downstream); cakehttp.ErrorStatus(err) != http.StatusForbidden {
		t.Fatalf("impersonating GET /admin = %v, want 403", err)
	}
	if _, err := mw.Process(makeReq(http.MethodGet, "/admin/stop-impersonating", "bob"), downstream); cakehttp.ErrorStatus(err) != http.StatusForbidden {
		t.Fatalf("impersonating GET /admin/stop-impersonating = %v, want 403", err)
	}
	if resp, err := mw.Process(makeReq(http.MethodPost, "/admin/stop-impersonating", "bob"), downstream); err != nil || resp.StatusCode() != http.StatusOK || resp.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("impersonating POST /admin/stop-impersonating failed: resp=%v err=%v", resp, err)
	}

	// If impersonator lost super-admin status, EVERY path (not just /admin/*) immediately
	// destroys the session and returns 302 -> /auth/login (or 403 for JSON/API requests).
	superAdmins["alice"] = false
	for _, tc := range []struct {
		method string
		target string
	}{
		{http.MethodGet, "/dashboard"},
		{http.MethodGet, "/w/bob-ws"},
		{http.MethodPost, "/admin/stop-impersonating"},
	} {
		impersonator = "alice"
		beforeDestroy := destroyedSessions
		_, err := mw.Process(makeReq(tc.method, tc.target, "bob"), downstream)
		var redir *routing.RedirectError
		if !errors.As(err, &redir) || redir.Status != http.StatusFound || redir.Location != "/auth/login" || redir.Headers.Get("Cache-Control") != "no-store" {
			t.Fatalf("revoked impersonator %s %s = (%v), want 302 /auth/login RedirectError", tc.method, tc.target, err)
		}
		if destroyedSessions != beforeDestroy+1 || impersonator != "" {
			t.Fatalf("expected DestroySession called for revoked impersonator on %s %s", tc.method, tc.target)
		}
	}

	// JSON/API requests with revoked impersonator destroy the session and return 403 Forbidden.
	impersonator = "alice"
	beforeDestroy := destroyedSessions
	if _, err := mw.Process(makeReq(http.MethodGet, "/api/me", "bob"), downstream); cakehttp.ErrorStatus(err) != http.StatusForbidden {
		t.Fatalf("revoked impersonator GET /api/me = %v, want 403", err)
	}
	if destroyedSessions != beforeDestroy+1 {
		t.Fatal("expected DestroySession called on /api/me")
	}

	impersonator = "alice"
	jsonDashHTTP := httptest.NewRequest(http.MethodGet, "http://example.test/dashboard", nil)
	jsonDashHTTP.Header.Set("Accept", "application/json")
	jsonDashReq := cakehttp.NewServerRequest(jsonDashHTTP).WithAttribute("uid", "bob")
	if _, err := mw.Process(jsonDashReq, downstream); cakehttp.ErrorStatus(err) != http.StatusForbidden {
		t.Fatalf("revoked impersonator JSON GET /dashboard = %v, want 403", err)
	}

	superAdmins["alice"] = true
	impersonator = ""

	// Verified super-admin succeeds and always receives Cache-Control: no-store.
	resp, err := mw.Process(makeReq(http.MethodGet, "/admin/users", "alice"), downstream)
	if err != nil || resp.StatusCode() != http.StatusOK || resp.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("super-admin GET /admin/users = (status=%d cc=%q err=%v)", resp.StatusCode(), resp.Header().Get("Cache-Control"), err)
	}
}

type ctxUserKey struct{}

func TestAdminMountAndConsoleCommands(t *testing.T) {
	superAdmins := map[string]bool{"alice": true}
	knownUsers := map[string]bool{"alice@example.com": true, "bob@example.com": true}
	var audits []string

	plug := admin.New(admin.Config{
		Logger: slog.New(slog.DiscardHandler),
		CurrentUserID: func(ctx context.Context) (string, bool) {
			v, _ := ctx.Value(ctxUserKey{}).(string)
			return v, v != ""
		},
		IsSuperAdmin: func(_ context.Context, uid string) (bool, error) {
			return superAdmins[uid], nil
		},
		SetSuperAdminByEmail: func(_ context.Context, email string, grant bool) error {
			if !knownUsers[email] {
				return admin.ErrUserNotFound
			}
			userKey := strings.Split(email, "@")[0]
			superAdmins[userKey] = grant
			return nil
		},
		Audit: func(_ context.Context, _, actorID, verb, object string, _ map[string]any) error {
			audits = append(audits, verb+":"+actorID+":"+object)
			return nil
		},
	})

	plug.Mount("widgets", "Widgets", func() controller.Controller {
		return &stubResourceController{}
	})
	resources := plug.Resources()
	if len(resources) != 1 || resources[0].Slug != "widgets" || resources[0].ControllerName != "Admin/Widgets" || resources[0].BaseURL != "/admin/widgets" {
		t.Fatalf("unexpected mounted resources: %+v", resources)
	}

	// RequireSuperAdmin fails closed without user, on regular user, and succeeds for Alice.
	if err := plug.RequireSuperAdmin(context.Background()); !errors.Is(err, authentication.ErrUnauthenticated) {
		t.Fatalf("RequireSuperAdmin empty ctx = %v", err)
	}
	bobCtx := context.WithValue(context.Background(), ctxUserKey{}, "bob")
	if err := plug.RequireSuperAdmin(bobCtx); cakehttp.ErrorStatus(err) != http.StatusForbidden {
		t.Fatalf("RequireSuperAdmin regular user = %v", err)
	}
	aliceCtx := context.WithValue(context.Background(), ctxUserKey{}, "alice")
	if err := plug.RequireSuperAdmin(aliceCtx); err != nil {
		t.Fatalf("RequireSuperAdmin super-admin = %v", err)
	}

	// Mounted controller & routes work end-to-end.
	factory := controller.NewFactory()
	plug.RegisterControllers(factory)
	routes := routing.NewRouteCollection()
	plug.Routes(routing.NewRouteBuilder(routes, "/", nil))

	params, err := routes.ParseRequest(cakehttp.NewServerRequest(httptest.NewRequest(http.MethodGet, "/admin/widgets/edit/42", nil)))
	if err != nil {
		t.Fatalf("ParseRequest /admin/widgets/edit/42: %v", err)
	}
	if params.Prefix != "Admin" || params.Controller != "Widgets" || params.Action != "edit" || len(params.Pass) != 1 || params.Pass[0] != "42" {
		t.Fatalf("unexpected parsed route params: %+v", params)
	}

	// CLI grant-super-admin & revoke-super-admin.
	cmds := console.NewCommandCollection()
	plug.Console(cmds)
	if !cmds.Has("admin grant-super-admin") || !cmds.Has("admin revoke-super-admin") {
		t.Fatalf("missing admin CLI commands")
	}

	runCLI := func(args ...string) (int, string, string) {
		out := consoletest.NewStubOutput()
		errOut := consoletest.NewStubOutput()
		cio := console.NewConsoleIo(out, errOut, nil)
		cmd, err := cmds.Get(args[0])
		if err != nil {
			t.Fatalf("cmds.Get(%q): %v", args[0], err)
		}
		code, execErr := console.RunCommand(context.Background(), cmd, args[1:], cio)
		if execErr != nil && code == console.CodeSuccess {
			code = console.CodeError
		}
		return code, out.Output(), errOut.Output()
	}

	// Unknown email fails cleanly.
	if code, _, errOut := runCLI("admin grant-super-admin", "missing@example.com"); code == console.CodeSuccess || !strings.Contains(errOut, "user not found") {
		t.Fatalf("expected failure for missing user, code=%d errOut=%s", code, errOut)
	}

	// Grant Bob -> succeeds -> RequireSuperAdmin(bob) passes!
	if code, out, errOut := runCLI("admin grant-super-admin", "Bob@Example.com"); code != console.CodeSuccess || !strings.Contains(out, "bob@example.com") {
		t.Fatalf("grant failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if err := plug.RequireSuperAdmin(bobCtx); err != nil {
		t.Fatalf("expected bob to be super-admin after grant, got %v", err)
	}

	// Revoke Bob -> succeeds -> RequireSuperAdmin(bob) fails 403!
	if code, _, errOut := runCLI("admin revoke-super-admin", "bob@example.com"); code != console.CodeSuccess {
		t.Fatalf("revoke failed: code=%d err=%s", code, errOut)
	}
	if err := plug.RequireSuperAdmin(bobCtx); cakehttp.ErrorStatus(err) != http.StatusForbidden {
		t.Fatalf("expected bob revoked back to 403, got %v", err)
	}
	if len(audits) != 2 || !strings.HasPrefix(audits[0], "admin.super_admin_granted") || !strings.HasPrefix(audits[1], "admin.super_admin_revoked") {
		t.Fatalf("unexpected CLI audits: %+v", audits)
	}
}

func TestAdminJobsInspectorAndRetryMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		conn := testutil.OpenDB(t, dsn)
		testutil.SetDefaultDSN(t, dsn)
		cfg, err := datasource.ParseDSN(dsn)
		if err != nil {
			t.Fatal(err)
		}
		if err := datasource.SetConfig("default", cfg); err != nil {
			t.Fatal(err)
		}

		src := jobs.RegisterMigrations(migrations.NewSource())
		adapter, err := migrations.NewAdapter(conn, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := adapter.CreateSchemaTable(ctx); err != nil {
			t.Fatal(err)
		}
		cio := console.NewConsoleIo(consoletest.NewStubOutput(), consoletest.NewStubOutput(), nil)
		mgr := migrations.NewManager(adapter, src, cio)
		if err := mgr.Migrate(ctx, migrations.MigrateOptions{}); err != nil {
			t.Fatalf("%s: migrate jobs table: %v", dialect, err)
		}

		// Insert pending, running, retryable, completed, and dead jobs (plus a unique conflict pair).
		nowText := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC).Format("2006-01-02 15:04:05.000000")
		insertJob := func(queue, kind, state string, attempt, maxAttempts int, lastErr, uniqueKey sql.NullString) int64 {
			t.Helper()
			qi := conn.QuoteIdentifier
			q := fmt.Sprintf(
				"INSERT INTO %s (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
				qi(jobs.DefaultTable),
				qi("queue"), qi("kind"), qi("payload"), qi("state"),
				qi("attempt"), qi("max_attempts"), qi("run_at"),
				qi("last_error"), qi("unique_key"), qi("created"),
			)
			var ukArg any
			if uniqueKey.Valid {
				ukArg = uniqueKey.String
			}
			var errArg any
			if lastErr.Valid {
				errArg = lastErr.String
			}
			if _, err := conn.Execute(ctx, q, queue, kind, "{}", state, attempt, maxAttempts, nowText, errArg, ukArg, nowText); err != nil {
				t.Fatalf("%s: insert %s job: %v", dialect, state, err)
			}
			rows, err := conn.Query(ctx, fmt.Sprintf("SELECT MAX(%s) FROM %s", qi("id"), qi(jobs.DefaultTable)))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rows.Close() }()
			rows.Next()
			var id int64
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			return id
		}

		pendingID := insertJob("default", "mail.send", "pending", 0, 3, sql.NullString{}, sql.NullString{String: "uniq-1", Valid: true})
		_ = insertJob("default", "billing.sync", "running", 1, 3, sql.NullString{}, sql.NullString{})
		_ = insertJob("default", "digest.send", "retryable", 1, 5, sql.NullString{String: "smtp temporary error", Valid: true}, sql.NullString{})
		completedID := insertJob("default", "auth.verify", "completed", 1, 3, sql.NullString{}, sql.NullString{})
		deadID := insertJob("emails", "mail.dead_letter", "dead", 3, 3, sql.NullString{String: "permanent bounce", Valid: true}, sql.NullString{})
		var deadConflictID int64
		if dialect != "mysql" {
			deadConflictID = insertJob("default", "mail.conflict", "dead", 3, 3, sql.NullString{String: "old crash", Valid: true}, sql.NullString{String: "uniq-1", Valid: true})
		}

		var (
			auditMu sync.Mutex
			audits  []string
		)
		plug := admin.New(admin.Config{
			Logger: slog.New(slog.DiscardHandler),
			CurrentUserIDFromRequest: func(req *cakehttp.ServerRequest) (string, bool) {
				v, _ := req.Attribute("uid")
				s, _ := v.(string)
				return s, s != ""
			},
			CurrentUserID: func(ctx context.Context) (string, bool) {
				v, _ := ctx.Value(ctxUserKey{}).(string)
				return v, v != ""
			},
			IsSuperAdmin: func(_ context.Context, uid string) (bool, error) {
				return uid == "alice", nil
			},
			Audit: func(_ context.Context, _, actorID, verb, object string, _ map[string]any) error {
				auditMu.Lock()
				audits = append(audits, verb+":"+actorID+":"+object)
				auditMu.Unlock()
				return nil
			},
		})
		plug.Mount("widgets", "Widgets", func() controller.Controller { return &stubResourceController{} })

		tmpl := newAdminTestTemplates(t, plug)
		factory := controller.NewFactory().SetTemplates(tmpl)
		plug.RegisterControllers(factory)
		routes := routing.NewRouteCollection()
		plug.Routes(routing.NewRouteBuilder(routes, "/", nil))

		h := &adminTestHarness{
			plug:      plug,
			factory:   factory,
			routes:    routes,
			templates: tmpl,
		}
		q := h.Middleware(cakehttp.NewMiddlewareQueue())

		runReq := func(method, target, uid string, extraHeaders map[string]string) (*cakehttp.Response, error) {
			hr := httptest.NewRequest(method, "http://example.test"+target, nil)
			for k, v := range extraHeaders {
				hr.Header.Set(k, v)
			}
			req := cakehttp.NewServerRequest(hr).
				WithAttribute("uid", uid).
				WithAttribute(cakehttp.CsrfAttribute, "test-csrf")
			return q.Run(req, h)
		}

		// Overview shows live job counts and mounted resources with Cache-Control: no-store.
		idxResp, err := runReq(http.MethodGet, "/admin", "alice", nil)
		if err != nil || idxResp.StatusCode() != http.StatusOK || idxResp.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: GET /admin failed: resp=%v err=%v", dialect, idxResp, err)
		}
		idxBody := string(idxResp.Body())
		if !strings.Contains(idxBody, "/admin/widgets") || !strings.Contains(idxBody, "Admin Console") || !strings.Contains(idxBody, "/admin/jobs") {
			t.Fatalf("%s: GET /admin missing overview content:\n%s", dialect, idxBody)
		}

		// Jobs list shows dead job, HTMX hx-get="/admin/jobs", and Retry button.
		jobsResp, err := runReq(http.MethodGet, "/admin/jobs", "alice", nil)
		if err != nil || jobsResp.StatusCode() != http.StatusOK {
			t.Fatalf("%s: GET /admin/jobs = (%v, %v)", dialect, jobsResp, err)
		}
		body := string(jobsResp.Body())
		if !strings.Contains(body, `hx-get="/admin/jobs"`) ||
			!strings.Contains(body, "mail.dead_letter") ||
			!strings.Contains(body, "permanent bounce") ||
			!strings.Contains(body, fmt.Sprintf("/admin/jobs/%d/retry", deadID)) {
			t.Fatalf("%s: GET /admin/jobs missing expected dead job markup:\n%s", dialect, body)
		}

		// Filtering by ?state=dead shows dead job and excludes completed job.
		deadResp, err := runReq(http.MethodGet, "/admin/jobs?state=dead", "alice", nil)
		if err != nil || deadResp.StatusCode() != http.StatusOK {
			t.Fatalf("%s: GET /admin/jobs?state=dead = (%v, %v)", dialect, deadResp, err)
		}
		deadBody := string(deadResp.Body())
		if !strings.Contains(deadBody, "mail.dead_letter") || strings.Contains(deadBody, "auth.verify") {
			t.Fatalf("%s: state filter mismatch:\n%s", dialect, deadBody)
		}

		// Retrying non-existent, completed, and pending jobs fails cleanly with 404/409.
		notFoundResp, err := runReq(http.MethodPost, "/admin/jobs/999999/retry", "alice", nil)
		if err != nil || notFoundResp.StatusCode() != http.StatusNotFound {
			t.Fatalf("%s: retry nonexistent = (%d, %v), want 404", dialect, notFoundResp.StatusCode(), err)
		}
		compResp, err := runReq(http.MethodPost, fmt.Sprintf("/admin/jobs/%d/retry", completedID), "alice", nil)
		if err != nil || compResp.StatusCode() != http.StatusConflict {
			t.Fatalf("%s: retry completed = (%d, %v), want 409", dialect, compResp.StatusCode(), err)
		}
		pendResp, err := runReq(http.MethodPost, fmt.Sprintf("/admin/jobs/%d/retry", pendingID), "alice", nil)
		if err != nil || pendResp.StatusCode() != http.StatusConflict {
			t.Fatalf("%s: retry pending = (%d, %v), want 409", dialect, pendResp.StatusCode(), err)
		}

		// Unique key conflict returns 409 Conflict instead of 500 (SQLite & PostgreSQL).
		if deadConflictID > 0 {
			confResp, err := runReq(http.MethodPost, fmt.Sprintf("/admin/jobs/%d/retry", deadConflictID), "alice", nil)
			if err != nil || confResp.StatusCode() != http.StatusConflict {
				t.Fatalf("%s: retry unique conflict = (%d, %v), want 409", dialect, confResp.StatusCode(), err)
			}
		}

		// Retrying dead job resets it to pending with attempt = 0 and records audit.
		retryResp, err := runReq(http.MethodPost, fmt.Sprintf("/admin/jobs/%d/retry", deadID), "alice", nil)
		if err != nil || retryResp.StatusCode() != http.StatusFound || retryResp.Header().Get("Location") != "/admin/jobs" {
			t.Fatalf("%s: retry dead job = (status=%d loc=%q err=%v)", dialect, retryResp.StatusCode(), retryResp.Header().Get("Location"), err)
		}
		if retryResp.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: retry response missing Cache-Control: no-store", dialect)
		}

		// Verify DB state directly.
		var (
			gotState   string
			gotAttempt int
			gotErr     sql.NullString
		)
		qi := conn.QuoteIdentifier
		rows, err := conn.Query(ctx, fmt.Sprintf("SELECT %s, %s, %s FROM %s WHERE %s = ?", qi("state"), qi("attempt"), qi("last_error"), qi(jobs.DefaultTable), qi("id")), deadID)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		if !rows.Next() || rows.Scan(&gotState, &gotAttempt, &gotErr) != nil {
			t.Fatalf("%s: failed scanning retried job row", dialect)
		}
		if gotState != "pending" || gotAttempt != 0 || gotErr.Valid {
			t.Fatalf("%s: retried job = (state=%q attempt=%d lastErr=%+v), want pending/0/NULL", dialect, gotState, gotAttempt, gotErr)
		}

		auditMu.Lock()
		gotAudits := append([]string(nil), audits...)
		auditMu.Unlock()
		wantAudit := fmt.Sprintf("admin.job_retried:alice:job:%d", deadID)
		if len(gotAudits) != 1 || gotAudits[0] != wantAudit {
			t.Fatalf("%s: audits = %+v, want [%q]", dialect, gotAudits, wantAudit)
		}
	})
}

func TestAdminImpersonationGuards(t *testing.T) {
	superAdmins := map[string]bool{"alice": true, "charlie": true}
	users := map[string]bool{"alice": true, "bob": true, "charlie": true}
	var currentUID string
	var impersonator string
	var audits []string

	plug := admin.New(admin.Config{
		Logger: slog.New(slog.DiscardHandler),
		CurrentUserIDFromRequest: func(_ *cakehttp.ServerRequest) (string, bool) {
			return currentUID, currentUID != ""
		},
		CurrentUserID: func(ctx context.Context) (string, bool) {
			v, _ := ctx.Value(ctxUserKey{}).(string)
			return v, v != ""
		},
		IsSuperAdmin: func(_ context.Context, uid string) (bool, error) {
			if !users[uid] {
				return false, admin.ErrUserNotFound
			}
			return superAdmins[uid], nil
		},
		Impersonate: func(_ *cakehttp.ServerRequest, targetUserID string) error {
			impersonator = currentUID
			currentUID = targetUserID
			return nil
		},
		StopImpersonating: func(_ *cakehttp.ServerRequest) error {
			currentUID = impersonator
			impersonator = ""
			return nil
		},
		ImpersonatorID: func(_ *cakehttp.ServerRequest) (string, bool) {
			return impersonator, impersonator != ""
		},
		Audit: func(_ context.Context, _, actorID, verb, object string, _ map[string]any) error {
			audits = append(audits, verb+":"+actorID+":"+object)
			return nil
		},
	})

	tmpl := newAdminTestTemplates(t, plug)
	factory := controller.NewFactory().SetTemplates(tmpl)
	plug.RegisterControllers(factory)
	routes := routing.NewRouteCollection()
	plug.Routes(routing.NewRouteBuilder(routes, "/", nil))
	h := &adminTestHarness{plug: plug, factory: factory, routes: routes, templates: tmpl}
	q := h.Middleware(cakehttp.NewMiddlewareQueue())

	post := func(target string, data map[string]any) (*cakehttp.Response, error) {
		hr := httptest.NewRequest(http.MethodPost, "http://example.test"+target, nil)
		req := cakehttp.NewServerRequest(hr).
			WithParsedBody(data).
			WithAttribute(cakehttp.CsrfAttribute, "test-csrf")
		return q.Run(req, h)
	}

	// Missing user_id -> 422.
	currentUID = "alice"
	if resp, err := post("/admin/impersonate", map[string]any{}); err != nil || resp.StatusCode() != http.StatusUnprocessableEntity {
		t.Fatalf("empty user_id = (%v, %v), want 422", resp, err)
	}

	// Self-impersonation -> 403.
	if resp, err := post("/admin/impersonate", map[string]any{"user_id": "alice"}); err != nil || resp.StatusCode() != http.StatusForbidden {
		t.Fatalf("self-impersonate = (%v, %v), want 403", resp, err)
	}

	// Non-existent user -> 404.
	if resp, err := post("/admin/impersonate", map[string]any{"user_id": "missing"}); err != nil || resp.StatusCode() != http.StatusNotFound {
		t.Fatalf("missing target = (%v, %v), want 404", resp, err)
	}

	// Impersonating another super-admin -> 403 Forbidden.
	if resp, err := post("/admin/impersonate", map[string]any{"user_id": "charlie"}); err != nil || resp.StatusCode() != http.StatusForbidden {
		t.Fatalf("impersonate super-admin = (%v, %v), want 403", resp, err)
	}

	// Impersonating regular user Bob -> 302 -> /dashboard + audit.
	resp, err := post("/admin/impersonate", map[string]any{"user_id": "bob"})
	if err != nil || resp.StatusCode() != http.StatusFound || resp.Header().Get("Location") != "/dashboard" {
		t.Fatalf("impersonate bob = (%v, %v)", resp, err)
	}
	if html.EscapeString(currentUID) != "bob" || impersonator != "alice" {
		t.Fatalf("unexpected impersonation state: uid=%q imp=%q", currentUID, impersonator)
	}

	// Stop impersonating -> 302 -> /admin + audit + Alice restored.
	stopResp, err := post("/admin/stop-impersonating", nil)
	if err != nil || stopResp.StatusCode() != http.StatusFound || stopResp.Header().Get("Location") != "/admin" {
		t.Fatalf("stop-impersonating = (%v, %v)", stopResp, err)
	}
	if currentUID != "alice" || impersonator != "" {
		t.Fatalf("expected Alice restored, got uid=%q imp=%q", currentUID, impersonator)
	}
	if len(audits) != 2 || audits[0] != "admin.impersonate_started:alice:user:bob" || audits[1] != "admin.impersonate_stopped:alice:user:bob" {
		t.Fatalf("unexpected impersonation audits: %+v", audits)
	}

	// All-paths middleware destroys real cakehttp.Session when impersonator loses super-admin status.
	routing.NewRouteBuilder(routes, "/", nil).Connect("/dashboard", map[string]string{"controller": "Dash", "action": "index"}, routing.RouteOptions{Methods: []string{"GET"}})
	store := cakehttp.NewMemorySessionHandler()
	if err := store.Write(context.Background(), "imp-real-sess", []byte(`{"Auth":"bob","AuthImpersonate":"alice","Config":{"identified":true}}`), cakehttp.SessionWrite{}); err != nil {
		t.Fatal(err)
	}
	sessCfg := cakehttp.SessionConfig{Handler: store}
	sess := cakehttp.NewSession(context.Background(), sessCfg, "imp-real-sess")
	if err := sess.Start(); err != nil {
		t.Fatal(err)
	}
	currentUID = "bob"
	impersonator = "alice"
	superAdmins["alice"] = false
	nonAdminReq := cakehttp.NewServerRequest(httptest.NewRequest(http.MethodGet, "http://example.test/dashboard", nil)).
		WithSession(sess)
	revResp, err := q.Run(nonAdminReq, cakehttp.HandlerFunc(func(_ *cakehttp.ServerRequest) (*cakehttp.Response, error) {
		t.Fatal("downstream handler must not execute for revoked impersonator")
		return nil, nil
	}))
	if err != nil || revResp.StatusCode() != http.StatusFound || revResp.Header().Get("Location") != "/auth/login" || revResp.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("revoked impersonator /dashboard = (%v, %v), want 302 /auth/login", revResp, err)
	}
	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
	if _, found, err := store.Read(context.Background(), "imp-real-sess"); err != nil || found {
		t.Fatalf("expected session deleted from store after revoked impersonation check, found=%v err=%v", found, err)
	}
}

func TestImpersonationBlocksWorkspaceWritesAndPropagatesImpersonatorID(t *testing.T) {
	superAdmins := map[string]bool{"alice": true, "bob": false}
	plug := admin.New(admin.Config{
		Logger: slog.New(slog.DiscardHandler),
		CurrentUserIDFromRequest: func(*cakehttp.ServerRequest) (string, bool) {
			return "bob", true
		},
		ImpersonatorID: func(*cakehttp.ServerRequest) (string, bool) {
			return "alice", true
		},
		IsSuperAdmin: func(_ context.Context, uid string) (bool, error) {
			return superAdmins[uid], nil
		},
	})
	mw := plug.PrefixMiddleware()
	q := cakehttp.NewMiddlewareQueue().Add(mw)

	// Safe methods on /w/* and /dashboard pass and attach impersonator ID.
	for _, target := range []string{"/dashboard", "/w/acme", "/w/acme/billing", "/auth/logout"} {
		method := http.MethodGet
		if target == "/auth/logout" {
			method = http.MethodPost
		}
		req := cakehttp.NewServerRequest(httptest.NewRequest(method, "http://example.test"+target, nil))
		called := false
		resp, err := q.Run(req, cakehttp.HandlerFunc(func(r *cakehttp.ServerRequest) (*cakehttp.Response, error) {
			called = true
			impID, ok := admin.ImpersonatorIDFromRequest(r)
			if !ok || impID != "alice" {
				return nil, fmt.Errorf("missing impersonator on request: (%q, %v)", impID, ok)
			}
			return cakehttp.NewResponse().SetStatus(http.StatusOK).SetBody("ok"), nil
		}))
		if err != nil || !called || resp == nil || resp.StatusCode() != http.StatusOK {
			t.Fatalf("%s %s while impersonating failed: err=%v called=%v resp=%v", method, target, err, called, resp)
		}
	}

	// Unsafe methods on /w/* (including path bypass encodings), /workspaces, and /invites/accept
	// must fail closed with 403 and never reach the downstream handler.
	blocked := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/w/acme/invites"},
		{http.MethodPost, "/w/acme/billing/checkout"},
		{http.MethodPost, "/w/acme/settings"},
		{http.MethodPut, "/w/acme/settings"},
		{http.MethodPatch, "/w/acme/settings"},
		{http.MethodDelete, "/w/acme/members/1"},
		{http.MethodPost, "//w/acme/invites"},
		{http.MethodPost, "/%77/acme/invites"},
		{http.MethodPost, "/workspaces"},
		{http.MethodPost, "/invites/accept"},
	}
	for _, tc := range blocked {
		req := cakehttp.NewServerRequest(httptest.NewRequest(tc.method, "http://example.test"+tc.path, nil))
		resp, err := q.Run(req, cakehttp.HandlerFunc(func(*cakehttp.ServerRequest) (*cakehttp.Response, error) {
			t.Fatalf("%s %s must NOT reach downstream handler during impersonation", tc.method, tc.path)
			return nil, nil
		}))
		if resp != nil || cakehttp.ErrorStatus(err) != http.StatusForbidden || !errors.Is(err, admin.ErrForbidden) {
			t.Fatalf("%s %s = (resp=%v err=%v), want 403 ErrForbidden", tc.method, tc.path, resp, err)
		}
		var he *cakehttp.HTTPError
		if !errors.As(err, &he) || he.Headers.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s 403 missing Cache-Control: no-store (%v)", tc.method, tc.path, err)
		}
	}
}

package auth_test

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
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
	"github.com/gocake-dev/gocake/database"
	"github.com/gocake-dev/gocake/datasource"
	"github.com/gocake-dev/gocake/jobs"
	"github.com/gocake-dev/gocake/mailer"
	"github.com/gocake-dev/gocake/migrations"
	"github.com/gocake-dev/gocake/routing"
	"github.com/gocake-dev/gocake/utility"
	"github.com/gocake-dev/gocake/view"

	"github.com/gocake-dev/gocake-saas/plugins/auth"
	"github.com/gocake-dev/gocake-saas/testutil"
)

var csrfHiddenRe = regexp.MustCompile(`name="_csrfToken"\s+value="([^"]+)"`)

func migrateTestDB(t *testing.T, ctx context.Context, conn *database.Connection, src *migrations.Source) {
	t.Helper()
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

func setupStandaloneAuthEnv(t *testing.T, dsn string, mem *mailer.MemoryTransport, audit auth.AuditFunc) (*auth.Plugin, *database.Connection, *jobs.Registry, *httptest.Server) {
	t.Helper()
	utility.SetSalt("test-salt-at-least-32-characters-long-for-hmac-auth")
	t.Cleanup(func() {
		_ = routing.SetFullBaseURL("")
	})

	defaultConn := configureDefaultConn(t, dsn)

	ctx := context.Background()
	src := migrations.NewSource()
	jobs.RegisterMigrations(src)
	auth.RegisterMigrations(src)
	migrateTestDB(t, ctx, defaultConn, src)

	appFS := fstest.MapFS{
		"layout/default.html": &fstest.MapFile{Data: []byte(`<!DOCTYPE html><html><body>{{(flash).Render "flash"}}{{fetch "content"}}</body></html>`)},
		"layout/error.html":   &fstest.MapFile{Data: []byte(`<!DOCTYPE html><html><body>{{fetch "content"}}</body></html>`)},
		"element/flash/default.html": &fstest.MapFile{
			Data: []byte(`<div class="flash flash-info">{{.message}}</div>`),
		},
		"element/flash/success.html": &fstest.MapFile{
			Data: []byte(`<div class="flash flash-success">{{.message}}</div>`),
		},
		"element/flash/error.html": &fstest.MapFile{
			Data: []byte(`<div class="flash flash-error">{{.message}}</div>`),
		},
		"element/flash/warning.html": &fstest.MapFile{
			Data: []byte(`<div class="flash flash-warning">{{.message}}</div>`),
		},
		"element/flash/info.html": &fstest.MapFile{
			Data: []byte(`<div class="flash flash-info">{{.message}}</div>`),
		},
	}

	plug := auth.New(auth.Config{
		Logger:    slog.New(slog.DiscardHandler),
		Transport: mem,
		Audit:     audit,
		BaseURL:   "https://auth.example.test",
	})

	tmpl := view.NewTemplates(appFS, false)
	name, plugFS := plug.Templates()
	tmpl.AddPluginTemplates(name, plugFS)
	tmpl.AddHelper("identity", func(v *view.View) any {
		return authentication.NewIdentityHelper(v, authentication.IdentityHelperConfig{})
	})

	factories := controller.NewFactory().SetTemplates(tmpl)
	plug.RegisterControllers(factories)

	routes := routing.NewRouteCollection()
	plug.Routes(routing.NewRouteBuilder(routes, "/", nil))

	reg := jobs.NewRegistry()
	queue := jobs.NewQueue(defaultConn)
	if err := plug.RegisterJobs(queue, reg, nil); err != nil {
		t.Fatalf("RegisterJobs: %v", err)
	}

	testApp := &standaloneAuthApp{
		base:   cakehttp.NewBaseApplication("", nil, factories),
		routes: routes,
		tmpl:   tmpl,
		plug:   plug,
	}
	srvCfg := cakehttp.ServerConfig{
		Session: cakehttp.SessionConfig{
			Handler: plug.SessionHandler(),
		},
	}
	srv := httptest.NewServer(cakehttp.NewServer(testApp, srvCfg, slog.New(slog.DiscardHandler)))
	t.Cleanup(srv.Close)

	return plug, defaultConn, reg, srv
}

type standaloneAuthApp struct {
	base   *cakehttp.BaseApplication
	routes *routing.RouteCollection
	tmpl   *view.Templates
	plug   *auth.Plugin
}

func (a *standaloneAuthApp) Middleware(q *cakehttp.MiddlewareQueue) *cakehttp.MiddlewareQueue {
	csrf := cakehttp.NewCsrfProtectionMiddleware(cakehttp.CsrfConfig{HTTPOnly: true})
	q.Add(
		cakeerror.NewMiddleware(cakeerror.Config{Templates: a.tmpl, Logger: slog.New(slog.DiscardHandler)}),
		cakehttp.NewBodyParserMiddleware(cakehttp.BodyParserConfig{}),
		csrf,
		routing.NewRoutingMiddleware(a.routes),
	)
	return a.plug.Middleware(q)
}

func (a *standaloneAuthApp) Handle(req *cakehttp.ServerRequest) (*cakehttp.Response, error) {
	return a.base.Handle(req)
}

func newNoRedirectClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func TestUserSessionHandler3DB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		conn := testutil.OpenDB(t, dsn)
		src := auth.RegisterMigrations(migrations.NewSource())
		migrateTestDB(t, ctx, conn, src)

		now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
		var mu sync.Mutex
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}
		advance := func(d time.Duration) {
			mu.Lock()
			defer mu.Unlock()
			now = now.Add(d)
		}

		h := auth.NewUserSessionHandlerWithConn(conn,
			auth.WithSessionTimeout(10*time.Minute),
			auth.WithSessionClock(clock),
		)

		// Empty ID rejected.
		if err := h.Write(ctx, "", []byte("{}"), cakehttp.SessionWrite{}); !errors.Is(err, cakehttp.ErrEmptySessionID) {
			t.Fatalf("%s: empty session id err = %v, want ErrEmptySessionID", dialect, err)
		}

		// Write two sessions for alice, one for bob, and one anonymous session.
		alicePayload, _ := json.Marshal(map[string]any{"Auth": "alice-id", "Config": map[string]any{"identified": true}})
		bobPayload, _ := json.Marshal(map[string]any{"Auth": "bob-id", "Config": map[string]any{"identified": true}})
		anonPayload, _ := json.Marshal(map[string]any{"Flash": map[string]any{"flash": []any{}}})

		for _, tc := range []struct {
			id      string
			payload []byte
		}{
			{"sess-alice-1", alicePayload},
			{"sess-alice-2", alicePayload},
			{"sess-bob-1", bobPayload},
			{"sess-anon-1", anonPayload},
		} {
			if err := h.Write(ctx, tc.id, tc.payload, cakehttp.SessionWrite{}); err != nil {
				t.Fatalf("%s: Write %s: %v", dialect, tc.id, err)
			}
		}

		// Writing identical payload again with Loaded=false (tests MySQL RowsAffected == 0 case).
		if err := h.Write(ctx, "sess-alice-1", alicePayload, cakehttp.SessionWrite{}); err != nil {
			t.Fatalf("%s: Write duplicate identical payload: %v", dialect, err)
		}

		// Verify user_id column was extracted and stored.
		var aliceCount int
		rows, err := conn.Query(ctx, "SELECT COUNT(*) FROM user_sessions WHERE user_id = ?", "alice-id")
		if err != nil {
			t.Fatalf("%s: count alice sessions: %v", dialect, err)
		}
		if rows.Next() {
			if err := rows.Scan(&aliceCount); err != nil {
				_ = rows.Close()
				t.Fatal(err)
			}
		}
		_ = rows.Close()
		if aliceCount != 2 {
			t.Fatalf("%s: alice session count = %d, want 2", dialect, aliceCount)
		}

		// InvalidateUserSessions removes both alice sessions without affecting bob or anon.
		if err := h.InvalidateUserSessions(ctx, "alice-id"); err != nil {
			t.Fatalf("%s: InvalidateUserSessions: %v", dialect, err)
		}
		for _, id := range []string{"sess-alice-1", "sess-alice-2"} {
			if _, found, err := h.Read(ctx, id); err != nil || found {
				t.Fatalf("%s: expected invalidated %s to be absent, got found=%v err=%v", dialect, id, found, err)
			}
		}
		// A concurrent in-flight request with Loaded=true MUST NOT resurrect an invalidated session.
		if err := h.Write(ctx, "sess-alice-1", alicePayload, cakehttp.SessionWrite{Loaded: true, Identified: true}); err != nil {
			t.Fatalf("%s: Write Loaded=true after invalidation: %v", dialect, err)
		}
		if _, found, err := h.Read(ctx, "sess-alice-1"); err != nil || found {
			t.Fatalf("%s: Loaded=true write resurrected invalidated session!", dialect)
		}

		if got, found, err := h.Read(ctx, "sess-bob-1"); err != nil || !found || string(got) != string(bobPayload) {
			t.Fatalf("%s: bob session affected: found=%v err=%v", dialect, found, err)
		}
		if _, found, err := h.Read(ctx, "sess-anon-1"); err != nil || !found {
			t.Fatalf("%s: anon session affected: found=%v err=%v", dialect, found, err)
		}

		// Expiry and GC.
		advance(11 * time.Minute)
		if _, found, err := h.Read(ctx, "sess-bob-1"); err != nil || found {
			t.Fatalf("%s: expired session still readable: found=%v err=%v", dialect, found, err)
		}
		deleted, err := h.GC(ctx, 10*time.Minute)
		if err != nil || deleted != 2 {
			t.Fatalf("%s: GC = (%d, %v), want (2, nil)", dialect, deleted, err)
		}
	})
}

func TestUserStoreAndPorts3DB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		conn := configureDefaultConn(t, dsn)
		src := auth.RegisterMigrations(migrations.NewSource())
		migrateTestDB(t, ctx, conn, src)

		var events []string
		plug := auth.New(auth.Config{
			Audit: func(_ context.Context, _, actorID, verb, object string, _ map[string]any) error {
				events = append(events, verb+":"+actorID+":"+object)
				return nil
			},
		})
		store := plug.UserStore()

		// Direct ORM NewEntity mass-assignment protection via User.Accessible().
		guarded, err := plug.Users().NewEntity(ctx, map[string]any{
			"email":             "Mass@Example.com",
			"name":              "Guarded User",
			"is_super_admin":    true,
			"email_verified_at": "2026-01-01T00:00:00Z",
			"id":                "attacker-id",
			"password_hash":     "attacker-hash",
		})
		if err != nil {
			t.Fatalf("%s: NewEntity: %v", dialect, err)
		}
		if guarded.IsSuperAdmin || guarded.EmailVerifiedAt != nil || guarded.ID != "" || guarded.PasswordHash != "" {
			t.Fatalf("%s: mass assignment leaked onto User: %+v", dialect, guarded)
		}

		// Register normalizes email and ignores privileged attributes.
		user, fieldErrs, err := store.Register(ctx, map[string]any{
			"email":          "  Alice@Example.COM ",
			"name":           "Alice",
			"password":       "correct-horse-battery",
			"is_super_admin": "true",
		})
		if err != nil || len(fieldErrs) > 0 {
			t.Fatalf("%s: Register failed: user=%+v fieldErrs=%v err=%v", dialect, user, fieldErrs, err)
		}
		if user.Email != "alice@example.com" || user.IsSuperAdmin || user.IsVerified() {
			t.Fatalf("%s: unexpected registered user: %+v", dialect, user)
		}

		// Duplicate registration (different casing) fails cleanly.
		if _, dupErrs, dupErr := store.Register(ctx, map[string]any{
			"email":    "ALICE@example.com",
			"name":     "Alice 2",
			"password": "another-strong-password",
		}); !errors.Is(dupErr, auth.ErrEmailTaken) || dupErrs["email"] == "" {
			t.Fatalf("%s: duplicate email err=%v fieldErrs=%v", dialect, dupErr, dupErrs)
		}

		// ports.UserLookup methods.
		gotEmail, err := plug.EmailByID(ctx, user.ID)
		if err != nil || gotEmail != "alice@example.com" {
			t.Fatalf("%s: EmailByID = (%q, %v), want alice@example.com", dialect, gotEmail, err)
		}
		if _, err := plug.EmailByID(ctx, "missing-user-id"); !errors.Is(err, auth.ErrUserNotFound) {
			t.Fatalf("%s: EmailByID missing = %v, want ErrUserNotFound", dialect, err)
		}
		if _, err := plug.IDByVerifiedEmail(ctx, "ALICE@example.com"); !errors.Is(err, auth.ErrEmailNotVerified) {
			t.Fatalf("%s: IDByVerifiedEmail unverified = %v, want ErrEmailNotVerified", dialect, err)
		}
		if isAdmin, err := plug.IsSuperAdmin(ctx, user.ID); err != nil || isAdmin {
			t.Fatalf("%s: IsSuperAdmin = (%v, %v), want (false, nil)", dialect, isAdmin, err)
		}

		if err := store.MarkEmailVerified(ctx, user.ID); err != nil {
			t.Fatalf("%s: MarkEmailVerified: %v", dialect, err)
		}
		gotID, err := plug.IDByVerifiedEmail(ctx, "  ALICE@Example.COM ")
		if err != nil || gotID != user.ID {
			t.Fatalf("%s: IDByVerifiedEmail verified = (%q, %v), want %q", dialect, gotID, err, user.ID)
		}

		// CurrentUserID / WithUserID / CurrentUserIDFromRequest.
		if _, ok := auth.CurrentUserID(context.Background()); ok {
			t.Fatal("expected empty context to have no user ID")
		}
		uidCtx := auth.WithUserID(context.Background(), user.ID)
		if got, ok := auth.CurrentUserID(uidCtx); !ok || got != user.ID {
			t.Fatalf("CurrentUserID = (%q, %v), want %q", got, ok, user.ID)
		}
		req := cakehttp.NewServerRequest(httptest.NewRequest(http.MethodGet, "/", nil)).
			WithAttribute("identity", authentication.NewIdentity(user, authentication.IdentityConfig{}))
		if got, ok := auth.CurrentUserIDFromRequest(req); !ok || got != user.ID {
			t.Fatalf("CurrentUserIDFromRequest = (%q, %v), want %q", got, ok, user.ID)
		}

		// RequireAuth middleware rejects unauthenticated and passes authenticated.
		reqUnauth := cakehttp.NewServerRequest(httptest.NewRequest(http.MethodGet, "/private", nil))
		if _, err := plug.RequireAuth().Process(reqUnauth, cakehttp.HandlerFunc(func(*cakehttp.ServerRequest) (*cakehttp.Response, error) {
			return cakehttp.NewResponse().SetBody("ok"), nil
		})); !errors.Is(err, authentication.ErrUnauthenticated) {
			t.Fatalf("RequireAuth unauthenticated err = %v, want ErrUnauthenticated", err)
		}
		if resp, err := plug.RequireAuth().Process(req, cakehttp.HandlerFunc(func(*cakehttp.ServerRequest) (*cakehttp.Response, error) {
			return cakehttp.NewResponse().SetBody("ok"), nil
		})); err != nil || resp == nil || resp.StatusCode() != http.StatusOK {
			t.Fatalf("RequireAuth authenticated resp=%v err=%v", resp, err)
		}
		_ = events
	})
}

func TestAuthHTTPFlows3DB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		mem := mailer.NewMemoryTransport()
		var auditMu sync.Mutex
		var auditVerbs []string
		auditFn := func(_ context.Context, _, _, verb, _ string, _ map[string]any) error {
			auditMu.Lock()
			auditVerbs = append(auditVerbs, verb)
			auditMu.Unlock()
			return nil
		}

		plug, conn, reg, srv := setupStandaloneAuthEnv(t, dsn, mem, auditFn)

		browserA := newNoRedirectClient(t)
		browserB := newNoRedirectClient(t)
		browserC := newNoRedirectClient(t)

		// 1. Unauthenticated GET /dashboard redirects to /auth/login?redirect=/dashboard.
		dashUnauth, _ := doRequest(t, browserA, http.MethodGet, srv.URL+"/dashboard", nil, "")
		if dashUnauth.StatusCode != http.StatusFound || dashUnauth.Header.Get("Location") != "/auth/login?redirect=%2Fdashboard" {
			t.Fatalf("%s: unauth /dashboard = %d Location=%q", dialect, dashUnauth.StatusCode, dashUnauth.Header.Get("Location"))
		}

		// 2. Register rejects short password (<10 chars) and accepts valid input with mass-assignment blocked.
		csrf := fetchCSRF(t, browserA, srv.URL+"/auth/register")
		shortReg, shortBody := doPostForm(t, browserA, srv.URL+"/auth/register", url.Values{
			"_csrfToken": {csrf},
			"name":       {"Alice"},
			"email":      {"alice@example.com"},
			"password":   {"short"},
		})
		if shortReg.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(shortBody, "at least 10 characters") {
			t.Fatalf("%s: short register password = %d body=%s", dialect, shortReg.StatusCode, shortBody)
		}

		regResp, regBody := doPostForm(t, browserA, srv.URL+"/auth/register", url.Values{
			"_csrfToken":        {csrf},
			"name":              {"Alice"},
			"email":             {"  Alice@Example.COM "},
			"password":          {"initial-pass-123"},
			"is_super_admin":    {"true"},
			"email_verified_at": {"2020-01-01T00:00:00Z"},
		})
		if regResp.StatusCode != http.StatusFound || regResp.Header.Get("Location") != "/auth/login" {
			t.Fatalf("%s: POST /auth/register = %d Location=%q body=%s", dialect, regResp.StatusCode, regResp.Header.Get("Location"), regBody)
		}

		alice, err := plug.UserStore().FindByEmail(ctx, "alice@example.com")
		if err != nil || alice == nil {
			t.Fatalf("%s: FindByEmail alice = (%+v, %v)", dialect, alice, err)
		}
		if alice.IsSuperAdmin || alice.EmailVerifiedAt != nil {
			t.Fatalf("%s: mass-assignment protection failed: %+v", dialect, alice)
		}

		// Verification email is queued in jobs and sent once jobs.RunAllPending executes.
		mem.AssertNotSent(t)
		processed, err := jobs.RunAllPending(ctx, conn, reg)
		if err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending verify = (%d, %v), want (1, nil)", dialect, processed, err)
		}
		mem.AssertCount(t, 1)
		mem.AssertSentTo(t, "alice@example.com")
		verifyTok := extractQueryToken(t, mem.Last().GetBodyText(), "https://auth.example.test/auth/verify?token=")

		// 3. Confirm email verification link sets email_verified_at.
		verifyResp, _ := doRequest(t, browserA, http.MethodGet, srv.URL+"/auth/verify?token="+url.QueryEscape(verifyTok), nil, "")
		if verifyResp.StatusCode != http.StatusFound || verifyResp.Header.Get("Location") != "/auth/login" {
			t.Fatalf("%s: GET /auth/verify = %d Location=%q", dialect, verifyResp.StatusCode, verifyResp.Header.Get("Location"))
		}
		aliceVerified, err := plug.UserStore().FindByID(ctx, alice.ID)
		if err != nil || !aliceVerified.IsVerified() {
			t.Fatalf("%s: expected email_verified_at set, got %+v err=%v", dialect, aliceVerified, err)
		}
		// Replay verification link fails.
		replayResp, _ := doRequest(t, browserA, http.MethodGet, srv.URL+"/auth/verify?token="+url.QueryEscape(verifyTok), nil, "")
		if replayResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: replay /auth/verify = %d, want 400", dialect, replayResp.StatusCode)
		}

		// 4. Login wrong password fails -> right password regenerates session ID & blocks open redirects.
		loginCSRF := fetchCSRF(t, browserA, srv.URL+"/auth/login")
		badLogin, _ := doPostForm(t, browserA, srv.URL+"/auth/login", url.Values{
			"_csrfToken": {loginCSRF},
			"email":      {"alice@example.com"},
			"password":   {"wrong-password-123"},
		})
		if badLogin.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: wrong password login = %d, want 401", dialect, badLogin.StatusCode)
		}
		preLoginSessID := sessionCookieValue(t, browserA, srv.URL)

		for _, offSite := range []string{"https://evil.example/steal", "//evil.example/steal", `/\evil.example/steal`} {
			evilClient := newNoRedirectClient(t)
			evilCSRF := fetchCSRF(t, evilClient, srv.URL+"/auth/login?redirect="+url.QueryEscape(offSite))
			evilLogin, _ := doPostForm(t, evilClient, srv.URL+"/auth/login?redirect="+url.QueryEscape(offSite), url.Values{
				"_csrfToken": {evilCSRF},
				"email":      {"alice@example.com"},
				"password":   {"initial-pass-123"},
			})
			if evilLogin.StatusCode != http.StatusFound || evilLogin.Header.Get("Location") != "/dashboard" {
				t.Fatalf("%s: open redirect %q not blocked! status=%d Location=%q", dialect, offSite, evilLogin.StatusCode, evilLogin.Header.Get("Location"))
			}
		}

		localLogin, _ := doPostForm(t, browserA, srv.URL+"/auth/login?redirect="+url.QueryEscape("/dashboard?tab=security"), url.Values{
			"_csrfToken": {loginCSRF},
			"email":      {"  ALICE@Example.COM "},
			"password":   {"initial-pass-123"},
		})
		if localLogin.StatusCode != http.StatusFound {
			t.Fatalf("%s: valid login = %d, want 302", dialect, localLogin.StatusCode)
		}
		if loc := localLogin.Header.Get("Location"); loc != "/dashboard?tab=security" {
			t.Fatalf("%s: expected local redirect /dashboard?tab=security, got %q", dialect, loc)
		}
		postLoginSessID := sessionCookieValue(t, browserA, srv.URL)
		if postLoginSessID == "" || postLoginSessID == preLoginSessID {
			t.Fatalf("%s: expected session ID regeneration on login: pre=%q post=%q", dialect, preLoginSessID, postLoginSessID)
		}

		dashResp, dashBody := doRequest(t, browserA, http.MethodGet, srv.URL+"/dashboard", nil, "")
		if dashResp.StatusCode != http.StatusOK || !strings.Contains(dashBody, "alice@example.com") || !strings.Contains(dashBody, "Verified") {
			t.Fatalf("%s: GET /dashboard = %d body=%s", dialect, dashResp.StatusCode, dashBody)
		}

		// 5. GET /auth/logout rejected (404/405); POST without CSRF rejected (403); POST with CSRF logs out.
		getLogout, _ := doRequest(t, browserA, http.MethodGet, srv.URL+"/auth/logout", nil, "")
		if getLogout.StatusCode != http.StatusNotFound && getLogout.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s: GET /auth/logout = %d, want 404 or 405", dialect, getLogout.StatusCode)
		}
		noCSRFLogout, _ := doPostForm(t, browserA, srv.URL+"/auth/logout", url.Values{})
		if noCSRFLogout.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: POST /auth/logout without CSRF = %d, want 403", dialect, noCSRFLogout.StatusCode)
		}
		dashCSRF := extractCSRF(t, dashBody)
		okLogout, _ := doPostForm(t, browserA, srv.URL+"/auth/logout", url.Values{"_csrfToken": {dashCSRF}})
		if okLogout.StatusCode != http.StatusFound || okLogout.Header.Get("Location") != "/auth/login" {
			t.Fatalf("%s: POST /auth/logout = %d Location=%q", dialect, okLogout.StatusCode, okLogout.Header.Get("Location"))
		}
		afterLogout, _ := doRequest(t, browserA, http.MethodGet, srv.URL+"/dashboard", nil, "")
		if afterLogout.StatusCode != http.StatusFound || !strings.HasPrefix(afterLogout.Header.Get("Location"), "/auth/login") {
			t.Fatalf("%s: /dashboard after logout = %d Location=%q", dialect, afterLogout.StatusCode, afterLogout.Header.Get("Location"))
		}

		// 6. Multi-browser password reset invalidation: log in Browser A and Browser B as Alice, and Browser C as Bob.
		loginAs(t, browserA, srv.URL, "alice@example.com", "initial-pass-123")
		loginAs(t, browserB, srv.URL, "alice@example.com", "initial-pass-123")

		_, _, bobErr := plug.UserStore().Register(ctx, map[string]any{
			"email":    "bob@example.com",
			"name":     "Bob",
			"password": "bob-secret-password",
		})
		if bobErr != nil {
			t.Fatalf("%s: register bob: %v", dialect, bobErr)
		}
		loginAs(t, browserC, srv.URL, "bob@example.com", "bob-secret-password")

		// Confirm all 3 browsers can access /dashboard, and Bob sees Unverified -> Resend -> POST /auth/verify -> Verified.
		for name, cl := range map[string]*http.Client{"A": browserA, "B": browserB} {
			r, _ := doRequest(t, cl, http.MethodGet, srv.URL+"/dashboard", nil, "")
			if r.StatusCode != http.StatusOK {
				t.Fatalf("%s: browser %s pre-reset /dashboard = %d", dialect, name, r.StatusCode)
			}
		}
		mem.Reset()
		bobPreResp, bobPreBody := doRequest(t, browserC, http.MethodGet, srv.URL+"/dashboard", nil, "")
		if bobPreResp.StatusCode != http.StatusOK || !strings.Contains(bobPreBody, "Unverified") {
			t.Fatalf("%s: Bob pre-verify /dashboard = %d body=%s", dialect, bobPreResp.StatusCode, bobPreBody)
		}
		bobDashCSRF := extractCSRF(t, bobPreBody)
		resendResp, _ := doPostForm(t, browserC, srv.URL+"/auth/resend-verification", url.Values{"_csrfToken": {bobDashCSRF}})
		if resendResp.StatusCode != http.StatusFound || resendResp.Header.Get("Location") != "/dashboard" {
			t.Fatalf("%s: POST /auth/resend-verification = %d Location=%q", dialect, resendResp.StatusCode, resendResp.Header.Get("Location"))
		}
		if processed, err = jobs.RunAllPending(ctx, conn, reg); err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending resend verify = (%d, %v)", dialect, processed, err)
		}
		mem.AssertSentTo(t, "bob@example.com")
		bobVerifyTok := extractQueryToken(t, mem.Last().GetBodyText(), "https://auth.example.test/auth/verify?token=")
		verifyFormCSRF := fetchCSRF(t, browserC, srv.URL+"/auth/verify")
		emptyVerify, _ := doPostForm(t, browserC, srv.URL+"/auth/verify", url.Values{"_csrfToken": {verifyFormCSRF}})
		if emptyVerify.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("%s: empty POST /auth/verify = %d, want 422", dialect, emptyVerify.StatusCode)
		}
		bobVerifyResp, _ := doPostForm(t, browserC, srv.URL+"/auth/verify", url.Values{
			"_csrfToken": {verifyFormCSRF},
			"token":      {bobVerifyTok},
		})
		if bobVerifyResp.StatusCode != http.StatusFound || bobVerifyResp.Header.Get("Location") != "/dashboard" {
			t.Fatalf("%s: authenticated POST /auth/verify = %d Location=%q", dialect, bobVerifyResp.StatusCode, bobVerifyResp.Header.Get("Location"))
		}
		bobVerifiedDash, bobVerifiedBody := doRequest(t, browserC, http.MethodGet, srv.URL+"/dashboard", nil, "")
		if bobVerifiedDash.StatusCode != http.StatusOK || !strings.Contains(bobVerifiedBody, "Verified") {
			t.Fatalf("%s: Bob post-verify /dashboard = %d body=%s", dialect, bobVerifiedDash.StatusCode, bobVerifiedBody)
		}

		// Request reset for both existing and non-existing email -> uniform response.
		mem.Reset()
		anonResetClient := newNoRedirectClient(t)
		forgotCSRF := fetchCSRF(t, anonResetClient, srv.URL+"/auth/forgot-password")
		rExist, _ := doPostForm(t, anonResetClient, srv.URL+"/auth/forgot-password", url.Values{
			"_csrfToken": {forgotCSRF},
			"email":      {"alice@example.com"},
		})
		rMissing, _ := doPostForm(t, anonResetClient, srv.URL+"/auth/forgot-password", url.Values{
			"_csrfToken": {forgotCSRF},
			"email":      {"nobody@example.com"},
		})
		if rExist.StatusCode != http.StatusFound || rMissing.StatusCode != http.StatusFound ||
			rExist.Header.Get("Location") != rMissing.Header.Get("Location") {
			t.Fatalf("%s: non-uniform forgot-password response: exist=(%d,%q) missing=(%d,%q)",
				dialect, rExist.StatusCode, rExist.Header.Get("Location"), rMissing.StatusCode, rMissing.Header.Get("Location"))
		}

		processed, err = jobs.RunAllPending(ctx, conn, reg)
		if err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending reset = (%d, %v), want (1, nil)", dialect, processed, err)
		}
		mem.AssertCount(t, 1)
		mem.AssertSentTo(t, "alice@example.com")
		resetTok := extractQueryToken(t, mem.Last().GetBodyText(), "https://auth.example.test/auth/reset-password?token=")

		// Short password and invalid token rejected cleanly without consuming valid token.
		resetPageCSRF := fetchCSRF(t, anonResetClient, srv.URL+"/auth/reset-password?token="+url.QueryEscape(resetTok))
		badResetTok, _ := doPostForm(t, anonResetClient, srv.URL+"/auth/reset-password", url.Values{
			"_csrfToken": {resetPageCSRF},
			"token":      {"not-a-valid-reset-token"},
			"password":   {"brand-new-secret-999"},
		})
		if badResetTok.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: invalid reset token = %d, want 400", dialect, badResetTok.StatusCode)
		}
		shortResp, _ := doPostForm(t, anonResetClient, srv.URL+"/auth/reset-password", url.Values{
			"_csrfToken": {resetPageCSRF},
			"token":      {resetTok},
			"password":   {"short"},
		})
		if shortResp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("%s: short reset password = %d, want 422", dialect, shortResp.StatusCode)
		}

		// Complete password reset.
		resetOK, _ := doPostForm(t, anonResetClient, srv.URL+"/auth/reset-password", url.Values{
			"_csrfToken": {resetPageCSRF},
			"token":      {resetTok},
			"password":   {"brand-new-secret-999"},
		})
		if resetOK.StatusCode != http.StatusFound || resetOK.Header.Get("Location") != "/auth/login" {
			t.Fatalf("%s: complete password reset = %d Location=%q", dialect, resetOK.StatusCode, resetOK.Header.Get("Location"))
		}

		// BOTH Browser A and Browser B sessions for Alice MUST be invalidated immediately; Browser C (Bob) stays logged in!
		for name, cl := range map[string]*http.Client{"A": browserA, "B": browserB} {
			r, _ := doRequest(t, cl, http.MethodGet, srv.URL+"/dashboard", nil, "")
			if r.StatusCode != http.StatusFound || !strings.HasPrefix(r.Header.Get("Location"), "/auth/login") {
				t.Fatalf("%s: browser %s survived password reset! status=%d Location=%q", dialect, name, r.StatusCode, r.Header.Get("Location"))
			}
		}
		bobDash, bobBody := doRequest(t, browserC, http.MethodGet, srv.URL+"/dashboard", nil, "")
		if bobDash.StatusCode != http.StatusOK || !strings.Contains(bobBody, "bob@example.com") {
			t.Fatalf("%s: Bob session should remain active, got %d", dialect, bobDash.StatusCode)
		}

		// Old password rejected, new password succeeds.
		reloginCSRF := fetchCSRF(t, browserA, srv.URL+"/auth/login")
		oldPWResp, _ := doPostForm(t, browserA, srv.URL+"/auth/login", url.Values{
			"_csrfToken": {reloginCSRF},
			"email":      {"alice@example.com"},
			"password":   {"initial-pass-123"},
		})
		if oldPWResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: old password still accepted: %d", dialect, oldPWResp.StatusCode)
		}
		loginAs(t, browserA, srv.URL, "alice@example.com", "brand-new-secret-999")

		// Audit events recorded without panics.
		auditMu.Lock()
		gotAudit := len(auditVerbs)
		auditMu.Unlock()
		if gotAudit == 0 {
			t.Fatalf("%s: expected non-zero audit events", dialect)
		}
	})
}

func sessionCookieValue(t *testing.T, client *http.Client, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range client.Jar.Cookies(u) {
		if c.Name == cakehttp.DefaultSessionCookie {
			return c.Value
		}
	}
	return ""
}

func loginAs(t *testing.T, client *http.Client, baseURL, email, password string) {
	t.Helper()
	csrf := fetchCSRF(t, client, baseURL+"/auth/login")
	resp, body := doPostForm(t, client, baseURL+"/auth/login", url.Values{
		"_csrfToken": {csrf},
		"email":      {email},
		"password":   {password},
	})
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("loginAs(%s) status=%d body=%s", email, resp.StatusCode, body)
	}
}

func fetchCSRF(t *testing.T, client *http.Client, targetURL string) string {
	t.Helper()
	resp, body := doRequest(t, client, http.MethodGet, targetURL, nil, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s status=%d body=%s", targetURL, resp.StatusCode, body)
	}
	return extractCSRF(t, body)
}

func extractCSRF(t *testing.T, body string) string {
	t.Helper()
	m := csrfHiddenRe.FindStringSubmatch(body)
	if len(m) != 2 || m[1] == "" {
		t.Fatalf("missing _csrfToken hidden input in HTML:\n%s", body)
	}
	return html.UnescapeString(m[1])
}

func extractQueryToken(t *testing.T, body, prefix string) string {
	t.Helper()
	idx := strings.Index(body, prefix)
	if idx < 0 {
		t.Fatalf("email body %q missing prefix %q", body, prefix)
	}
	rawURL := strings.Fields(body[idx:])[0]
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse URL %q: %v", rawURL, err)
	}
	tok := u.Query().Get("token")
	if tok == "" {
		t.Fatalf("missing token query param in %q", rawURL)
	}
	return tok
}

func doPostForm(t *testing.T, client *http.Client, targetURL string, form url.Values) (*http.Response, string) {
	t.Helper()
	return doRequest(t, client, http.MethodPost, targetURL, strings.NewReader(form.Encode()), "application/x-www-form-urlencoded")
}

func doRequest(t *testing.T, client *http.Client, method, targetURL string, body io.Reader, contentType string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, targetURL, body)
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, targetURL, err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read %s %s: %v", method, targetURL, err)
	}
	return resp, string(raw)
}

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

		// Write two direct sessions for alice, one impersonating session (alice -> bob),
		// one direct session for bob, and one anonymous session.
		alicePayload, _ := json.Marshal(map[string]any{"Auth": "alice-id", "Config": map[string]any{"identified": true}})
		aliceImpBobPayload, _ := json.Marshal(map[string]any{"Auth": "bob-id", "AuthImpersonate": "alice-id", "Config": map[string]any{"identified": true}})
		bobPayload, _ := json.Marshal(map[string]any{"Auth": "bob-id", "Config": map[string]any{"identified": true}})
		anonPayload, _ := json.Marshal(map[string]any{"Flash": map[string]any{"flash": []any{}}})

		for _, tc := range []struct {
			id      string
			payload []byte
		}{
			{"sess-alice-1", alicePayload},
			{"sess-alice-2", alicePayload},
			{"sess-alice-imp-bob", aliceImpBobPayload},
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

		// Verify user_id and impersonator_id columns were extracted and stored.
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

		var impCount int
		impRows, err := conn.Query(ctx, "SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND impersonator_id = ?", "bob-id", "alice-id")
		if err != nil {
			t.Fatalf("%s: count alice impersonating bob sessions: %v", dialect, err)
		}
		if impRows.Next() {
			if err := impRows.Scan(&impCount); err != nil {
				_ = impRows.Close()
				t.Fatal(err)
			}
		}
		_ = impRows.Close()
		if impCount != 1 {
			t.Fatalf("%s: alice->bob impersonation session count = %d, want 1", dialect, impCount)
		}

		// InvalidateUserSessions removes BOTH direct alice sessions AND alice's impersonation
		// session of bob without affecting bob's own direct session or anon.
		if err := h.InvalidateUserSessions(ctx, "alice-id"); err != nil {
			t.Fatalf("%s: InvalidateUserSessions: %v", dialect, err)
		}
		for _, id := range []string{"sess-alice-1", "sess-alice-2", "sess-alice-imp-bob"} {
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

		// 3. GET /auth/verify?token=... renders confirmation form with no-store without consuming token;
		// POST /auth/verify consumes token and verifies user.
		verifyPageResp, verifyPageBody := doRequest(t, browserA, http.MethodGet, srv.URL+"/auth/verify?token="+url.QueryEscape(verifyTok), nil, "")
		if verifyPageResp.StatusCode != http.StatusOK {
			t.Fatalf("%s: GET /auth/verify = %d body=%s", dialect, verifyPageResp.StatusCode, verifyPageBody)
		}
		if cc := verifyPageResp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s: GET /auth/verify Cache-Control = %q, want no-store", dialect, cc)
		}
		if !strings.Contains(verifyPageBody, `action="/auth/verify"`) ||
			!strings.Contains(verifyPageBody, `Confirm email address`) ||
			!strings.Contains(verifyPageBody, verifyTok) {
			t.Fatalf("%s: unexpected GET /auth/verify confirmation form:\n%s", dialect, verifyPageBody)
		}
		alicePreConfirm, err := plug.UserStore().FindByID(ctx, alice.ID)
		if err != nil || alicePreConfirm.IsVerified() {
			t.Fatalf("%s: GET /auth/verify must not verify user! user=%+v err=%v", dialect, alicePreConfirm, err)
		}

		verifyCSRF := extractCSRF(t, verifyPageBody)
		verifyResp, _ := doPostForm(t, browserA, srv.URL+"/auth/verify", url.Values{
			"_csrfToken": {verifyCSRF},
			"token":      {verifyTok},
		})
		if verifyResp.StatusCode != http.StatusFound || verifyResp.Header.Get("Location") != "/auth/login" {
			t.Fatalf("%s: POST /auth/verify = %d Location=%q", dialect, verifyResp.StatusCode, verifyResp.Header.Get("Location"))
		}
		if cc := verifyResp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s: POST /auth/verify Cache-Control = %q, want no-store", dialect, cc)
		}
		aliceVerified, err := plug.UserStore().FindByID(ctx, alice.ID)
		if err != nil || !aliceVerified.IsVerified() {
			t.Fatalf("%s: expected email_verified_at set, got %+v err=%v", dialect, aliceVerified, err)
		}
		// Replay verification token via POST fails.
		replayCSRF := fetchCSRF(t, browserA, srv.URL+"/auth/verify")
		replayResp, _ := doPostForm(t, browserA, srv.URL+"/auth/verify", url.Values{
			"_csrfToken": {replayCSRF},
			"token":      {verifyTok},
		})
		if replayResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: replay POST /auth/verify = %d, want 400", dialect, replayResp.StatusCode)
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

		mem.AssertNotSent(t)
		processed, err = jobs.RunAllPending(ctx, conn, reg)
		if err != nil || processed != 3 {
			t.Fatalf("%s: RunAllPending reset = (%d, %v), want (3, nil)", dialect, processed, err)
		}
		mem.AssertCount(t, 1)
		mem.AssertSentTo(t, "alice@example.com")
		resetTok := extractQueryToken(t, mem.Last().GetBodyText(), "https://auth.example.test/auth/reset-password?token=")

		// Short password and invalid token rejected cleanly without consuming valid token, with Cache-Control: no-store.
		resetGetResp, resetGetBody := doRequest(t, anonResetClient, http.MethodGet, srv.URL+"/auth/reset-password?token="+url.QueryEscape(resetTok), nil, "")
		if resetGetResp.StatusCode != http.StatusOK {
			t.Fatalf("%s: GET /auth/reset-password = %d", dialect, resetGetResp.StatusCode)
		}
		if cc := resetGetResp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s: GET /auth/reset-password Cache-Control = %q, want no-store", dialect, cc)
		}
		resetPageCSRF := extractCSRF(t, resetGetBody)
		badResetTok, _ := doPostForm(t, anonResetClient, srv.URL+"/auth/reset-password", url.Values{
			"_csrfToken": {resetPageCSRF},
			"token":      {"not-a-valid-reset-token"},
			"password":   {"brand-new-secret-999"},
		})
		if badResetTok.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: invalid reset token = %d, want 400", dialect, badResetTok.StatusCode)
		}
		if cc := badResetTok.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s: POST /auth/reset-password Cache-Control = %q, want no-store", dialect, cc)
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
		if cc := resetOK.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s: POST /auth/reset-password success Cache-Control = %q, want no-store", dialect, cc)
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

func TestRegisterDuplicateEmailAntiEnumeration3DB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		mem := mailer.NewMemoryTransport()
		plug, conn, reg, srv := setupStandaloneAuthEnv(t, dsn, mem, nil)

		// Malformed registration input still returns 422 before account lookup.
		badClient := newNoRedirectClient(t)
		badCSRF := fetchCSRF(t, badClient, srv.URL+"/auth/register")
		badResp, _ := doPostForm(t, badClient, srv.URL+"/auth/register", url.Values{
			"_csrfToken": {badCSRF},
			"name":       {""},
			"email":      {"not-an-email"},
			"password":   {"short"},
		})
		if badResp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("%s: malformed register = %d, want 422", dialect, badResp.StatusCode)
		}

		// 1. Fresh registration returns neutral redirect + flash.
		freshClient := newNoRedirectClient(t)
		freshCSRF := fetchCSRF(t, freshClient, srv.URL+"/auth/register")
		freshResp, _ := doPostForm(t, freshClient, srv.URL+"/auth/register", url.Values{
			"_csrfToken": {freshCSRF},
			"name":       {"Alice"},
			"email":      {"alice@example.com"},
			"password":   {"initial-pass-123"},
		})
		_, freshLoginBody := doRequest(t, freshClient, http.MethodGet, srv.URL+"/auth/login", nil, "")
		if freshResp.StatusCode != http.StatusFound || freshResp.Header.Get("Location") != "/auth/login" {
			t.Fatalf("%s: fresh register = (%d, %q), want (302, /auth/login)", dialect, freshResp.StatusCode, freshResp.Header.Get("Location"))
		}
		if !strings.Contains(freshLoginBody, "If your details are valid, check your email for next steps.") {
			t.Fatalf("%s: missing neutral flash on fresh register:\n%s", dialect, freshLoginBody)
		}
		if processed, err := jobs.RunAllPending(ctx, conn, reg); err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending fresh register = (%d, %v)", dialect, processed, err)
		}
		mem.AssertCount(t, 1)
		mem.AssertSentTo(t, "alice@example.com")
		mem.Reset()

		// 2. Duplicate registration returns the EXACT same HTTP status, Location, and flash HTML,
		// queues an informational notice email, and leaves existing user & password intact.
		dupClient := newNoRedirectClient(t)
		dupCSRF := fetchCSRF(t, dupClient, srv.URL+"/auth/register")
		dupResp, _ := doPostForm(t, dupClient, srv.URL+"/auth/register", url.Values{
			"_csrfToken": {dupCSRF},
			"name":       {"Attacker Override"},
			"email":      {"  ALICE@Example.COM "},
			"password":   {"attacker-override-999"},
		})
		_, dupLoginBody := doRequest(t, dupClient, http.MethodGet, srv.URL+"/auth/login", nil, "")

		if dupResp.StatusCode != freshResp.StatusCode || dupResp.Header.Get("Location") != freshResp.Header.Get("Location") {
			t.Fatalf("%s: duplicate register differs in status/location: dup=(%d,%q) fresh=(%d,%q)",
				dialect, dupResp.StatusCode, dupResp.Header.Get("Location"), freshResp.StatusCode, freshResp.Header.Get("Location"))
		}
		if !strings.Contains(dupLoginBody, "If your details are valid, check your email for next steps.") {
			t.Fatalf("%s: duplicate register missing neutral flash:\n%s", dialect, dupLoginBody)
		}
		if strings.Contains(dupLoginBody, "already exists") {
			t.Fatalf("%s: duplicate register leaked account existence in flash:\n%s", dialect, dupLoginBody)
		}

		mem.AssertNotSent(t)
		processed, err := jobs.RunAllPending(ctx, conn, reg)
		if err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending duplicate notice = (%d, %v), want (1, nil)", dialect, processed, err)
		}
		mem.AssertCount(t, 1)
		mem.AssertSentTo(t, "alice@example.com")
		noticeBody := mem.Last().GetBodyText()
		if !strings.Contains(noticeBody, "Someone tried to register") || !strings.Contains(noticeBody, "/auth/login") || !strings.Contains(noticeBody, "/auth/forgot-password") {
			t.Fatalf("%s: unexpected duplicate notice email body: %q", dialect, noticeBody)
		}
		if strings.Contains(noticeBody, "/auth/verify?token=") {
			t.Fatalf("%s: duplicate notice email must not contain verify token: %q", dialect, noticeBody)
		}

		// No duplicate row created; existing user's name and password remain unchanged.
		var userCount int
		rows, err := conn.Query(ctx, "SELECT COUNT(*) FROM users WHERE email = ?", "alice@example.com")
		if err != nil {
			t.Fatalf("%s: count users: %v", dialect, err)
		}
		if rows.Next() {
			if err := rows.Scan(&userCount); err != nil {
				_ = rows.Close()
				t.Fatal(err)
			}
		}
		_ = rows.Close()
		if userCount != 1 {
			t.Fatalf("%s: user count = %d, want 1", dialect, userCount)
		}
		alice, err := plug.UserStore().FindByEmail(ctx, "alice@example.com")
		if err != nil || alice == nil || alice.Name != "Alice" {
			t.Fatalf("%s: existing user modified: %+v err=%v", dialect, alice, err)
		}

		attackerLoginClient := newNoRedirectClient(t)
		attackerCSRF := fetchCSRF(t, attackerLoginClient, srv.URL+"/auth/login")
		badLogin, _ := doPostForm(t, attackerLoginClient, srv.URL+"/auth/login", url.Values{
			"_csrfToken": {attackerCSRF},
			"email":      {"alice@example.com"},
			"password":   {"attacker-override-999"},
		})
		if badLogin.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: attacker password login = %d, want 401", dialect, badLogin.StatusCode)
		}
		loginAs(t, newNoRedirectClient(t), srv.URL, "alice@example.com", "initial-pass-123")
	})
}

func TestVerifyEmailRequiresPostAndAuditsTokenUserID3DB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		mem := mailer.NewMemoryTransport()

		type auditRecord struct {
			actorID string
			verb    string
			object  string
			ctxUID  string
		}
		var (
			mu      sync.Mutex
			records []auditRecord
		)
		auditFn := func(aCtx context.Context, _, actorID, verb, object string, _ map[string]any) error {
			mu.Lock()
			ctxUID, _ := auth.CurrentUserID(aCtx)
			records = append(records, auditRecord{
				actorID: actorID,
				verb:    verb,
				object:  object,
				ctxUID:  ctxUID,
			})
			mu.Unlock()
			return nil
		}

		plug, conn, reg, srv := setupStandaloneAuthEnv(t, dsn, mem, auditFn)

		// Register Alice via HTTP to issue Alice's verification token.
		clientAlice := newNoRedirectClient(t)
		regCSRF := fetchCSRF(t, clientAlice, srv.URL+"/auth/register")
		regResp, _ := doPostForm(t, clientAlice, srv.URL+"/auth/register", url.Values{
			"_csrfToken": {regCSRF},
			"name":       {"Alice"},
			"email":      {"alice@example.com"},
			"password":   {"alice-pass-1234"},
		})
		if regResp.StatusCode != http.StatusFound {
			t.Fatalf("%s: register alice = %d", dialect, regResp.StatusCode)
		}
		if processed, err := jobs.RunAllPending(ctx, conn, reg); err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending alice verify = (%d, %v)", dialect, processed, err)
		}
		aliceVerifyTok := extractQueryToken(t, mem.Last().GetBodyText(), "https://auth.example.test/auth/verify?token=")
		alice, err := plug.UserStore().FindByEmail(ctx, "alice@example.com")
		if err != nil || alice == nil {
			t.Fatalf("%s: find alice: (%+v, %v)", dialect, alice, err)
		}

		// Register and sign in as Bob in a separate browser.
		bob, _, bobErr := plug.UserStore().Register(ctx, map[string]any{
			"email":    "bob@example.com",
			"name":     "Bob",
			"password": "bob-pass-12345",
		})
		if bobErr != nil {
			t.Fatalf("%s: register bob: %v", dialect, bobErr)
		}
		browserBob := newNoRedirectClient(t)
		loginAs(t, browserBob, srv.URL, "bob@example.com", "bob-pass-12345")

		// Bob fetches GET /auth/verify?token=<aliceTok>: MUST NOT consume token or verify Alice.
		getResp, getBody := doRequest(t, browserBob, http.MethodGet, srv.URL+"/auth/verify?token="+url.QueryEscape(aliceVerifyTok), nil, "")
		if getResp.StatusCode != http.StatusOK {
			t.Fatalf("%s: GET /auth/verify = %d", dialect, getResp.StatusCode)
		}
		if cc := getResp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s: GET /auth/verify Cache-Control = %q, want no-store", dialect, cc)
		}
		aliceMid, err := plug.UserStore().FindByID(ctx, alice.ID)
		if err != nil || aliceMid.IsVerified() {
			t.Fatalf("%s: GET /auth/verify mutated Alice verified state: %+v err=%v", dialect, aliceMid, err)
		}

		// Bob submits POST /auth/verify with Alice's token -> Alice is verified and audit records Alice's ID (NOT Bob's).
		bobCSRF := extractCSRF(t, getBody)
		postResp, _ := doPostForm(t, browserBob, srv.URL+"/auth/verify", url.Values{
			"_csrfToken": {bobCSRF},
			"token":      {aliceVerifyTok},
		})
		if postResp.StatusCode != http.StatusFound || postResp.Header.Get("Location") != "/dashboard" {
			t.Fatalf("%s: POST /auth/verify = %d Location=%q", dialect, postResp.StatusCode, postResp.Header.Get("Location"))
		}
		if cc := postResp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s: POST /auth/verify Cache-Control = %q, want no-store", dialect, cc)
		}

		aliceAfter, err := plug.UserStore().FindByID(ctx, alice.ID)
		if err != nil || !aliceAfter.IsVerified() {
			t.Fatalf("%s: expected Alice verified after POST, got %+v err=%v", dialect, aliceAfter, err)
		}
		bobAfter, err := plug.UserStore().FindByID(ctx, bob.ID)
		if err != nil || bobAfter.IsVerified() {
			t.Fatalf("%s: expected Bob to remain unverified, got %+v err=%v", dialect, bobAfter, err)
		}

		mu.Lock()
		defer mu.Unlock()
		var verifyAudit *auditRecord
		for i := range records {
			if records[i].verb == "auth.verify_email" {
				verifyAudit = &records[i]
			}
		}
		if verifyAudit == nil {
			t.Fatalf("%s: expected auth.verify_email audit record, got %+v", dialect, records)
		}
		if verifyAudit.actorID != alice.ID || verifyAudit.object != "user:"+alice.ID || verifyAudit.ctxUID != alice.ID {
			t.Fatalf("%s: verify audit recorded wrong identity: got %+v, want actor=%q object=%q (bob=%q)",
				dialect, *verifyAudit, alice.ID, "user:"+alice.ID, bob.ID)
		}
	})
}

func TestForgotPasswordAsyncJobAndNilQueueFallback(t *testing.T) {
	ctx := context.Background()
	dsn := testutil.NewDB(t, testutil.DialectSQLite)

	// Part A: With RegisterJobs called, POST /auth/forgot-password enqueues auth.request_password_reset jobs.
	mem := mailer.NewMemoryTransport()
	plug, conn, reg, srv := setupStandaloneAuthEnv(t, dsn, mem, nil)
	if !reg.Has(auth.PasswordResetRequestJobKind) {
		t.Fatalf("expected %s registered in jobs registry", auth.PasswordResetRequestJobKind)
	}
	if _, _, err := plug.UserStore().Register(ctx, map[string]any{
		"email":    "alice@example.com",
		"name":     "Alice",
		"password": "alice-password-123",
	}); err != nil {
		t.Fatalf("register alice: %v", err)
	}

	cl := newNoRedirectClient(t)
	csrf := fetchCSRF(t, cl, srv.URL+"/auth/forgot-password")
	for _, email := range []string{"alice@example.com", "unknown@example.com"} {
		resp, _ := doPostForm(t, cl, srv.URL+"/auth/forgot-password", url.Values{
			"_csrfToken": {csrf},
			"email":      {email},
		})
		if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/auth/login" {
			t.Fatalf("forgot-password(%s) = %d Location=%q", email, resp.StatusCode, resp.Header.Get("Location"))
		}
	}

	// No emails sent synchronously during HTTP request; two request jobs queued in DB.
	mem.AssertNotSent(t)
	var pendingResetJobs int
	rows, err := conn.Query(ctx, "SELECT COUNT(*) FROM gocake_jobs WHERE kind = ? AND state = ?", auth.PasswordResetRequestJobKind, jobs.StatePending)
	if err != nil {
		t.Fatalf("query pending reset jobs: %v", err)
	}
	if rows.Next() {
		if err := rows.Scan(&pendingResetJobs); err != nil {
			_ = rows.Close()
			t.Fatal(err)
		}
	}
	_ = rows.Close()
	if pendingResetJobs != 2 {
		t.Fatalf("pending %s jobs = %d, want 2", auth.PasswordResetRequestJobKind, pendingResetJobs)
	}

	processed, err := jobs.RunAllPending(ctx, conn, reg)
	if err != nil || processed != 3 {
		t.Fatalf("RunAllPending = (%d, %v), want (3, nil)", processed, err)
	}
	mem.AssertCount(t, 1)
	mem.AssertSentTo(t, "alice@example.com")

	// Part B: Synthetic unit configuration without RegisterJobs / jobQueue falls back to direct execution.
	memDirect := mailer.NewMemoryTransport()
	useJobsFalse := false
	directPlug := auth.New(auth.Config{
		Logger:    slog.New(slog.DiscardHandler),
		Transport: memDirect,
		BaseURL:   "https://auth.example.test",
		UseJobs:   &useJobsFalse,
	})
	tmpl := view.NewTemplates(fstest.MapFS{
		"layout/default.html":      &fstest.MapFile{Data: []byte(`{{(flash).Render "flash"}}{{fetch "content"}}`)},
		"layout/error.html":        &fstest.MapFile{Data: []byte(`{{fetch "content"}}`)},
		"element/flash/info.html":  &fstest.MapFile{Data: []byte(`{{.message}}`)},
		"element/flash/error.html": &fstest.MapFile{Data: []byte(`{{.message}}`)},
	}, false)
	name, plugFS := directPlug.Templates()
	tmpl.AddPluginTemplates(name, plugFS)
	factories := controller.NewFactory().SetTemplates(tmpl)
	directPlug.RegisterControllers(factories)
	routes := routing.NewRouteCollection()
	directPlug.Routes(routing.NewRouteBuilder(routes, "/", nil))
	directApp := &standaloneAuthApp{
		base:   cakehttp.NewBaseApplication("", nil, factories),
		routes: routes,
		tmpl:   tmpl,
		plug:   directPlug,
	}
	directSrv := httptest.NewServer(cakehttp.NewServer(directApp, cakehttp.ServerConfig{
		Session: cakehttp.SessionConfig{Handler: directPlug.SessionHandler()},
	}, slog.New(slog.DiscardHandler)))
	defer directSrv.Close()

	directClient := newNoRedirectClient(t)
	directCSRF := fetchCSRF(t, directClient, directSrv.URL+"/auth/forgot-password")
	directResp, _ := doPostForm(t, directClient, directSrv.URL+"/auth/forgot-password", url.Values{
		"_csrfToken": {directCSRF},
		"email":      {"alice@example.com"},
	})
	if directResp.StatusCode != http.StatusFound || directResp.Header.Get("Location") != "/auth/login" {
		t.Fatalf("direct fallback forgot-password = %d Location=%q", directResp.StatusCode, directResp.Header.Get("Location"))
	}
	memDirect.AssertCount(t, 1)
	memDirect.AssertSentTo(t, "alice@example.com")
}

func TestSessionCleanupJobAndHourlyCronSchedule3DB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		conn := configureDefaultConn(t, dsn)
		src := migrations.NewSource()
		jobs.RegisterMigrations(src)
		auth.RegisterMigrations(src)
		migrateTestDB(t, ctx, conn, src)

		now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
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

		plug := auth.New(auth.Config{
			Logger:         slog.New(slog.DiscardHandler),
			SessionTimeout: 10 * time.Minute,
			Now:            clock,
		})
		queue := jobs.NewQueue(conn)
		reg := jobs.NewRegistry()
		sched := jobs.NewScheduler(conn, queue)
		if err := plug.RegisterJobs(queue, reg, sched); err != nil {
			t.Fatalf("%s: RegisterJobs: %v", dialect, err)
		}

		if !reg.Has(auth.SessionCleanupJobKind) {
			t.Fatalf("%s: expected %s registered", dialect, auth.SessionCleanupJobKind)
		}

		cronByName := map[string]jobs.CronJobInfo{}
		for _, cj := range sched.Jobs() {
			cronByName[cj.Name] = cj
		}
		for _, want := range []struct {
			name string
			kind string
		}{
			{"auth.prune_tokens", authentication.TokenCleanupJobKind},
			{"auth.prune_sessions", auth.SessionCleanupJobKind},
		} {
			got, ok := cronByName[want.name]
			if !ok || got.Expr != "0 * * * *" || got.Kind != want.kind {
				t.Fatalf("%s: cron job %q = (%+v, ok=%v), want expr=0 * * * * kind=%q", dialect, want.name, got, ok, want.kind)
			}
		}

		h := plug.SessionHandler()
		if err := h.Write(ctx, "sess-expired", []byte(`{"Auth":"u1"}`), cakehttp.SessionWrite{}); err != nil {
			t.Fatalf("%s: write expired session: %v", dialect, err)
		}
		advance(15 * time.Minute)
		if err := h.Write(ctx, "sess-active", []byte(`{"Auth":"u2"}`), cakehttp.SessionWrite{}); err != nil {
			t.Fatalf("%s: write active session: %v", dialect, err)
		}

		if _, err := queue.Enqueue(ctx, auth.SessionCleanupJobKind, struct{}{}); err != nil {
			t.Fatalf("%s: enqueue %s: %v", dialect, auth.SessionCleanupJobKind, err)
		}
		processed, err := jobs.RunAllPending(ctx, conn, reg)
		if err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending session cleanup = (%d, %v), want (1, nil)", dialect, processed, err)
		}

		var expiredRows int
		rows, err := conn.Query(ctx, "SELECT COUNT(*) FROM user_sessions WHERE id = ?", "sess-expired")
		if err != nil {
			t.Fatalf("%s: count expired sessions: %v", dialect, err)
		}
		if rows.Next() {
			if err := rows.Scan(&expiredRows); err != nil {
				_ = rows.Close()
				t.Fatal(err)
			}
		}
		_ = rows.Close()
		if expiredRows != 0 {
			t.Fatalf("%s: expected expired session row deleted, found %d", dialect, expiredRows)
		}

		if _, found, err := h.Read(ctx, "sess-active"); err != nil || !found {
			t.Fatalf("%s: active session should remain readable: found=%v err=%v", dialect, found, err)
		}
	})
}

func TestSetSuperAdminRevokeInvalidatesSessionsAndAdminScaffoldDeleteDisabled3DB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		conn := configureDefaultConn(t, dsn)
		src := migrations.NewSource()
		jobs.RegisterMigrations(src)
		auth.RegisterMigrations(src)
		migrateTestDB(t, ctx, conn, src)

		plug := auth.New(auth.Config{Logger: slog.New(slog.DiscardHandler)})
		alice, _, err := plug.UserStore().Register(ctx, map[string]any{
			"email":    "alice-adm-plug@example.com",
			"name":     "Alice",
			"password": "alice-password-123",
		})
		if err != nil {
			t.Fatalf("%s: register alice: %v", dialect, err)
		}
		bob, _, err := plug.UserStore().Register(ctx, map[string]any{
			"email":    "bob-adm-plug@example.com",
			"name":     "Bob",
			"password": "bob-password-123",
		})
		if err != nil {
			t.Fatalf("%s: register bob: %v", dialect, err)
		}

		// Low Fix #2: granting super-admin to an unverified account must fail closed,
		// while revoking still succeeds regardless of email verification.
		if err := plug.SetSuperAdminByEmail(ctx, alice.Email, true); !errors.Is(err, auth.ErrEmailNotVerified) {
			t.Fatalf("%s: expected ErrEmailNotVerified granting super-admin to unverified user, got %v", dialect, err)
		}
		if isSuper, err := plug.IsSuperAdmin(ctx, alice.ID); err != nil || isSuper {
			t.Fatalf("%s: expected unverified user not to become super-admin, got (%v, %v)", dialect, isSuper, err)
		}
		if err := plug.SetSuperAdminByEmail(ctx, alice.Email, false); err != nil {
			t.Fatalf("%s: revoke super-admin on unverified user: %v", dialect, err)
		}
		if err := plug.UserStore().MarkEmailVerified(ctx, alice.ID); err != nil {
			t.Fatalf("%s: MarkEmailVerified alice: %v", dialect, err)
		}

		if err := plug.SetSuperAdminByEmail(ctx, alice.Email, true); err != nil {
			t.Fatalf("%s: grant super-admin: %v", dialect, err)
		}

		sh := plug.SessionHandler()
		aliceDirect, _ := json.Marshal(map[string]any{"Auth": alice.ID, "Config": map[string]any{"identified": true}})
		aliceImpBob, _ := json.Marshal(map[string]any{"Auth": bob.ID, "AuthImpersonate": alice.ID, "Config": map[string]any{"identified": true}})
		bobDirect, _ := json.Marshal(map[string]any{"Auth": bob.ID, "Config": map[string]any{"identified": true}})

		for id, raw := range map[string][]byte{
			"sess-alice-direct":  aliceDirect,
			"sess-alice-imp-bob": aliceImpBob,
			"sess-bob-direct":    bobDirect,
		} {
			if err := sh.Write(ctx, id, raw, cakehttp.SessionWrite{}); err != nil {
				t.Fatalf("%s: Write %s: %v", dialect, id, err)
			}
		}

		// Revoking Alice's super-admin privileges immediately deletes BOTH her direct
		// session AND her impersonation session, while keeping Bob's own session intact.
		if err := plug.SetSuperAdminByEmail(ctx, alice.Email, false); err != nil {
			t.Fatalf("%s: revoke super-admin: %v", dialect, err)
		}
		for _, deadID := range []string{"sess-alice-direct", "sess-alice-imp-bob"} {
			if _, found, rErr := sh.Read(ctx, deadID); rErr != nil || found {
				t.Fatalf("%s: expected session %s invalidated on super-admin revoke, found=%v err=%v", dialect, deadID, found, rErr)
			}
		}
		if _, found, rErr := sh.Read(ctx, "sess-bob-direct"); rErr != nil || !found {
			t.Fatalf("%s: expected bob's own session intact, found=%v err=%v", dialect, found, rErr)
		}

		// AdminUsersController disables both add and delete even for an authorized super-admin.
		if err := plug.SetSuperAdminByEmail(ctx, alice.Email, true); err != nil {
			t.Fatal(err)
		}
		factory := controller.NewFactory()
		factory.Register("Admin/Users", func() controller.Controller {
			return plug.NewAdminUsersController(func(c context.Context) error {
				uid, ok := auth.CurrentUserID(c)
				if !ok || uid != alice.ID {
					return cakehttp.NewForbiddenError("Super-admin privileges are required.")
				}
				return nil
			})
		})
		routes := routing.NewRouteCollection()
		routing.NewRouteBuilder(routes, "/", nil).Prefix("Admin", nil, func(sr *routing.RouteBuilder) {
			sr.Scope("/users", map[string]string{"plugin": "", "controller": "Users"}, func(rr *routing.RouteBuilder) {
				rr.Connect("/add", map[string]string{"action": "add"}, routing.RouteOptions{Methods: []string{"GET", "POST"}})
				rr.Connect("/delete/{id}", map[string]string{"action": "delete"}, routing.RouteOptions{
					Patterns: map[string]string{"id": `[A-Za-z0-9_-]+`},
					Pass:     []string{"id"},
				})
			})
		})
		reloadedAlice, err := plug.UserStore().FindByID(ctx, alice.ID)
		if err != nil || reloadedAlice == nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			method string
			path   string
		}{
			{http.MethodGet, "/admin/users/add"},
			{http.MethodPost, "/admin/users/delete/" + bob.ID},
		} {
			hr := httptest.NewRequest(tc.method, "http://example.test"+tc.path, nil)
			p, pErr := routes.ParseRequest(cakehttp.NewServerRequest(hr))
			if pErr != nil {
				t.Fatalf("%s: ParseRequest(%s): %v", dialect, tc.path, pErr)
			}
			req := cakehttp.NewServerRequest(hr).
				WithAttribute(routing.ParamsAttribute, p).
				WithAttribute(routing.RoutesAttribute, routes).
				WithAttribute("identity", reloadedAlice)
			if _, hErr := factory.Handle(req); cakehttp.ErrorStatus(hErr) != http.StatusForbidden {
				t.Fatalf("%s: %s %s = %v, want 403", dialect, tc.method, tc.path, hErr)
			}
		}

		// Bob remains untouched in users table.
		bobAfter, err := plug.UserStore().FindByID(ctx, bob.ID)
		if err != nil || bobAfter == nil || bobAfter.Email != bob.Email {
			t.Fatalf("%s: bob deleted or altered: %+v err=%v", dialect, bobAfter, err)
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

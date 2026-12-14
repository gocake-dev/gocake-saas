package tenancy_test

import (
	"context"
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

	"github.com/gocake-dev/gocake/authorization"
	"github.com/gocake-dev/gocake/cakeerror"
	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/console"
	"github.com/gocake-dev/gocake/console/consoletest"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/database"
	"github.com/gocake-dev/gocake/datasource"
	"github.com/gocake-dev/gocake/event"
	"github.com/gocake-dev/gocake/jobs"
	"github.com/gocake-dev/gocake/mailer"
	"github.com/gocake-dev/gocake/migrations"
	"github.com/gocake-dev/gocake/orm"
	"github.com/gocake-dev/gocake/routing"
	"github.com/gocake-dev/gocake/scaffold"
	"github.com/gocake-dev/gocake/utility"
	"github.com/gocake-dev/gocake/validation"
	"github.com/gocake-dev/gocake/view"

	"github.com/gocake-dev/gocake-saas/plugins/tenancy"
	"github.com/gocake-dev/gocake-saas/testutil"
)

var csrfHiddenRe = regexp.MustCompile(`name="_csrfToken"\s+value="([^"]+)"`)

const testUserCookieName = "tenancy_test_user"

type testUserContextKey struct{}

type stubUser struct {
	id       string
	email    string
	verified bool
}

type stubUserDirectory struct {
	mu      sync.RWMutex
	byID    map[string]stubUser
	byEmail map[string]string
}

func newStubUserDirectory(users ...stubUser) *stubUserDirectory {
	d := &stubUserDirectory{
		byID:    map[string]stubUser{},
		byEmail: map[string]string{},
	}
	for _, u := range users {
		d.Add(u)
	}
	return d
}

func (d *stubUserDirectory) Add(u stubUser) {
	d.mu.Lock()
	defer d.mu.Unlock()
	u.email = tenancy.NormalizeEmail(u.email)
	d.byID[u.id] = u
	d.byEmail[u.email] = u.id
}

func (d *stubUserDirectory) EmailByID(_ context.Context, userID string) (string, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	u, ok := d.byID[userID]
	if !ok {
		return "", errors.New("test user not found")
	}
	return u.email, nil
}

func (d *stubUserDirectory) IDByVerifiedEmail(_ context.Context, email string) (string, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	id, ok := d.byEmail[tenancy.NormalizeEmail(email)]
	if !ok {
		return "", errors.New("test user not found")
	}
	u := d.byID[id]
	if !u.verified {
		return "", errors.New("user email is not verified")
	}
	return u.id, nil
}

type scopedCategory struct {
	orm.Entity
	ID          string `json:"id" orm:"id"`
	WorkspaceID string `json:"workspace_id" orm:"workspace_id"`
	Name        string `json:"name" orm:"name"`
}

func (scopedCategory) Accessible() map[string]bool {
	return map[string]bool{"name": true, "workspace_id": false}
}

type scopedProject struct {
	orm.Entity
	ID          string          `json:"id" orm:"id"`
	WorkspaceID string          `json:"workspace_id" orm:"workspace_id"`
	CategoryID  string          `json:"category_id" orm:"category_id"`
	Name        string          `json:"name" orm:"name"`
	Category    *scopedCategory `json:"category,omitempty" orm:"category"`
}

func (scopedProject) Accessible() map[string]bool {
	return map[string]bool{"name": true, "category_id": true, "workspace_id": false}
}

type scopedProjectsController struct {
	controller.BaseController
	*scaffold.Scaffold[scopedProject]
}

type scopedCategoriesController struct {
	controller.BaseController
	*scaffold.Scaffold[scopedCategory]
}

type createScopedSchemaMigration struct {
	migrations.BaseMigration
}

func (m *createScopedSchemaMigration) Change(ctx context.Context) error {
	if err := m.Table("scoped_categories", migrations.Options{"id": false, "primary_key": "id"}).
		AddColumn("id", migrations.TypeString, migrations.Options{"limit": 64, "null": false}).
		AddColumn("workspace_id", migrations.TypeString, migrations.Options{"limit": 64, "null": false}).
		AddColumn("name", migrations.TypeString, migrations.Options{"limit": 120, "null": false}).
		Create(ctx); err != nil {
		return err
	}
	return m.Table("scoped_projects", migrations.Options{"id": false, "primary_key": "id"}).
		AddColumn("id", migrations.TypeString, migrations.Options{"limit": 64, "null": false}).
		AddColumn("workspace_id", migrations.TypeString, migrations.Options{"limit": 64, "null": false}).
		AddColumn("category_id", migrations.TypeString, migrations.Options{"limit": 64, "null": false}).
		AddColumn("name", migrations.TypeString, migrations.Options{"limit": 120, "null": false}).
		Create(ctx)
}

type standaloneTenancyApp struct {
	base   *cakehttp.BaseApplication
	routes *routing.RouteCollection
	tmpl   *view.Templates
	plug   *tenancy.Plugin
}

func (a *standaloneTenancyApp) Middleware(q *cakehttp.MiddlewareQueue) *cakehttp.MiddlewareQueue {
	csrf := cakehttp.NewCsrfProtectionMiddleware(cakehttp.CsrfConfig{HTTPOnly: true})
	q.Add(
		cakeerror.NewMiddleware(cakeerror.Config{Templates: a.tmpl, Logger: slog.New(slog.DiscardHandler)}),
		cakehttp.NewBodyParserMiddleware(cakehttp.BodyParserConfig{}),
		csrf,
		routing.NewRoutingMiddleware(a.routes),
	)
	return a.plug.Middleware(q)
}

func (a *standaloneTenancyApp) Handle(req *cakehttp.ServerRequest) (*cakehttp.Response, error) {
	return a.base.Handle(req)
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

type standaloneEnv struct {
	plug       *tenancy.Plugin
	conn       *database.Connection
	reg        *jobs.Registry
	queue      *jobs.Queue
	srv        *httptest.Server
	categories *orm.Table[scopedCategory]
	projects   *orm.Table[scopedProject]
	scaffold   *scaffold.Scaffold[scopedProject]
	setClock   func(time.Time)
}

func setupStandaloneTenancyEnv(
	t *testing.T,
	dsn string,
	users *stubUserDirectory,
	mem *mailer.MemoryTransport,
	seatLimit tenancy.SeatLimitFunc,
) *standaloneEnv {
	t.Helper()
	utility.SetSalt("test-salt-at-least-32-characters-long-for-hmac-tenancy")
	t.Cleanup(func() {
		_ = routing.SetFullBaseURL("")
	})

	conn := configureDefaultConn(t, dsn)
	ctx := context.Background()
	src := migrations.NewSource()
	jobs.RegisterMigrations(src)
	tenancy.RegisterMigrations(src)
	src.Add(20260219000000, &createScopedSchemaMigration{})
	migrateTestDB(t, ctx, conn, src)

	var (
		clockMu sync.Mutex
		now     = time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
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

	appFS := fstest.MapFS{
		"layout/default.html":        &fstest.MapFile{Data: []byte(`<!DOCTYPE html><html><body>{{(flash).Render "flash"}}{{fetch "content"}}</body></html>`)},
		"layout/error.html":          &fstest.MapFile{Data: []byte(`<!DOCTYPE html><html><body>{{fetch "content"}}</body></html>`)},
		"element/flash/default.html": &fstest.MapFile{Data: []byte(`<div class="flash flash-info">{{.message}}</div>`)},
		"element/flash/success.html": &fstest.MapFile{Data: []byte(`<div class="flash flash-success">{{.message}}</div>`)},
		"element/flash/error.html":   &fstest.MapFile{Data: []byte(`<div class="flash flash-error">{{.message}}</div>`)},
		"element/flash/warning.html": &fstest.MapFile{Data: []byte(`<div class="flash flash-warning">{{.message}}</div>`)},
		"element/flash/info.html":    &fstest.MapFile{Data: []byte(`<div class="flash flash-info">{{.message}}</div>`)},
	}

	userIDFromCtx := func(ctx context.Context) (string, bool) {
		if ctx == nil {
			return "", false
		}
		v, ok := ctx.Value(testUserContextKey{}).(string)
		return strings.TrimSpace(v), ok && strings.TrimSpace(v) != ""
	}
	userIDFromReq := func(req *cakehttp.ServerRequest) (string, bool) {
		if req == nil || req.HTTPRequest() == nil {
			return "", false
		}
		c, err := req.HTTPRequest().Cookie(testUserCookieName)
		if err != nil || strings.TrimSpace(c.Value) == "" {
			return "", false
		}
		return strings.TrimSpace(c.Value), true
	}

	queue := jobs.NewQueue(conn)
	plug := tenancy.New(tenancy.Config{
		ConnectionName:           "default",
		BaseURL:                  "https://tenancy.example.test",
		CurrentUserID:            userIDFromCtx,
		CurrentUserIDFromRequest: userIDFromReq,
		Users:                    users,
		SeatLimit:                seatLimit,
		Transport:                mem,
		JobQueue:                 queue,
		Now:                      clock,
		Logger:                   slog.New(slog.DiscardHandler),
	})

	tmpl := view.NewTemplates(appFS, false)
	name, plugFS := plug.Templates()
	tmpl.AddPluginTemplates(name, plugFS)

	categories := orm.NewTable[scopedCategory](orm.TableConfig{
		Alias:        "ScopedCategories",
		Table:        "scoped_categories",
		Connection:   "default",
		PrimaryKey:   []string{"id"},
		DisplayField: []string{"name"},
	})
	projects := orm.NewTable[scopedProject](orm.TableConfig{
		Alias:        "ScopedProjects",
		Table:        "scoped_projects",
		Connection:   "default",
		PrimaryKey:   []string{"id"},
		DisplayField: []string{"name"},
	})
	v := validation.NewValidator()
	v.NotEmptyString("name", validation.Message("Name is required"))
	projects.SetValidator(orm.DefaultValidator, v)
	projects.EventManager().On(orm.EventBeforeSave, event.Func(func(_ context.Context, ev *event.Event) error {
		if p, ok := ev.Data("entity").(*scopedProject); ok && p != nil && strings.TrimSpace(p.ID) == "" {
			p.ID = utility.UUID()
		}
		return nil
	}))
	orm.AddBelongsTo(projects, "Categories", categories, orm.BelongsToConfig{
		ForeignKey: []string{"category_id"},
		Property:   "category",
	})

	projectsScaffold := tenancy.Scoped[scopedProject](projects, "workspace_id", nil)
	categoriesScaffold := tenancy.Scoped[scopedCategory](categories, "workspace_id", nil)

	factories := controller.NewFactory().SetTemplates(tmpl)
	plug.RegisterControllers(factories)
	factories.Register("ScopedProjects", func() controller.Controller {
		return &scopedProjectsController{Scaffold: projectsScaffold}
	})
	factories.Register("ScopedCategories", func() controller.Controller {
		return &scopedCategoriesController{Scaffold: categoriesScaffold}
	})

	routes := routing.NewRouteCollection()
	plug.Routes(routing.NewRouteBuilder(routes, "/", nil))
	rb := routing.NewRouteBuilder(routes, "/", nil)
	rb.Connect("/w/{slug}/projects", map[string]string{"controller": "ScopedProjects", "action": "index"}, routing.RouteOptions{Persist: []string{"slug"}})
	rb.Connect("/w/{slug}/projects/{action}", map[string]string{"controller": "ScopedProjects"}, routing.RouteOptions{Persist: []string{"slug"}})
	rb.Connect("/w/{slug}/projects/{action}/{id}", map[string]string{"controller": "ScopedProjects"}, routing.RouteOptions{Pass: []string{"id"}, Persist: []string{"slug"}})
	rb.Connect("/w/{slug}/categories", map[string]string{"controller": "ScopedCategories", "action": "index"}, routing.RouteOptions{Persist: []string{"slug"}})
	rb.Connect("/w/{slug}/categories/{action}", map[string]string{"controller": "ScopedCategories"}, routing.RouteOptions{Persist: []string{"slug"}})
	rb.Connect("/w/{slug}/categories/{action}/{id}", map[string]string{"controller": "ScopedCategories"}, routing.RouteOptions{Pass: []string{"id"}, Persist: []string{"slug"}})
	// Intentional unscoped path to prove Scoped[E] fails closed if mounted without tenant context.
	rb.Connect("/unscoped-projects", map[string]string{"controller": "ScopedProjects", "action": "index"}, routing.RouteOptions{})
	rb.Connect("/unscoped-projects/{action}", map[string]string{"controller": "ScopedProjects"}, routing.RouteOptions{})
	rb.Connect("/unscoped-projects/{action}/{id}", map[string]string{"controller": "ScopedProjects"}, routing.RouteOptions{Pass: []string{"id"}})

	reg := jobs.NewRegistry()
	if err := plug.RegisterJobs(queue, reg, nil); err != nil {
		t.Fatalf("RegisterJobs: %v", err)
	}

	testApp := &standaloneTenancyApp{
		base:   cakehttp.NewBaseApplication("", nil, factories),
		routes: routes,
		tmpl:   tmpl,
		plug:   plug,
	}
	srv := httptest.NewServer(cakehttp.NewServer(testApp, cakehttp.ServerConfig{}, slog.New(slog.DiscardHandler)))
	t.Cleanup(srv.Close)

	return &standaloneEnv{
		plug:       plug,
		conn:       conn,
		reg:        reg,
		queue:      queue,
		srv:        srv,
		categories: categories,
		projects:   projects,
		scaffold:   projectsScaffold,
		setClock:   setClock,
	}
}

func newUserClient(t *testing.T, serverURL, userID string) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	if userID != "" {
		u, parseErr := url.Parse(serverURL)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		jar.SetCookies(u, []*http.Cookie{{
			Name:  testUserCookieName,
			Value: userID,
			Path:  "/",
		}})
	}
	return &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func doGet(t *testing.T, cl *http.Client, target string) (*http.Response, string) {
	t.Helper()
	resp, err := cl.Get(target)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(b)
}

func doPostForm(t *testing.T, cl *http.Client, target string, vals map[string]string) (*http.Response, string) {
	t.Helper()
	form := url.Values{}
	for k, v := range vals {
		form.Set(k, v)
	}
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", target, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(b)
}

func csrfFromBody(t *testing.T, body string) string {
	t.Helper()
	m := csrfHiddenRe.FindStringSubmatch(body)
	if len(m) != 2 || m[1] == "" {
		t.Fatalf("missing _csrfToken in response body:\n%s", body)
	}
	return html.UnescapeString(m[1])
}

func extractInviteToken(t *testing.T, msg *mailer.Message) string {
	t.Helper()
	if msg == nil {
		t.Fatal("expected non-nil mailer message")
	}
	body := msg.GetBodyText()
	const prefix = "/invites/accept?token="
	idx := strings.Index(body, prefix)
	if idx < 0 {
		t.Fatalf("invite email missing %q:\n%s", prefix, body)
	}
	raw := strings.Fields(body[idx+len(prefix):])[0]
	tok, err := url.QueryUnescape(raw)
	if err != nil || tok == "" {
		t.Fatalf("invalid invite token %q: %v", raw, err)
	}
	return tok
}

func TestWorkspacesAndAntiIDORMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		users := newStubUserDirectory(
			stubUser{id: "user-a", email: "alice@example.com", verified: true},
			stubUser{id: "user-b", email: "bob@example.com", verified: true},
		)
		mem := mailer.NewMemoryTransport()
		env := setupStandaloneTenancyEnv(t, dsn, users, mem, nil)

		// Reusable two-workspace anti-IDOR fixture.
		two, err := tenancy.SeedTwoWorkspaces(ctx, env.conn, "user-a", "user-b")
		if err != nil {
			t.Fatalf("%s: SeedTwoWorkspaces: %v", dialect, err)
		}

		// Store helpers & validation checks.
		if _, _, err := env.plug.Store().CreateWorkspace(ctx, "user-a", "", "valid-slug"); !errors.Is(err, tenancy.ErrInvalidWorkspaceName) {
			t.Fatalf("%s: empty name err = %v, want ErrInvalidWorkspaceName", dialect, err)
		}
		if _, _, err := env.plug.Store().CreateWorkspace(ctx, "user-a", "Acme", "Bad_Slug!"); !errors.Is(err, tenancy.ErrInvalidSlug) {
			t.Fatalf("%s: invalid slug err = %v, want ErrInvalidSlug", dialect, err)
		}
		if _, _, err := env.plug.Store().CreateWorkspace(ctx, "user-a", "Duplicate Alpha", "ALPHA"); !errors.Is(err, tenancy.ErrSlugTaken) {
			t.Fatalf("%s: duplicate slug err = %v, want ErrSlugTaken", dialect, err)
		}
		if got := tenancy.Slugify("  Acme Corp & Sons!! "); got != "acme-corp-sons" {
			t.Fatalf("Slugify = %q, want acme-corp-sons", got)
		}

		// Membership query ports.
		if ok, err := env.plug.IsMember(ctx, two.Alpha.ID, "user-a"); err != nil || !ok {
			t.Fatalf("%s: IsMember(alpha, user-a) = (%v, %v), want true", dialect, ok, err)
		}
		if ok, err := env.plug.IsMember(ctx, two.Beta.ID, "user-a"); err != nil || ok {
			t.Fatalf("%s: IsMember(beta, user-a) = (%v, %v), want false", dialect, ok, err)
		}
		if role, err := env.plug.WorkspaceRole(ctx, two.Beta.ID, "user-b"); err != nil || role != tenancy.RoleOwner {
			t.Fatalf("%s: WorkspaceRole(beta, user-b) = (%q, %v), want owner", dialect, role, err)
		}
		if _, err := env.plug.WorkspaceRole(ctx, two.Beta.ID, "user-a"); !errors.Is(err, tenancy.ErrMembershipNotFound) {
			t.Fatalf("%s: WorkspaceRole non-member err = %v, want ErrMembershipNotFound", dialect, err)
		}

		anonClient := newUserClient(t, env.srv.URL, "")
		clientA := newUserClient(t, env.srv.URL, "user-a")

		// Unauthenticated access to /w/alpha is rejected (401 without login redirect middleware).
		if r, _ := doGet(t, anonClient, env.srv.URL+"/w/alpha"); r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: unauth GET /w/alpha = %d, want 401", dialect, r.StatusCode)
		}

		// User A opens /w/alpha: 200, native <details> switcher, strict CSP (no inline script/onclick).
		rAlpha, alphaBody := doGet(t, clientA, env.srv.URL+"/w/alpha")
		if rAlpha.StatusCode != http.StatusOK {
			t.Fatalf("%s: GET /w/alpha = %d body=%s", dialect, rAlpha.StatusCode, alphaBody)
		}
		if !strings.Contains(alphaBody, "<details class=\"dropdown\">") {
			t.Fatalf("%s: expected native <details> workspace switcher:\n%s", dialect, alphaBody)
		}
		if strings.Contains(alphaBody, "<script") || strings.Contains(alphaBody, "onclick=") {
			t.Fatalf("%s: template violates strict CSP inline script rule:\n%s", dialect, alphaBody)
		}

		// Need a valid CSRF token from User A's own page to test cross-tenant POST anti-IDOR.
		_, memAlphaBody := doGet(t, clientA, env.srv.URL+"/w/alpha/members")
		csrfA := csrfFromBody(t, memAlphaBody)

		// Anti-IDOR checks: User A accessing Beta OR nonexistent workspace MUST receive 404 Not Found.
		for _, path := range []string{
			"/w/beta",
			"/w/beta/members",
			"/w/does-not-exist",
			"/w/does-not-exist/members",
		} {
			r, _ := doGet(t, clientA, env.srv.URL+path)
			if r.StatusCode != http.StatusNotFound {
				t.Fatalf("%s: User A GET %s = %d, want 404", dialect, path, r.StatusCode)
			}
		}
		for _, postCase := range []struct {
			path string
			data map[string]string
		}{
			{
				path: "/w/beta/invites",
				data: map[string]string{"_csrfToken": csrfA, "email": "eve@example.com", "role": tenancy.RoleMember},
			},
			{
				path: "/w/beta/members/" + two.BetaOwner.ID + "/role",
				data: map[string]string{"_csrfToken": csrfA, "role": tenancy.RoleMember},
			},
			{
				path: "/w/beta/members/" + two.BetaOwner.ID + "/remove",
				data: map[string]string{"_csrfToken": csrfA},
			},
		} {
			r, body := doPostForm(t, clientA, env.srv.URL+postCase.path, postCase.data)
			if r.StatusCode != http.StatusNotFound {
				t.Fatalf("%s: User A POST %s = %d (want 404) body=%s", dialect, postCase.path, r.StatusCode, body)
			}
		}

		// User A creates a new workspace via POST /workspaces (with auto-slug from name).
		_, wsListBody := doGet(t, clientA, env.srv.URL+"/workspaces")
		createResp, createBody := doPostForm(t, clientA, env.srv.URL+"/workspaces", map[string]string{
			"_csrfToken": csrfFromBody(t, wsListBody),
			"name":       "Gamma Labs",
			"slug":       "",
		})
		if createResp.StatusCode != http.StatusFound || createResp.Header.Get("Location") != "/w/gamma-labs" {
			t.Fatalf("%s: POST /workspaces = %d Location=%q body=%s", dialect, createResp.StatusCode, createResp.Header.Get("Location"), createBody)
		}
	})
}

func TestInvitesSecurityAndAsyncDeliveryMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		users := newStubUserDirectory(
			stubUser{id: "owner-1", email: "owner@example.com", verified: true},
			stubUser{id: "wrong-user", email: "wrong@example.com", verified: true},
			stubUser{id: "unverified-user", email: "carol@example.com", verified: false},
		)
		mem := mailer.NewMemoryTransport()
		env := setupStandaloneTenancyEnv(t, dsn, users, mem, nil)

		ws, _, err := env.plug.Store().CreateWorkspace(ctx, "owner-1", "Invite Corp", "invite-corp")
		if err != nil {
			t.Fatalf("%s: CreateWorkspace: %v", dialect, err)
		}

		// 1. Atomic transaction rollback check: if tx hook fails, neither invite nor job is persisted.
		sentinel := errors.New("simulated tx failure")
		_, _, err = env.plug.Store().CreateInviteWithTxHook(ctx, ws.ID, "owner-1", "rollback@example.com", tenancy.RoleMember, time.Hour, func(txCtx context.Context, _ string, _ *tenancy.WorkspaceInvite) error {
			msg, mErr := mailer.NewMessage()
			if mErr != nil {
				return mErr
			}
			_, _ = msg.SetFrom("noreply@example.com")
			_, _ = msg.SetTo("rollback@example.com")
			msg.SetSubject("Rollback")
			_, _ = msg.SetBodyText("Rollback body")
			if _, enqErr := mailer.DeliverLater(txCtx, env.queue, msg); enqErr != nil {
				return enqErr
			}
			return sentinel
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("%s: expected rollback sentinel, got %v", dialect, err)
		}
		if pending, _ := env.plug.Store().ListPendingInvites(ctx, ws.ID); len(pending) != 0 {
			t.Fatalf("%s: rolled-back invite persisted: %+v", dialect, pending)
		}
		if processed, _ := jobs.RunAllPending(ctx, env.conn, env.reg); processed != 0 || mem.Count() != 0 {
			t.Fatalf("%s: rolled-back job ran: processed=%d count=%d", dialect, processed, mem.Count())
		}

		// 2. Owner sends invite via HTTP POST /w/invite-corp/invites for an unregistered/unverified email (role=member).
		ownerClient := newUserClient(t, env.srv.URL, "owner-1")
		_, memHTML := doGet(t, ownerClient, env.srv.URL+"/w/invite-corp/members")
		invResp, invBody := doPostForm(t, ownerClient, env.srv.URL+"/w/invite-corp/invites", map[string]string{
			"_csrfToken": csrfFromBody(t, memHTML),
			"email":      "  Carol@Example.com ",
			"role":       tenancy.RoleMember,
		})
		if invResp.StatusCode != http.StatusFound || invResp.Header.Get("Location") != "/w/invite-corp/members" {
			t.Fatalf("%s: POST invite = %d Location=%q body=%s", dialect, invResp.StatusCode, invResp.Header.Get("Location"), invBody)
		}

		processed, err := jobs.RunAllPending(ctx, env.conn, env.reg)
		if err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending invite mail = (%d, %v), want (1, nil)", dialect, processed, err)
		}
		mem.AssertCount(t, 1)
		mem.AssertSentTo(t, "carol@example.com")
		rawToken := extractInviteToken(t, mem.Last())

		// Verify DB only stores SHA-256 hash, never plaintext token.
		storedInv, err := env.plug.Store().FindInviteByToken(ctx, rawToken)
		if err != nil || storedInv == nil {
			t.Fatalf("%s: FindInviteByToken: (%+v, %v)", dialect, storedInv, err)
		}
		if storedInv.TokenHash == rawToken || storedInv.TokenHash != tenancy.HashInviteToken(rawToken) {
			t.Fatalf("%s: token hash mismatch: %q vs %q", dialect, storedInv.TokenHash, tenancy.HashInviteToken(rawToken))
		}

		// 3. GET /invites/accept?token=... must NOT consume invite and must send Cache-Control: no-store.
		carolClient := newUserClient(t, env.srv.URL, "unverified-user")
		getResp, getBody := doGet(t, carolClient, env.srv.URL+"/invites/accept?token="+url.QueryEscape(rawToken))
		if getResp.StatusCode != http.StatusOK || getResp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: GET /invites/accept = %d cc=%q", dialect, getResp.StatusCode, getResp.Header.Get("Cache-Control"))
		}
		if stillInv, _ := env.plug.Store().FindInviteByToken(ctx, rawToken); stillInv == nil || stillInv.AcceptedAt != nil {
			t.Fatalf("%s: GET /invites/accept consumed invite: %+v", dialect, stillInv)
		}

		// 4. Unverified email CANNOT accept invite (403); invite remains unconsumed.
		unverifiedResp, _ := doPostForm(t, carolClient, env.srv.URL+"/invites/accept", map[string]string{
			"_csrfToken": csrfFromBody(t, getBody),
			"token":      rawToken,
		})
		if unverifiedResp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: unverified accept = %d, want 403", dialect, unverifiedResp.StatusCode)
		}

		// 5. Wrong signed-in user CANNOT accept invite (403); invite remains unconsumed.
		wrongClient := newUserClient(t, env.srv.URL, "wrong-user")
		_, wrongHTML := doGet(t, wrongClient, env.srv.URL+"/invites/accept?token="+url.QueryEscape(rawToken))
		wrongResp, _ := doPostForm(t, wrongClient, env.srv.URL+"/invites/accept", map[string]string{
			"_csrfToken": csrfFromBody(t, wrongHTML),
			"token":      rawToken,
		})
		if wrongResp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: wrong user accept = %d, want 403", dialect, wrongResp.StatusCode)
		}

		// 6. Verify Carol's email, then accept via POST WITH tampered role=owner; receives server-side role=member.
		users.Add(stubUser{id: "unverified-user", email: "carol@example.com", verified: true})
		_, acceptHTML := doGet(t, carolClient, env.srv.URL+"/invites/accept?token="+url.QueryEscape(rawToken))
		acceptCSRF := csrfFromBody(t, acceptHTML)
		accResp, accBody := doPostForm(t, carolClient, env.srv.URL+"/invites/accept", map[string]string{
			"_csrfToken": acceptCSRF,
			"token":      rawToken,
			"role":       tenancy.RoleOwner, // tamper attempt!
		})
		if accResp.StatusCode != http.StatusFound || accResp.Header.Get("Location") != "/w/invite-corp" {
			t.Fatalf("%s: POST /invites/accept = %d Location=%q body=%s", dialect, accResp.StatusCode, accResp.Header.Get("Location"), accBody)
		}
		role, err := env.plug.WorkspaceRole(ctx, ws.ID, "unverified-user")
		if err != nil || role != tenancy.RoleMember {
			t.Fatalf("%s: accepted role = (%q, %v), want member (must ignore form tamper)", dialect, role, err)
		}

		// 7. Replaying consumed invite fails with 400 Bad Request / ErrInvalidOrExpiredInvite.
		replayResp, _ := doPostForm(t, carolClient, env.srv.URL+"/invites/accept", map[string]string{
			"_csrfToken": acceptCSRF,
			"token":      rawToken,
		})
		if replayResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: replay POST /invites/accept = %d, want 400", dialect, replayResp.StatusCode)
		}

		// 8. Expired invite fails cleanly.
		users.Add(stubUser{id: "dave", email: "dave@example.com", verified: true})
		expTok, _, err := env.plug.Store().CreateInvite(ctx, ws.ID, "owner-1", "dave@example.com", tenancy.RoleMember, time.Hour)
		if err != nil {
			t.Fatalf("%s: CreateInvite expired test: %v", dialect, err)
		}
		env.setClock(time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC))
		if _, _, _, err := env.plug.Store().AcceptInvite(ctx, "dave", expTok); !errors.Is(err, tenancy.ErrInvalidOrExpiredInvite) {
			t.Fatalf("%s: expired AcceptInvite err = %v, want ErrInvalidOrExpiredInvite", dialect, err)
		}
	})
}

func TestRBACLastOwnerGuardAndSeatLimitMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		users := newStubUserDirectory(
			stubUser{id: "owner-1", email: "owner@example.com", verified: true},
			stubUser{id: "admin-1", email: "admin@example.com", verified: true},
			stubUser{id: "member-1", email: "member@example.com", verified: true},
			stubUser{id: "extra-1", email: "extra1@example.com", verified: true},
			stubUser{id: "extra-2", email: "extra2@example.com", verified: true},
		)
		mem := mailer.NewMemoryTransport()

		var (
			limitMu sync.RWMutex
			maxSeat = tenancy.UnlimitedSeats
		)
		seatHook := func(_ context.Context, _ string) (int, error) {
			limitMu.RLock()
			defer limitMu.RUnlock()
			return maxSeat, nil
		}
		setSeatLimit := func(n int) {
			limitMu.Lock()
			maxSeat = n
			limitMu.Unlock()
		}

		env := setupStandaloneTenancyEnv(t, dsn, users, mem, seatHook)

		ws, ownerMem, err := env.plug.Store().CreateWorkspace(ctx, "owner-1", "RBAC Corp", "rbac-corp")
		if err != nil {
			t.Fatalf("%s: CreateWorkspace: %v", dialect, err)
		}

		// Last-Owner Guard blocks demoting or removing sole owner in Store and HTTP (422).
		if _, err := env.plug.Store().UpdateMemberRole(ctx, ws.ID, "owner-1", tenancy.RoleAdmin); !errors.Is(err, tenancy.ErrLastOwner) {
			t.Fatalf("%s: Store.UpdateMemberRole last owner err = %v, want ErrLastOwner", dialect, err)
		}
		if err := env.plug.Store().RemoveMember(ctx, ws.ID, "owner-1"); !errors.Is(err, tenancy.ErrLastOwner) {
			t.Fatalf("%s: Store.RemoveMember last owner err = %v, want ErrLastOwner", dialect, err)
		}

		ownerClient := newUserClient(t, env.srv.URL, "owner-1")
		_, ownerMemHTML := doGet(t, ownerClient, env.srv.URL+"/w/rbac-corp/members")
		ownerCSRF := csrfFromBody(t, ownerMemHTML)

		demoteResp, _ := doPostForm(t, ownerClient, env.srv.URL+"/w/rbac-corp/members/"+ownerMem.ID+"/role", map[string]string{
			"_csrfToken": ownerCSRF,
			"role":       tenancy.RoleAdmin,
		})
		if demoteResp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("%s: HTTP demote last owner = %d, want 422", dialect, demoteResp.StatusCode)
		}
		removeSelfResp, _ := doPostForm(t, ownerClient, env.srv.URL+"/w/rbac-corp/members/"+ownerMem.ID+"/remove", map[string]string{
			"_csrfToken": ownerCSRF,
		})
		if removeSelfResp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("%s: HTTP remove last owner = %d, want 422", dialect, removeSelfResp.StatusCode)
		}

		// Add admin-1 and member-1 via invites.
		admTok, _, err := env.plug.Store().CreateInvite(ctx, ws.ID, "owner-1", "admin@example.com", tenancy.RoleAdmin, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		_, admMem, _, err := env.plug.Store().AcceptInvite(ctx, "admin-1", admTok)
		if err != nil {
			t.Fatal(err)
		}
		memTok, _, err := env.plug.Store().CreateInvite(ctx, ws.ID, "owner-1", "member@example.com", tenancy.RoleMember, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		_, m1Mem, _, err := env.plug.Store().AcceptInvite(ctx, "member-1", memTok)
		if err != nil {
			t.Fatal(err)
		}

		// Member RBAC: cannot invite, cannot change roles, cannot remove others -> 403; CAN leave workspace.
		memberClient := newUserClient(t, env.srv.URL, "member-1")
		_, memberHTML := doGet(t, memberClient, env.srv.URL+"/w/rbac-corp/members")
		memberCSRF := csrfFromBody(t, memberHTML)

		if r, _ := doPostForm(t, memberClient, env.srv.URL+"/w/rbac-corp/invites", map[string]string{
			"_csrfToken": memberCSRF, "email": "extra1@example.com", "role": tenancy.RoleMember,
		}); r.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: member invite = %d, want 403", dialect, r.StatusCode)
		}
		if r, _ := doPostForm(t, memberClient, env.srv.URL+"/w/rbac-corp/members/"+admMem.ID+"/role", map[string]string{
			"_csrfToken": memberCSRF, "role": tenancy.RoleMember,
		}); r.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: member role change = %d, want 403", dialect, r.StatusCode)
		}
		if r, _ := doPostForm(t, memberClient, env.srv.URL+"/w/rbac-corp/members/"+admMem.ID+"/remove", map[string]string{
			"_csrfToken": memberCSRF,
		}); r.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: member remove other = %d, want 403", dialect, r.StatusCode)
		}
		if r, _ := doPostForm(t, memberClient, env.srv.URL+"/w/rbac-corp/members/"+m1Mem.ID+"/remove", map[string]string{
			"_csrfToken": memberCSRF,
		}); r.StatusCode != http.StatusFound || r.Header.Get("Location") != "/workspaces" {
			t.Fatalf("%s: member self leave = %d Location=%q, want 302 /workspaces", dialect, r.StatusCode, r.Header.Get("Location"))
		}

		// Admin RBAC: can invite member, remove member; CANNOT invite/promote/remove owner (403).
		adminClient := newUserClient(t, env.srv.URL, "admin-1")
		_, adminHTML := doGet(t, adminClient, env.srv.URL+"/w/rbac-corp/members")
		adminCSRF := csrfFromBody(t, adminHTML)

		if r, _ := doPostForm(t, adminClient, env.srv.URL+"/w/rbac-corp/invites", map[string]string{
			"_csrfToken": adminCSRF, "email": "extra1@example.com", "role": tenancy.RoleOwner,
		}); r.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: admin invite owner = %d, want 403", dialect, r.StatusCode)
		}
		if r, _ := doPostForm(t, adminClient, env.srv.URL+"/w/rbac-corp/members/"+ownerMem.ID+"/role", map[string]string{
			"_csrfToken": adminCSRF, "role": tenancy.RoleMember,
		}); r.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: admin demote owner = %d, want 403", dialect, r.StatusCode)
		}
		if r, _ := doPostForm(t, adminClient, env.srv.URL+"/w/rbac-corp/members/"+ownerMem.ID+"/remove", map[string]string{
			"_csrfToken": adminCSRF,
		}); r.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: admin remove owner = %d, want 403", dialect, r.StatusCode)
		}
		// Admin invites member-1 back as member, accepts, then admin removes member.
		if r, _ := doPostForm(t, adminClient, env.srv.URL+"/w/rbac-corp/invites", map[string]string{
			"_csrfToken": adminCSRF, "email": "member@example.com", "role": tenancy.RoleMember,
		}); r.StatusCode != http.StatusFound {
			t.Fatalf("%s: admin invite member = %d, want 302", dialect, r.StatusCode)
		}
		_, _ = jobs.RunAllPending(ctx, env.conn, env.reg)
		reTok := extractInviteToken(t, mem.Last())
		_, reMem, _, err := env.plug.Store().AcceptInvite(ctx, "member-1", reTok)
		if err != nil {
			t.Fatal(err)
		}
		if r, _ := doPostForm(t, adminClient, env.srv.URL+"/w/rbac-corp/members/"+reMem.ID+"/remove", map[string]string{
			"_csrfToken": adminCSRF,
		}); r.StatusCode != http.StatusFound {
			t.Fatalf("%s: admin remove member = %d, want 302", dialect, r.StatusCode)
		}

		// Owner promotes admin-1 to owner, THEN demoting/removing owner-1 succeeds!
		if r, _ := doPostForm(t, ownerClient, env.srv.URL+"/w/rbac-corp/members/"+admMem.ID+"/role", map[string]string{
			"_csrfToken": ownerCSRF, "role": tenancy.RoleOwner,
		}); r.StatusCode != http.StatusFound {
			t.Fatalf("%s: promote second owner = %d, want 302", dialect, r.StatusCode)
		}
		if r, _ := doPostForm(t, ownerClient, env.srv.URL+"/w/rbac-corp/members/"+ownerMem.ID+"/role", map[string]string{
			"_csrfToken": ownerCSRF, "role": tenancy.RoleMember,
		}); r.StatusCode != http.StatusFound {
			t.Fatalf("%s: demote first owner after second owner exists = %d, want 302", dialect, r.StatusCode)
		}

		// Seat limit hook check: SeatLimit = 2 on a workspace with 1 owner + 1 pending invite blocks 3rd seat.
		seatWS, _, err := env.plug.Store().CreateWorkspace(ctx, "owner-1", "Capped Org", "capped-org")
		if err != nil {
			t.Fatal(err)
		}
		setSeatLimit(2)
		pendingTok, _, err := env.plug.Store().CreateInvite(ctx, seatWS.ID, "owner-1", "extra1@example.com", tenancy.RoleMember, time.Hour)
		if err != nil {
			t.Fatalf("%s: 2nd seat (pending invite) failed: %v", dialect, err)
		}
		if _, _, err := env.plug.Store().CreateInvite(ctx, seatWS.ID, "owner-1", "extra2@example.com", tenancy.RoleMember, time.Hour); !errors.Is(err, tenancy.ErrSeatLimitReached) {
			t.Fatalf("%s: 3rd seat invite err = %v, want ErrSeatLimitReached", dialect, err)
		}
		// HTTP invite also returns 422 when at seat limit.
		_, cappedHTML := doGet(t, ownerClient, env.srv.URL+"/w/capped-org/members")
		if r, _ := doPostForm(t, ownerClient, env.srv.URL+"/w/capped-org/invites", map[string]string{
			"_csrfToken": csrfFromBody(t, cappedHTML), "email": "extra2@example.com", "role": tenancy.RoleMember,
		}); r.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("%s: HTTP invite at seat limit = %d, want 422", dialect, r.StatusCode)
		}
		// Accepting the already-reserved pending invite up to limit 2 succeeds, and a subsequent invite still fails.
		if _, _, _, err := env.plug.Store().AcceptInvite(ctx, "extra-1", pendingTok); err != nil {
			t.Fatalf("%s: AcceptInvite up to limit 2 failed: %v", dialect, err)
		}
		if _, _, err := env.plug.Store().CreateInvite(ctx, seatWS.ID, "owner-1", "extra2@example.com", tenancy.RoleMember, time.Hour); !errors.Is(err, tenancy.ErrSeatLimitReached) {
			t.Fatalf("%s: post-accept 3rd seat err = %v, want ErrSeatLimitReached", dialect, err)
		}
	})
}

func TestScopedScaffoldIsolationMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		users := newStubUserDirectory(
			stubUser{id: "user-a", email: "alice@example.com", verified: true},
			stubUser{id: "user-b", email: "bob@example.com", verified: true},
		)
		mem := mailer.NewMemoryTransport()
		env := setupStandaloneTenancyEnv(t, dsn, users, mem, nil)

		meta, hasMeta := env.scaffold.ScaffoldMetadata()
		if !hasMeta || !meta.HasScopeQuery || !meta.HasAuthorize || !meta.HasBeforeMarshal || !meta.HasAssociationOptions {
			t.Fatalf("%s: unexpected ScaffoldMetadata: has=%v meta=%+v", dialect, hasMeta, meta)
		}

		two, err := tenancy.SeedTwoWorkspaces(ctx, env.conn, "user-a", "user-b")
		if err != nil {
			t.Fatal(err)
		}

		catA := &scopedCategory{ID: utility.UUID(), WorkspaceID: two.Alpha.ID, Name: "Alpha Category"}
		catB := &scopedCategory{ID: utility.UUID(), WorkspaceID: two.Beta.ID, Name: "Beta Category"}
		if _, err := env.categories.Save(ctx, catA); err != nil {
			t.Fatal(err)
		}
		if _, err := env.categories.Save(ctx, catB); err != nil {
			t.Fatal(err)
		}

		projA := &scopedProject{ID: utility.UUID(), WorkspaceID: two.Alpha.ID, CategoryID: catA.ID, Name: "Alpha Secret"}
		projB := &scopedProject{ID: utility.UUID(), WorkspaceID: two.Beta.ID, CategoryID: catB.ID, Name: "Beta Secret"}
		if _, err := env.projects.Save(ctx, projA); err != nil {
			t.Fatal(err)
		}
		if _, err := env.projects.Save(ctx, projB); err != nil {
			t.Fatal(err)
		}

		// Fail-closed checks without tenant context.
		if _, err := env.scaffold.ScopeQuery(ctx, nil, env.projects.Find()); !errors.Is(err, tenancy.ErrMissingTenant) {
			t.Fatalf("%s: ScopeQuery without tenant err = %v, want ErrMissingTenant", dialect, err)
		}
		if err := env.scaffold.Authorize(ctx, nil, "index", nil); !errors.Is(err, tenancy.ErrMissingTenant) {
			t.Fatalf("%s: Authorize without tenant err = %v, want ErrMissingTenant", dialect, err)
		}
		if err := env.scaffold.BeforeMarshal(ctx, nil, "add", map[string]any{}); !errors.Is(err, tenancy.ErrMissingTenant) {
			t.Fatalf("%s: BeforeMarshal without tenant err = %v, want ErrMissingTenant", dialect, err)
		}

		clientA := newUserClient(t, env.srv.URL, "user-a")

		// Mounting outside tenant middleware fails closed (403 Forbidden).
		if r, _ := doGet(t, clientA, env.srv.URL+"/unscoped-projects"); r.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: unscoped route without tenant = %d, want 403", dialect, r.StatusCode)
		}

		// Index lists ONLY Alpha projects.
		rIdx, idxBody := doGet(t, clientA, env.srv.URL+"/w/alpha/projects")
		if rIdx.StatusCode != http.StatusOK {
			t.Fatalf("%s: GET /w/alpha/projects = %d body=%s", dialect, rIdx.StatusCode, idxBody)
		}
		if !strings.Contains(idxBody, "Alpha Secret") || strings.Contains(idxBody, "Beta Secret") {
			t.Fatalf("%s: scoped index leaked or omitted rows:\n%s", dialect, idxBody)
		}

		// Cross-tenant view / edit / delete on Beta project ID return 404 Not Found and never mutate Beta.
		for _, urlPath := range []string{
			"/w/alpha/projects/view/" + projB.ID,
			"/w/alpha/projects/edit/" + projB.ID,
		} {
			if r, _ := doGet(t, clientA, env.srv.URL+urlPath); r.StatusCode != http.StatusNotFound {
				t.Fatalf("%s: cross-tenant GET %s = %d, want 404", dialect, urlPath, r.StatusCode)
			}
		}

		_, addFormBody := doGet(t, clientA, env.srv.URL+"/w/alpha/projects/add")
		csrfA := csrfFromBody(t, addFormBody)
		// Scoped category select must contain Alpha Category and NOT Beta Category.
		if !strings.Contains(addFormBody, "Alpha Category") || strings.Contains(addFormBody, "Beta Category") {
			t.Fatalf("%s: AssociationOptions leaked cross-tenant category:\n%s", dialect, addFormBody)
		}

		if r, _ := doPostForm(t, clientA, env.srv.URL+"/w/alpha/projects/delete/"+projB.ID, map[string]string{
			"_csrfToken": csrfA,
		}); r.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: cross-tenant delete = %d, want 404", dialect, r.StatusCode)
		}
		stillBeta, err := env.projects.Get(ctx, projB.ID)
		if err != nil || stillBeta.Name != "Beta Secret" {
			t.Fatalf("%s: Beta project mutated: (%+v, %v)", dialect, stillBeta, err)
		}

		// Cross-tenant category FK submission is rejected by scoped AssociationOptions.
		rBadCat, badCatBody := doPostForm(t, clientA, env.srv.URL+"/w/alpha/projects/add", map[string]string{
			"_csrfToken":   csrfA,
			"workspace_id": two.Beta.ID,
			"category_id":  catB.ID,
			"name":         "Forbidden Cross-Tenant FK",
		})
		if rBadCat.StatusCode == http.StatusFound || strings.Contains(badCatBody, "has been saved") {
			t.Fatalf("%s: cross-tenant category_id should not save: status=%d", dialect, rBadCat.StatusCode)
		}

		// Spoofing workspace_id=beta on POST add still stamps workspace_id=alpha via BeforeMarshal.
		rGood, goodBody := doPostForm(t, clientA, env.srv.URL+"/w/alpha/projects/add", map[string]string{
			"_csrfToken":   csrfA,
			"workspace_id": two.Beta.ID, // spoofed!
			"category_id":  catA.ID,
			"name":         "Alpha Created",
		})
		if rGood.StatusCode != http.StatusFound {
			t.Fatalf("%s: valid POST add = %d body=%s", dialect, rGood.StatusCode, goodBody)
		}
		created, err := env.projects.Find().Where(map[string]any{"ScopedProjects.name": "Alpha Created"}).First(ctx)
		if err != nil || created == nil {
			t.Fatalf("%s: find created project: (%+v, %v)", dialect, created, err)
		}
		if created.WorkspaceID != two.Alpha.ID {
			t.Fatalf("%s: BeforeMarshal did not stamp workspace_id=%q, got %q", dialect, two.Alpha.ID, created.WorkspaceID)
		}
	})
}

func TestWorkspacePolicyRBAC(t *testing.T) {
	ws := &tenancy.Workspace{ID: "ws-1", Slug: "alpha", Name: "Alpha"}
	ownerCtx := tenancy.WithTenant(context.Background(), ws, &tenancy.Membership{ID: "m-1", WorkspaceID: "ws-1", UserID: "u-1", Role: tenancy.RoleOwner})
	adminCtx := tenancy.WithTenant(context.Background(), ws, &tenancy.Membership{ID: "m-2", WorkspaceID: "ws-1", UserID: "u-2", Role: tenancy.RoleAdmin})
	memberCtx := tenancy.WithTenant(context.Background(), ws, &tenancy.Membership{ID: "m-3", WorkspaceID: "ws-1", UserID: "u-3", Role: tenancy.RoleMember})

	ownerTarget := &tenancy.Membership{ID: "m-1", WorkspaceID: "ws-1", UserID: "u-1", Role: tenancy.RoleOwner}
	memberTarget := &tenancy.Membership{ID: "m-3", WorkspaceID: "ws-1", UserID: "u-3", Role: tenancy.RoleMember}

	svc := authorization.NewAuthorizationService(authorization.ResolverFunc(func(_ context.Context, _ any) (authorization.Policy, error) {
		return tenancy.DefaultPolicy, nil
	}))

	assertAllowed := func(ctx context.Context, action string, resource any, want bool, args ...any) {
		t.Helper()
		got, err := svc.Can(ctx, nil, action, resource, args...)
		if err != nil {
			t.Fatalf("Can(%s): %v", action, err)
		}
		if got != want {
			t.Fatalf("Can(%s) = %v, want %v", action, got, want)
		}
	}

	assertAllowed(ownerCtx, "billing", ws, true)
	assertAllowed(adminCtx, "billing", ws, false)
	assertAllowed(adminCtx, "workspace.settings.view", ws, true)
	assertAllowed(memberCtx, "workspace.settings.view", ws, false)
	assertAllowed(memberCtx, "workspace.read", ws, true)
	assertAllowed(adminCtx, "invite.create", ws, true, tenancy.RoleMember)
	assertAllowed(adminCtx, "invite.create", ws, false, tenancy.RoleOwner)
	assertAllowed(adminCtx, "member.remove", ownerTarget, false)
	assertAllowed(adminCtx, "member.remove", memberTarget, true)
	assertAllowed(memberCtx, "member.remove", memberTarget, true)
	assertAllowed(memberCtx, "member.remove", ownerTarget, false)
	assertAllowed(context.Background(), "workspace.read", ws, false)
}

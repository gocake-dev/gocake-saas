package tenancy_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	extraCfg ...func(*tenancy.Config),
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
	cfg := tenancy.Config{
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
	}
	for _, fn := range extraCfg {
		if fn != nil {
			fn(&cfg)
		}
	}
	plug := tenancy.New(cfg)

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
	projectsScaffold.Writes = scaffold.AllowAllWrites
	projectsScaffold.FormFields = []string{"name", "category_id"}
	categoriesScaffold := tenancy.Scoped[scopedCategory](categories, "workspace_id", nil)
	categoriesScaffold.Writes = scaffold.AllowAllWrites
	categoriesScaffold.FormFields = []string{"name"}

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
	return doGetWithHeaders(t, cl, target, nil)
}

func doGetWithHeaders(t *testing.T, cl *http.Client, target string, headers map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := cl.Do(req)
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
	return doPostFormWithHeaders(t, cl, target, vals, nil)
}

func doPostFormWithHeaders(t *testing.T, cl *http.Client, target string, vals map[string]string, headers map[string]string) (*http.Response, string) {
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
	for k, v := range headers {
		req.Header.Set(k, v)
	}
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
		if _, err := env.plug.Store().UpdateMemberRole(ctx, ws.ID, "owner-1", "owner-1", tenancy.RoleAdmin); !errors.Is(err, tenancy.ErrLastOwner) {
			t.Fatalf("%s: Store.UpdateMemberRole last owner err = %v, want ErrLastOwner", dialect, err)
		}
		if err := env.plug.Store().RemoveMember(ctx, ws.ID, "owner-1", "owner-1"); !errors.Is(err, tenancy.ErrLastOwner) {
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

		// Store-level RBAC re-verification inside workspace-locked tx (eliminates TOCTOU).
		if _, err := env.plug.Store().UpdateMemberRole(ctx, ws.ID, "admin-1", "owner-1", tenancy.RoleMember); !errors.Is(err, tenancy.ErrForbidden) {
			t.Fatalf("%s: Store.UpdateMemberRole by admin err = %v, want ErrForbidden", dialect, err)
		}
		if err := env.plug.Store().RemoveMember(ctx, ws.ID, "admin-1", "owner-1"); !errors.Is(err, tenancy.ErrForbidden) {
			t.Fatalf("%s: Store.RemoveMember owner by admin err = %v, want ErrForbidden", dialect, err)
		}
		if err := env.plug.Store().RemoveMember(ctx, ws.ID, "removed-user", "admin-1"); !errors.Is(err, tenancy.ErrForbidden) {
			t.Fatalf("%s: Store.RemoveMember by non-member err = %v, want ErrForbidden", dialect, err)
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

		// Cross-tenant view / edit / delete on Beta project ID return 404 Not Found
		// with IDENTICAL status and response body as nonexistent IDs (both HTML and JSON),
		// and never mutate Beta.
		missingID := utility.UUID()
		for _, ep := range []struct {
			prefix string
		}{
			{prefix: "/w/alpha/projects/view/"},
			{prefix: "/w/alpha/projects/edit/"},
		} {
			rMissingHTML, bodyMissingHTML := doGet(t, clientA, env.srv.URL+ep.prefix+missingID)
			rForeignHTML, bodyForeignHTML := doGet(t, clientA, env.srv.URL+ep.prefix+projB.ID)
			if rMissingHTML.StatusCode != http.StatusNotFound || rForeignHTML.StatusCode != http.StatusNotFound {
				t.Fatalf("%s: %s HTML status missing=%d foreign=%d, want 404", dialect, ep.prefix, rMissingHTML.StatusCode, rForeignHTML.StatusCode)
			}
			normMissingHTML := strings.ReplaceAll(bodyMissingHTML, missingID, "{id}")
			normForeignHTML := strings.ReplaceAll(bodyForeignHTML, projB.ID, "{id}")
			if normMissingHTML != normForeignHTML {
				t.Fatalf("%s: %s HTML 404 body mismatch:\n--- missing ---\n%s\n--- foreign ---\n%s", dialect, ep.prefix, normMissingHTML, normForeignHTML)
			}

			jsonHdr := map[string]string{"Accept": "application/json"}
			rMissingJSON, bodyMissingJSON := doGetWithHeaders(t, clientA, env.srv.URL+ep.prefix+missingID, jsonHdr)
			rForeignJSON, bodyForeignJSON := doGetWithHeaders(t, clientA, env.srv.URL+ep.prefix+projB.ID, jsonHdr)
			if rMissingJSON.StatusCode != http.StatusNotFound || rForeignJSON.StatusCode != http.StatusNotFound {
				t.Fatalf("%s: %s JSON status missing=%d foreign=%d, want 404", dialect, ep.prefix, rMissingJSON.StatusCode, rForeignJSON.StatusCode)
			}
			if bodyMissingJSON != bodyForeignJSON {
				t.Fatalf("%s: %s JSON 404 body mismatch: missing=%s foreign=%s", dialect, ep.prefix, bodyMissingJSON, bodyForeignJSON)
			}
			var errPayload map[string]any
			if err := json.Unmarshal([]byte(bodyForeignJSON), &errPayload); err != nil || errPayload["error"] == nil {
				t.Fatalf("%s: %s expected JSON error shape, got %s (%v)", dialect, ep.prefix, bodyForeignJSON, err)
			}
		}

		_, addFormBody := doGet(t, clientA, env.srv.URL+"/w/alpha/projects/add")
		csrfA := csrfFromBody(t, addFormBody)
		// Scoped category select must contain Alpha Category and NOT Beta Category.
		if !strings.Contains(addFormBody, "Alpha Category") || strings.Contains(addFormBody, "Beta Category") {
			t.Fatalf("%s: AssociationOptions leaked cross-tenant category:\n%s", dialect, addFormBody)
		}

		rDelMissing, bodyDelMissing := doPostForm(t, clientA, env.srv.URL+"/w/alpha/projects/delete/"+missingID, map[string]string{
			"_csrfToken": csrfA,
		})
		rDelForeign, bodyDelForeign := doPostForm(t, clientA, env.srv.URL+"/w/alpha/projects/delete/"+projB.ID, map[string]string{
			"_csrfToken": csrfA,
		})
		if rDelMissing.StatusCode != http.StatusNotFound || rDelForeign.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: delete status missing=%d foreign=%d, want 404", dialect, rDelMissing.StatusCode, rDelForeign.StatusCode)
		}
		if strings.ReplaceAll(bodyDelMissing, missingID, "{id}") != strings.ReplaceAll(bodyDelForeign, projB.ID, "{id}") {
			t.Fatalf("%s: delete HTML 404 body mismatch:\nmissing=%s\nforeign=%s", dialect, bodyDelMissing, bodyDelForeign)
		}
		rDelMissingJSON, bodyDelMissingJSON := doPostFormWithHeaders(t, clientA, env.srv.URL+"/w/alpha/projects/delete/"+missingID, map[string]string{
			"_csrfToken": csrfA,
		}, map[string]string{"Accept": "application/json"})
		rDelForeignJSON, bodyDelForeignJSON := doPostFormWithHeaders(t, clientA, env.srv.URL+"/w/alpha/projects/delete/"+projB.ID, map[string]string{
			"_csrfToken": csrfA,
		}, map[string]string{"Accept": "application/json"})
		if rDelMissingJSON.StatusCode != http.StatusNotFound || rDelForeignJSON.StatusCode != http.StatusNotFound || bodyDelMissingJSON != bodyDelForeignJSON {
			t.Fatalf("%s: delete JSON 404 mismatch: missing=(%d,%s) foreign=(%d,%s)", dialect, rDelMissingJSON.StatusCode, bodyDelMissingJSON, rDelForeignJSON.StatusCode, bodyDelForeignJSON)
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

func TestInviteRevocationAndInviterAuthorityMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		users := newStubUserDirectory(
			stubUser{id: "owner-1", email: "owner1@example.com", verified: true},
			stubUser{id: "owner-2", email: "owner2@example.com", verified: true},
			stubUser{id: "admin-1", email: "admin1@example.com", verified: true},
			stubUser{id: "invitee-1", email: "invitee1@example.com", verified: true},
			stubUser{id: "invitee-2", email: "invitee2@example.com", verified: true},
			stubUser{id: "invitee-3", email: "invitee3@example.com", verified: true},
			stubUser{id: "other-owner", email: "other@example.com", verified: true},
		)
		mem := mailer.NewMemoryTransport()
		env := setupStandaloneTenancyEnv(t, dsn, users, mem, nil)

		wsA, _, err := env.plug.Store().CreateWorkspace(ctx, "owner-1", "Revoke Alpha", "revoke-alpha")
		if err != nil {
			t.Fatalf("%s: CreateWorkspace A: %v", dialect, err)
		}
		wsB, _, err := env.plug.Store().CreateWorkspace(ctx, "other-owner", "Revoke Beta", "revoke-beta")
		if err != nil {
			t.Fatalf("%s: CreateWorkspace B: %v", dialect, err)
		}

		// Add owner-2 and admin-1 to wsA.
		o2Tok, _, err := env.plug.Store().CreateInvite(ctx, wsA.ID, "owner-1", "owner2@example.com", tenancy.RoleOwner, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := env.plug.Store().AcceptInvite(ctx, "owner-2", o2Tok); err != nil {
			t.Fatal(err)
		}
		a1Tok, _, err := env.plug.Store().CreateInvite(ctx, wsA.ID, "owner-1", "admin1@example.com", tenancy.RoleAdmin, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := env.plug.Store().AcceptInvite(ctx, "admin-1", a1Tok); err != nil {
			t.Fatal(err)
		}

		// 1. Removed owner/admin's previously issued invite CANNOT be accepted anymore.
		adminIssuedTok, _, err := env.plug.Store().CreateInvite(ctx, wsA.ID, "admin-1", "invitee1@example.com", tenancy.RoleMember, time.Hour)
		if err != nil {
			t.Fatalf("%s: admin CreateInvite: %v", dialect, err)
		}
		ownerIssuedAdminTok, _, err := env.plug.Store().CreateInvite(ctx, wsA.ID, "owner-2", "invitee2@example.com", tenancy.RoleAdmin, time.Hour)
		if err != nil {
			t.Fatalf("%s: owner-2 CreateInvite: %v", dialect, err)
		}

		// Remove admin-1 and demote owner-2 -> admin.
		if err := env.plug.Store().RemoveMember(ctx, wsA.ID, "owner-1", "admin-1"); err != nil {
			t.Fatalf("%s: remove admin-1: %v", dialect, err)
		}
		if _, err := env.plug.Store().UpdateMemberRole(ctx, wsA.ID, "owner-1", "owner-2", tenancy.RoleAdmin); err != nil {
			t.Fatalf("%s: demote owner-2: %v", dialect, err)
		}

		// Neither invite can be accepted (both fail in Store and HTTP 400).
		if _, _, _, err := env.plug.Store().AcceptInvite(ctx, "invitee-1", adminIssuedTok); !errors.Is(err, tenancy.ErrInviteRevoked) {
			t.Fatalf("%s: removed admin invite accept err = %v, want ErrInviteRevoked", dialect, err)
		}
		if isMem, err := env.plug.IsMember(ctx, wsA.ID, "invitee-1"); err != nil || isMem {
			t.Fatalf("%s: invitee-1 should not become member: (%v, %v)", dialect, isMem, err)
		}
		if _, _, _, err := env.plug.Store().AcceptInvite(ctx, "invitee-2", ownerIssuedAdminTok); !errors.Is(err, tenancy.ErrInviteRevoked) {
			t.Fatalf("%s: demoted owner admin-role invite accept err = %v, want ErrInviteRevoked", dialect, err)
		}
		invitee2Client := newUserClient(t, env.srv.URL, "invitee-2")
		_, accHTML := doGet(t, invitee2Client, env.srv.URL+"/invites/accept?token="+url.QueryEscape(ownerIssuedAdminTok))
		accResp, _ := doPostForm(t, invitee2Client, env.srv.URL+"/invites/accept", map[string]string{
			"_csrfToken": csrfFromBody(t, accHTML),
			"token":      ownerIssuedAdminTok,
		})
		if accResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: HTTP accept of demoted inviter's invite = %d, want 400", dialect, accResp.StatusCode)
		}
		if isMem, err := env.plug.IsMember(ctx, wsA.ID, "invitee-2"); err != nil || isMem {
			t.Fatalf("%s: invitee-2 should not become member: (%v, %v)", dialect, isMem, err)
		}

		// 2. Owner revokes a pending invite via POST /w/{slug}/invites/{id}/revoke;
		//    foreign workspace invite ID returns 404.
		ownerClient := newUserClient(t, env.srv.URL, "owner-1")
		_, membersHTML := doGet(t, ownerClient, env.srv.URL+"/w/revoke-alpha/members")
		csrfOwner := csrfFromBody(t, membersHTML)
		if resp, _ := doPostForm(t, ownerClient, env.srv.URL+"/w/revoke-alpha/invites", map[string]string{
			"_csrfToken": csrfOwner,
			"email":      "invitee3@example.com",
			"role":       tenancy.RoleMember,
		}); resp.StatusCode != http.StatusFound {
			t.Fatalf("%s: create invite via HTTP = %d, want 302", dialect, resp.StatusCode)
		}
		if _, err := jobs.RunAllPending(ctx, env.conn, env.reg); err != nil {
			t.Fatal(err)
		}
		revokedTok := extractInviteToken(t, mem.Last())
		invRec, err := env.plug.Store().FindInviteByToken(ctx, revokedTok)
		if err != nil || invRec == nil {
			t.Fatalf("%s: FindInviteByToken: (%+v, %v)", dialect, invRec, err)
		}

		// Members page renders a CSRF-protected PostButton form without inline scripts/onclick.
		_, memWithInvHTML := doGet(t, ownerClient, env.srv.URL+"/w/revoke-alpha/members")
		expectedAction := "/w/revoke-alpha/invites/" + invRec.ID + "/revoke"
		if !strings.Contains(memWithInvHTML, expectedAction) {
			t.Fatalf("%s: members.html missing revoke PostButton for %s:\n%s", dialect, expectedAction, memWithInvHTML)
		}
		if strings.Contains(memWithInvHTML, "<script") || strings.Contains(memWithInvHTML, "onclick=") {
			t.Fatalf("%s: members.html violates strict CSP:\n%s", dialect, memWithInvHTML)
		}

		// Foreign workspace invite created in wsB cannot be revoked from wsA (404).
		_, foreignInv, err := env.plug.Store().CreateInvite(ctx, wsB.ID, "other-owner", "foreign@example.com", tenancy.RoleMember, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if rForeign, _ := doPostForm(t, ownerClient, env.srv.URL+"/w/revoke-alpha/invites/"+foreignInv.ID+"/revoke", map[string]string{
			"_csrfToken": csrfFromBody(t, memWithInvHTML),
		}); rForeign.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: revoking foreign invite ID = %d, want 404", dialect, rForeign.StatusCode)
		}

		// Admin (demoted owner-2) CANNOT revoke an admin-role invite (403), CAN revoke member invite.
		admin2Client := newUserClient(t, env.srv.URL, "owner-2")
		_, admHTML := doGet(t, admin2Client, env.srv.URL+"/w/revoke-alpha/members")
		admCSRF := csrfFromBody(t, admHTML)
		_, admRoleInv, err := env.plug.Store().CreateInvite(ctx, wsA.ID, "owner-1", "adm-target@example.com", tenancy.RoleAdmin, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if rAdmDeny, _ := doPostForm(t, admin2Client, env.srv.URL+"/w/revoke-alpha/invites/"+admRoleInv.ID+"/revoke", map[string]string{
			"_csrfToken": admCSRF,
		}); rAdmDeny.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: admin revoke admin-invite = %d, want 403", dialect, rAdmDeny.StatusCode)
		}

		// Owner revokes invitee3's pending invite via HTTP POST.
		rRevoke, revBody := doPostForm(t, ownerClient, env.srv.URL+expectedAction, map[string]string{
			"_csrfToken": csrfFromBody(t, memWithInvHTML),
		})
		if rRevoke.StatusCode != http.StatusFound || rRevoke.Header.Get("Location") != "/w/revoke-alpha/members" {
			t.Fatalf("%s: owner revoke HTTP = %d Location=%q body=%s", dialect, rRevoke.StatusCode, rRevoke.Header.Get("Location"), revBody)
		}

		// Revoked invite can no longer be accepted, and repeating revoke returns 404.
		if _, _, _, err := env.plug.Store().AcceptInvite(ctx, "invitee-3", revokedTok); !errors.Is(err, tenancy.ErrInviteRevoked) {
			t.Fatalf("%s: accept revoked invite err = %v, want ErrInviteRevoked", dialect, err)
		}
		if rReRevoke, _ := doPostForm(t, ownerClient, env.srv.URL+expectedAction, map[string]string{
			"_csrfToken": csrfFromBody(t, memWithInvHTML),
		}); rReRevoke.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: re-revoke already revoked invite = %d, want 404", dialect, rReRevoke.StatusCode)
		}
	})
}

func TestInviteRelayAbuseThrottlingMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		users := newStubUserDirectory(
			stubUser{id: "owner-1", email: "owner1@example.com", verified: true},
			stubUser{id: "admin-1", email: "admin1@example.com", verified: true},
		)
		mem := mailer.NewMemoryTransport()
		env := setupStandaloneTenancyEnv(t, dsn, users, mem, nil, func(cfg *tenancy.Config) {
			cfg.MaxPendingInvites = 3
			cfg.MaxInvitesPerHour = 4
		})

		ws, _, err := env.plug.Store().CreateWorkspace(ctx, "owner-1", "Throttle Corp", "throttle-corp")
		if err != nil {
			t.Fatal(err)
		}
		// Second workspace owned by same user-id to verify per-inviter hourly window across workspaces.
		wsOther, _, err := env.plug.Store().CreateWorkspace(ctx, "owner-1", "Other Corp", "other-corp")
		if err != nil {
			t.Fatal(err)
		}

		ownerClient := newUserClient(t, env.srv.URL, "owner-1")
		_, memHTML := doGet(t, ownerClient, env.srv.URL+"/w/throttle-corp/members")
		csrfTok := csrfFromBody(t, memHTML)

		// 1. Duplicate (workspace, email) pending invite is rejected with ErrInviteAlreadyPending / 409 Conflict.
		if r, _ := doPostForm(t, ownerClient, env.srv.URL+"/w/throttle-corp/invites", map[string]string{
			"_csrfToken": csrfTok,
			"email":      "dup@example.com",
			"role":       tenancy.RoleMember,
		}); r.StatusCode != http.StatusFound {
			t.Fatalf("%s: 1st invite = %d, want 302", dialect, r.StatusCode)
		}
		rDup, dupBody := doPostForm(t, ownerClient, env.srv.URL+"/w/throttle-corp/invites", map[string]string{
			"_csrfToken": csrfTok,
			"email":      "DUP@example.com",
			"role":       tenancy.RoleMember,
		})
		if rDup.StatusCode != http.StatusConflict || !strings.Contains(dupBody, "already pending") {
			t.Fatalf("%s: duplicate invite = (%d, body=%s), want 409 with flash", dialect, rDup.StatusCode, dupBody)
		}

		// 2. MaxPendingInvites = 3 cap enforcement.
		if _, _, err := env.plug.Store().CreateInvite(ctx, ws.ID, "owner-1", "p2@example.com", tenancy.RoleMember, time.Hour); err != nil {
			t.Fatal(err)
		}
		_, inv3, err := env.plug.Store().CreateInvite(ctx, ws.ID, "owner-1", "p3@example.com", tenancy.RoleMember, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		rPendCap, pendBody := doPostForm(t, ownerClient, env.srv.URL+"/w/throttle-corp/invites", map[string]string{
			"_csrfToken": csrfTok,
			"email":      "p4@example.com",
			"role":       tenancy.RoleMember,
		})
		if rPendCap.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(pendBody, "pending invitation limit") {
			t.Fatalf("%s: over MaxPendingInvites = (%d, body=%s), want 422", dialect, rPendCap.StatusCode, pendBody)
		}

		// Revoking inv3 frees a pending slot (now 2 active pending invites),
		// AND brings total created in the last hour to 3 (so 1 more is allowed before hitting MaxInvitesPerHour=4).
		if err := env.plug.Store().RevokeInvite(ctx, ws.ID, "owner-1", inv3.ID); err != nil {
			t.Fatalf("%s: revoke inv3: %v", dialect, err)
		}
		if r4, _ := doPostForm(t, ownerClient, env.srv.URL+"/w/throttle-corp/invites", map[string]string{
			"_csrfToken": csrfTok,
			"email":      "p4@example.com",
			"role":       tenancy.RoleMember,
		}); r4.StatusCode != http.StatusFound {
			t.Fatalf("%s: 4th invite after revoke = %d, want 302", dialect, r4.StatusCode)
		}

		// 3. Revoking an active invite drops pending back to 2 (< MaxPendingInvites=3),
		//    yet CANNOT bypass the hourly sliding-window rate cap (MaxInvitesPerHour=4 -> 429 Too Many Requests).
		pendingList, err := env.plug.Store().ListPendingInvites(ctx, ws.ID)
		if err != nil || len(pendingList) != 3 {
			t.Fatalf("%s: ListPendingInvites = (%d, %v), want 3", dialect, len(pendingList), err)
		}
		if err := env.plug.Store().RevokeInvite(ctx, ws.ID, "owner-1", pendingList[0].ID); err != nil {
			t.Fatalf("%s: revoke pending invite: %v", dialect, err)
		}
		rRate, rateBody := doPostForm(t, ownerClient, env.srv.URL+"/w/throttle-corp/invites", map[string]string{
			"_csrfToken": csrfTok,
			"email":      "p5@example.com",
			"role":       tenancy.RoleMember,
		})
		if rRate.StatusCode != http.StatusTooManyRequests || !strings.Contains(rateBody, "Too many invitations") {
			t.Fatalf("%s: over MaxInvitesPerHour = (%d, body=%s), want 429", dialect, rRate.StatusCode, rateBody)
		}
		if _, _, err := env.plug.Store().CreateInvite(ctx, wsOther.ID, "owner-1", "cross-ws@example.com", tenancy.RoleMember, time.Hour); !errors.Is(err, tenancy.ErrInviteRateLimited) {
			t.Fatalf("%s: same inviter across wsOther err = %v, want ErrInviteRateLimited", dialect, err)
		}

		// Advancing clock by 61 minutes resets the 1-hour sliding window!
		env.setClock(time.Date(2026, 9, 1, 13, 1, 0, 0, time.UTC))
		if _, _, err := env.plug.Store().CreateInvite(ctx, wsOther.ID, "owner-1", "cross-ws@example.com", tenancy.RoleMember, time.Hour); err != nil {
			t.Fatalf("%s: invite after sliding window expiry err = %v", dialect, err)
		}
	})
}

func TestScopedAssociationOptionsFailClosedMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		conn := configureDefaultConn(t, dsn)
		src := migrations.NewSource()
		tenancy.RegisterMigrations(src)
		migrateTestDB(t, ctx, conn, src)

		if _, err := conn.Execute(ctx, `CREATE TABLE global_tags (id VARCHAR(64) PRIMARY KEY, name VARCHAR(120) NOT NULL)`); err != nil {
			t.Fatalf("%s: create global_tags: %v", dialect, err)
		}
		if _, err := conn.Execute(ctx, `CREATE TABLE scoped_items (id VARCHAR(64) PRIMARY KEY, workspace_id VARCHAR(64) NOT NULL, global_tag_id VARCHAR(64) NOT NULL, name VARCHAR(120) NOT NULL)`); err != nil {
			t.Fatalf("%s: create scoped_items: %v", dialect, err)
		}
		if _, err := conn.Insert(ctx, "global_tags", map[string]any{"id": "tag-1", "name": "Secret Global Tag"}, nil); err != nil {
			t.Fatal(err)
		}

		type globalTag struct {
			orm.Entity
			ID   string `json:"id" orm:"id"`
			Name string `json:"name" orm:"name"`
		}
		type scopedItem struct {
			orm.Entity
			ID          string     `json:"id" orm:"id"`
			WorkspaceID string     `json:"workspace_id" orm:"workspace_id"`
			GlobalTagID string     `json:"global_tag_id" orm:"global_tag_id"`
			Name        string     `json:"name" orm:"name"`
			GlobalTag   *globalTag `json:"global_tag,omitempty" orm:"global_tag"`
		}

		tagsTbl := orm.NewTable[globalTag](orm.TableConfig{
			Alias: "GlobalTags", Table: "global_tags", Connection: "default", PrimaryKey: []string{"id"}, DisplayField: []string{"name"},
		})
		itemsTbl := orm.NewTable[scopedItem](orm.TableConfig{
			Alias: "ScopedItems", Table: "scoped_items", Connection: "default", PrimaryKey: []string{"id"}, DisplayField: []string{"name"},
		})
		orm.AddBelongsTo(itemsTbl, "GlobalTags", tagsTbl, orm.BelongsToConfig{
			ForeignKey: []string{"global_tag_id"},
			Property:   "global_tag",
		})

		sc := tenancy.Scoped[scopedItem](itemsTbl, "workspace_id", nil)
		ws := &tenancy.Workspace{ID: "ws-1", Slug: "alpha", Name: "Alpha"}
		mem := &tenancy.Membership{ID: "m-1", WorkspaceID: "ws-1", UserID: "u-1", Role: tenancy.RoleOwner}
		tenantCtx := tenancy.WithTenant(ctx, ws, mem)

		opts, err := sc.AssociationOptions(tenantCtx, nil, "GlobalTags")
		if err != nil {
			t.Fatalf("%s: AssociationOptions err = %v", dialect, err)
		}
		if opts == nil || len(opts) != 0 {
			t.Fatalf("%s: expected non-nil empty []view.Option for unscoped target table, got %#v", dialect, opts)
		}
	})
}

func TestConcurrentOwnerRemovalAndSeatLimitMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		users := newStubUserDirectory(
			stubUser{id: "owner-1", email: "owner1@example.com", verified: true},
			stubUser{id: "owner-2", email: "owner2@example.com", verified: true},
			stubUser{id: "owner-3", email: "owner3@example.com", verified: true},
			stubUser{id: "owner-4", email: "owner4@example.com", verified: true},
		)
		mem := mailer.NewMemoryTransport()
		env := setupStandaloneTenancyEnv(t, dsn, users, mem, func(_ context.Context, _ string) (int, error) {
			return 3, nil
		})

		// 1. Concurrent mutual owner removal (owner-1 removes owner-2 while owner-2 removes owner-1).
		wsMutual, _, err := env.plug.Store().CreateWorkspace(ctx, "owner-1", "Mutual Corp", "mutual-corp")
		if err != nil {
			t.Fatal(err)
		}
		o2Tok, _, err := env.plug.Store().CreateInvite(ctx, wsMutual.ID, "owner-1", "owner2@example.com", tenancy.RoleOwner, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := env.plug.Store().AcceptInvite(ctx, "owner-2", o2Tok); err != nil {
			t.Fatal(err)
		}

		startMutual := make(chan struct{})
		mutualErrs := make([]error, 2)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-startMutual
			mutualErrs[0] = env.plug.Store().RemoveMember(ctx, wsMutual.ID, "owner-1", "owner-2")
		}()
		go func() {
			defer wg.Done()
			<-startMutual
			mutualErrs[1] = env.plug.Store().RemoveMember(ctx, wsMutual.ID, "owner-2", "owner-1")
		}()
		close(startMutual)
		wg.Wait()

		var mutualSuccess, mutualFail int
		for _, e := range mutualErrs {
			if e == nil {
				mutualSuccess++
			} else if errors.Is(e, tenancy.ErrLastOwner) || errors.Is(e, tenancy.ErrForbidden) {
				mutualFail++
			} else {
				t.Fatalf("%s: unexpected mutual removal error: %v", dialect, e)
			}
		}
		if mutualSuccess != 1 || mutualFail != 1 {
			t.Fatalf("%s: mutual removal results = %v, want 1 success + 1 failure", dialect, mutualErrs)
		}
		memsMutual, err := env.plug.Store().ListMemberships(ctx, wsMutual.ID)
		if err != nil {
			t.Fatal(err)
		}
		if countOwners(memsMutual) < 1 {
			t.Fatalf("%s: mutual owner removal left 0 owners: %+v", dialect, memsMutual)
		}

		// 2. Concurrent simultaneous self-leave by 2 owners (owner-3 and owner-4):
		//    exact 1 succeeds and exact 1 fails with ErrLastOwner.
		wsSelf, _, err := env.plug.Store().CreateWorkspace(ctx, "owner-3", "Self Corp", "self-corp")
		if err != nil {
			t.Fatal(err)
		}
		o4Tok, _, err := env.plug.Store().CreateInvite(ctx, wsSelf.ID, "owner-3", "owner4@example.com", tenancy.RoleOwner, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := env.plug.Store().AcceptInvite(ctx, "owner-4", o4Tok); err != nil {
			t.Fatal(err)
		}
		startSelf := make(chan struct{})
		selfErrs := make([]error, 2)
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-startSelf
			selfErrs[0] = env.plug.Store().RemoveMember(ctx, wsSelf.ID, "owner-3", "owner-3")
		}()
		go func() {
			defer wg.Done()
			<-startSelf
			selfErrs[1] = env.plug.Store().RemoveMember(ctx, wsSelf.ID, "owner-4", "owner-4")
		}()
		close(startSelf)
		wg.Wait()

		var selfSuccess, selfLastOwner int
		for _, e := range selfErrs {
			if e == nil {
				selfSuccess++
			} else if errors.Is(e, tenancy.ErrLastOwner) {
				selfLastOwner++
			} else {
				t.Fatalf("%s: unexpected self removal error: %v", dialect, e)
			}
		}
		if selfSuccess != 1 || selfLastOwner != 1 {
			t.Fatalf("%s: concurrent self-leave = %v, want 1 success + 1 ErrLastOwner", dialect, selfErrs)
		}
		memsSelf, err := env.plug.Store().ListMemberships(ctx, wsSelf.ID)
		if err != nil || countOwners(memsSelf) != 1 {
			t.Fatalf("%s: self removal owners = %+v (err=%v), want 1 owner", dialect, memsSelf, err)
		}

		// 3. Concurrent invites at SeatLimit = 3 (1 owner + up to 2 pending invites across 6 racers).
		wsSeat, _, err := env.plug.Store().CreateWorkspace(ctx, "owner-1", "Concurrent Seat", "concurrent-seat")
		if err != nil {
			t.Fatal(err)
		}
		const racers = 6
		startSeat := make(chan struct{})
		seatErrs := make([]error, racers)
		wg.Add(racers)
		for i := range racers {
			go func(idx int) {
				defer wg.Done()
				<-startSeat
				email := fmt.Sprintf("racer-%d@example.com", idx)
				_, _, seatErrs[idx] = env.plug.Store().CreateInvite(ctx, wsSeat.ID, "owner-1", email, tenancy.RoleMember, time.Hour)
			}(i)
		}
		close(startSeat)
		wg.Wait()

		var seatSuccess, seatRejected int
		for _, e := range seatErrs {
			if e == nil {
				seatSuccess++
			} else if errors.Is(e, tenancy.ErrSeatLimitReached) {
				seatRejected++
			} else {
				t.Fatalf("%s: unexpected concurrent invite error: %v", dialect, e)
			}
		}
		if seatSuccess != 2 || seatRejected != racers-2 {
			t.Fatalf("%s: concurrent seat invites success=%d rejected=%d errs=%v, want 2 success + %d ErrSeatLimitReached", dialect, seatSuccess, seatRejected, seatErrs, racers-2)
		}
		seatMems, _ := env.plug.Store().ListMemberships(ctx, wsSeat.ID)
		seatPending, _ := env.plug.Store().ListPendingInvites(ctx, wsSeat.ID)
		if len(seatMems)+len(seatPending) != 3 {
			t.Fatalf("%s: occupied seats = %d (%d members + %d pending), want 3", dialect, len(seatMems)+len(seatPending), len(seatMems), len(seatPending))
		}
	})
}

func countOwners(mems []tenancy.Membership) int {
	owners := 0
	for _, m := range mems {
		if m.Role == tenancy.RoleOwner {
			owners++
		}
	}
	return owners
}

func TestAdminWorkspacesControllerDisablesAddAndDelete3DB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		users := newStubUserDirectory(
			stubUser{id: "owner-1", email: "owner1@example.com", verified: true},
			stubUser{id: "super-1", email: "super1@example.com", verified: true},
		)
		env := setupStandaloneTenancyEnv(t, dsn, users, mailer.NewMemoryTransport(), nil)

		ws, _, err := env.plug.Store().CreateWorkspace(ctx, "owner-1", "Protected Org", "protected-org")
		if err != nil {
			t.Fatalf("%s: CreateWorkspace: %v", dialect, err)
		}

		factory := controller.NewFactory()
		factory.Register("Admin/Workspaces", func() controller.Controller {
			return env.plug.NewAdminWorkspacesController(func(c context.Context) error {
				if uid, ok := c.Value(testUserContextKey{}).(string); !ok || uid != "super-1" {
					return cakehttp.NewForbiddenError("Super-admin privileges are required.")
				}
				return nil
			})
		})
		routes := routing.NewRouteCollection()
		routing.NewRouteBuilder(routes, "/", nil).Prefix("Admin", nil, func(sr *routing.RouteBuilder) {
			sr.Scope("/workspaces", map[string]string{"plugin": "", "controller": "Workspaces"}, func(rr *routing.RouteBuilder) {
				rr.Connect("/add", map[string]string{"action": "add"}, routing.RouteOptions{Methods: []string{"GET", "POST"}})
				rr.Connect("/delete/{id}", map[string]string{"action": "delete"}, routing.RouteOptions{
					Patterns: map[string]string{"id": `[A-Za-z0-9_-]+`},
					Pass:     []string{"id"},
				})
			})
		})

		for _, tc := range []struct {
			method string
			path   string
		}{
			{http.MethodGet, "/admin/workspaces/add"},
			{http.MethodPost, "/admin/workspaces/add"},
			{http.MethodPost, "/admin/workspaces/delete/" + ws.ID},
		} {
			hr := httptest.NewRequest(tc.method, "http://example.test"+tc.path, nil)
			hr.AddCookie(&http.Cookie{Name: testUserCookieName, Value: "super-1"})
			p, pErr := routes.ParseRequest(cakehttp.NewServerRequest(hr))
			if pErr != nil {
				t.Fatalf("%s: ParseRequest(%s): %v", dialect, tc.path, pErr)
			}
			req := cakehttp.NewServerRequest(hr).
				WithAttribute(routing.ParamsAttribute, p).
				WithAttribute(routing.RoutesAttribute, routes)
			if _, hErr := factory.Handle(req); cakehttp.ErrorStatus(hErr) != http.StatusForbidden {
				t.Fatalf("%s: %s %s = %v, want 403", dialect, tc.method, tc.path, hErr)
			}
		}

		// Workspace and its membership remain completely intact.
		gotWS, err := env.plug.Store().FindWorkspaceByID(ctx, ws.ID)
		if err != nil || gotWS == nil || gotWS.Slug != "protected-org" {
			t.Fatalf("%s: workspace deleted or altered: %+v err=%v", dialect, gotWS, err)
		}
		mems, err := env.plug.Store().ListMemberships(ctx, ws.ID)
		if err != nil || len(mems) != 1 || mems[0].UserID != "owner-1" {
			t.Fatalf("%s: memberships altered: %+v err=%v", dialect, mems, err)
		}
	})
}

func TestInviteLinkIgnoresHostHeaderAndRequiresBaseURL3DB(t *testing.T) {
	t.Run("ignores_host_header", func(t *testing.T) {
		testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
			ctx := context.Background()
			users := newStubUserDirectory(
				stubUser{id: "owner-1", email: "owner1@example.com", verified: true},
			)
			mem := mailer.NewMemoryTransport()
			env := setupStandaloneTenancyEnv(t, dsn, users, mem, nil, func(cfg *tenancy.Config) {
				cfg.BaseURL = "https://trusted.tenancy.test"
			})

			ws, _, err := env.plug.Store().CreateWorkspace(ctx, "owner-1", "Host Test", "host-test")
			if err != nil {
				t.Fatalf("%s: CreateWorkspace: %v", dialect, err)
			}

			noJarCl := &http.Client{
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
			getReq, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/w/"+ws.Slug+"/members", nil)
			getReq.AddCookie(&http.Cookie{Name: testUserCookieName, Value: "owner-1"})
			getResp, err := noJarCl.Do(getReq)
			if err != nil {
				t.Fatal(err)
			}
			getBody, _ := io.ReadAll(getResp.Body)
			_ = getResp.Body.Close()
			m := csrfHiddenRe.FindSubmatch(getBody)
			if len(m) != 2 {
				t.Fatalf("%s: missing CSRF token on members page", dialect)
			}
			csrf := html.UnescapeString(string(m[1]))

			// Spoofed Host: evil.tld MUST NOT appear in queued invite email links.
			form := url.Values{
				"_csrfToken": {csrf},
				"email":      {"invitee@example.com"},
				"role":       {tenancy.RoleMember},
			}
			invReq, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/w/"+ws.Slug+"/invites", strings.NewReader(form.Encode()))
			invReq.Host = "evil.tld"
			invReq.AddCookie(&http.Cookie{Name: testUserCookieName, Value: "owner-1"})
			for _, c := range getResp.Cookies() {
				invReq.AddCookie(c)
			}
			invReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			invResp, err := noJarCl.Do(invReq)
			if err != nil {
				t.Fatal(err)
			}
			_ = invResp.Body.Close()
			if invResp.StatusCode != http.StatusFound {
				t.Fatalf("%s: POST /invites = %d, want 302", dialect, invResp.StatusCode)
			}
			if processed, runErr := jobs.RunAllPending(ctx, env.conn, env.reg); runErr != nil || processed != 1 {
				t.Fatalf("%s: RunAllPending = (%d, %v), want (1, nil)", dialect, processed, runErr)
			}
			mem.AssertCount(t, 1)
			msg := mem.Last()
			textBody := msg.GetBodyText()
			htmlBody := msg.GetBodyHtml()
			if !strings.Contains(textBody, "https://trusted.tenancy.test/invites/accept?token=") ||
				strings.Contains(textBody, "evil.tld") || strings.Contains(htmlBody, "evil.tld") {
				t.Fatalf("%s: invite email poisoned or used wrong base URL:\ntext=%s\nhtml=%s", dialect, textBody, htmlBody)
			}
		})
	})

	// Empty BaseURL fails closed instead of falling back to Host header.
	t.Run("requires_base_url", func(t *testing.T) {
		testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
			ctx := context.Background()
			users := newStubUserDirectory(
				stubUser{id: "owner-1", email: "owner1@example.com", verified: true},
			)
			mem := mailer.NewMemoryTransport()
			noBaseEnv := setupStandaloneTenancyEnv(t, dsn, users, mem, nil, func(cfg *tenancy.Config) {
				cfg.BaseURL = ""
			})
			_ = routing.SetFullBaseURL("")
			ws, _, err := noBaseEnv.plug.Store().CreateWorkspace(ctx, "owner-1", "No Base", "no-base")
			if err != nil {
				t.Fatalf("%s: CreateWorkspace: %v", dialect, err)
			}
			noJarCl := &http.Client{
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
			g2, _ := http.NewRequest(http.MethodGet, noBaseEnv.srv.URL+"/w/"+ws.Slug+"/members", nil)
			g2.AddCookie(&http.Cookie{Name: testUserCookieName, Value: "owner-1"})
			r2, err := noJarCl.Do(g2)
			if err != nil {
				t.Fatal(err)
			}
			b2, _ := io.ReadAll(r2.Body)
			_ = r2.Body.Close()
			m2 := csrfHiddenRe.FindSubmatch(b2)
			if len(m2) != 2 {
				t.Fatalf("%s: missing CSRF token on members page (no base)", dialect)
			}
			f2 := url.Values{
				"_csrfToken": {html.UnescapeString(string(m2[1]))},
				"email":      {"second@example.com"},
				"role":       {tenancy.RoleMember},
			}
			invReq2, _ := http.NewRequest(http.MethodPost, noBaseEnv.srv.URL+"/w/"+ws.Slug+"/invites", strings.NewReader(f2.Encode()))
			invReq2.Host = "evil.tld"
			invReq2.AddCookie(&http.Cookie{Name: testUserCookieName, Value: "owner-1"})
			for _, c := range r2.Cookies() {
				invReq2.AddCookie(c)
			}
			invReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			invResp2, err := noJarCl.Do(invReq2)
			if err != nil {
				t.Fatal(err)
			}
			_ = invResp2.Body.Close()
			if invResp2.StatusCode == http.StatusFound {
				t.Fatalf("%s: expected error when BaseURL is empty, got 302", dialect)
			}
			pending, err := noBaseEnv.plug.Store().ListPendingInvites(ctx, ws.ID)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range pending {
				if p.Email == "second@example.com" {
					t.Fatalf("%s: invite row should have rolled back when BaseURL missing", dialect)
				}
			}
			if _, err := jobs.RunAllPending(ctx, noBaseEnv.conn, noBaseEnv.reg); err != nil {
				t.Fatal(err)
			}
			mem.AssertCount(t, 0)
		})
	})
}

func TestUnverifiedInviterRejected3DB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		users := newStubUserDirectory(
			stubUser{id: "unverified-owner", email: "unverified@example.com", verified: false},
		)
		mem := mailer.NewMemoryTransport()
		env := setupStandaloneTenancyEnv(t, dsn, users, mem, nil)

		ws, _, err := env.plug.Store().CreateWorkspace(ctx, "unverified-owner", "Unverified Org", "unverified-org")
		if err != nil {
			t.Fatalf("%s: CreateWorkspace: %v", dialect, err)
		}

		if _, _, err := env.plug.Store().CreateInvite(ctx, ws.ID, "unverified-owner", "target@example.com", tenancy.RoleMember, time.Hour); !errors.Is(err, tenancy.ErrEmailNotVerified) {
			t.Fatalf("%s: Store.CreateInvite unverified owner = %v, want ErrEmailNotVerified", dialect, err)
		}

		jar, _ := cookiejar.New(nil)
		cl := &http.Client{
			Jar: jar,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		getReq, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/w/"+ws.Slug+"/members", nil)
		getReq.AddCookie(&http.Cookie{Name: testUserCookieName, Value: "unverified-owner"})
		getResp, err := cl.Do(getReq)
		if err != nil {
			t.Fatal(err)
		}
		getBody, _ := io.ReadAll(getResp.Body)
		_ = getResp.Body.Close()
		m := csrfHiddenRe.FindSubmatch(getBody)
		if len(m) != 2 {
			t.Fatalf("%s: missing CSRF token", dialect)
		}

		form := url.Values{
			"_csrfToken": {html.UnescapeString(string(m[1]))},
			"email":      {"target@example.com"},
			"role":       {tenancy.RoleMember},
		}
		invReq, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/w/"+ws.Slug+"/invites", strings.NewReader(form.Encode()))
		invReq.AddCookie(&http.Cookie{Name: testUserCookieName, Value: "unverified-owner"})
		invReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		invResp, err := cl.Do(invReq)
		if err != nil {
			t.Fatal(err)
		}
		invBody, _ := io.ReadAll(invResp.Body)
		_ = invResp.Body.Close()
		if invResp.StatusCode != http.StatusForbidden || !strings.Contains(string(invBody), "Verify your email address before sending workspace invitations.") {
			t.Fatalf("%s: unverified POST /invites = (%d, %q), want 403", dialect, invResp.StatusCode, string(invBody))
		}
		pending, err := env.plug.Store().ListPendingInvites(ctx, ws.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(pending) != 0 {
			t.Fatalf("%s: expected 0 pending invites for unverified inviter, got %+v", dialect, pending)
		}
		if processed, runErr := jobs.RunAllPending(ctx, env.conn, env.reg); runErr != nil || processed != 0 {
			t.Fatalf("%s: expected 0 queued invite jobs, got (%d, %v)", dialect, processed, runErr)
		}
		mem.AssertCount(t, 0)
	})
}

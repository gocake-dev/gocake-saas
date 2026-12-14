package auth_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gocake-dev/gocake/authentication"
	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/database"
	"github.com/gocake-dev/gocake/jobs"
	"github.com/gocake-dev/gocake/mailer"
	"github.com/gocake-dev/gocake/migrations"
	"github.com/gocake-dev/gocake/routing"
	"github.com/gocake-dev/gocake/utility"
	"github.com/gocake-dev/gocake/view"

	"github.com/gocake-dev/gocake-saas/plugins/auth"
	"github.com/gocake-dev/gocake-saas/testutil"
)

var (
	tokenSecretRe  = regexp.MustCompile(`<code class="token-secret">([^<]+)</code>`)
	revokeActionRe = regexp.MustCompile(`action="(/auth/tokens/([0-9]+)/revoke)"`)
)

type mockGitHubCode struct {
	Challenge       string
	ChallengeMethod string
	RedirectURI     string
	ClientID        string
	State           string
}

type mockGitHubServer struct {
	srv      *httptest.Server
	mu       sync.Mutex
	codes    map[string]mockGitHubCode
	tokens   map[string]string
	userJSON string
	emails   string
	tokCalls int
}

func newMockGitHubServer(t *testing.T) *mockGitHubServer {
	t.Helper()
	m := &mockGitHubServer{
		codes:  map[string]mockGitHubCode{},
		tokens: map[string]string{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/login/oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		state := q.Get("state")
		code := "gh-code-" + state
		m.mu.Lock()
		m.codes[code] = mockGitHubCode{
			Challenge:       q.Get("code_challenge"),
			ChallengeMethod: q.Get("code_challenge_method"),
			RedirectURI:     q.Get("redirect_uri"),
			ClientID:        q.Get("client_id"),
			State:           state,
		}
		m.mu.Unlock()

		redir, err := url.Parse(q.Get("redirect_uri"))
		if err != nil {
			http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
			return
		}
		rq := redir.Query()
		rq.Set("code", code)
		rq.Set("state", state)
		redir.RawQuery = rq.Encode()
		http.Redirect(w, r, redir.String(), http.StatusFound)
	})
	mux.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.tokCalls++
		m.mu.Unlock()
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		code := r.Form.Get("code")
		verifier := r.Form.Get("code_verifier")
		m.mu.Lock()
		rec, ok := m.codes[code]
		if ok {
			delete(m.codes, code)
		}
		m.mu.Unlock()
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad_verification_code"}`))
			return
		}
		if rec.ChallengeMethod != "S256" || rec.Challenge == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_pkce"}`))
			return
		}
		sum := sha256.Sum256([]byte(verifier))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != rec.CodeChallengeCompat() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"pkce_mismatch"}`))
			return
		}
		if rec.ClientID != r.Form.Get("client_id") || rec.RedirectURI != r.Form.Get("redirect_uri") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"redirect_or_client_mismatch"}`))
			return
		}

		tok := "gh-access-" + code
		m.mu.Lock()
		m.tokens[tok] = code
		m.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": tok,
			"token_type":   "bearer",
			"scope":        "read:user,user:email",
		})
	})
	mux.HandleFunc("/user", func(w http.ResponseWriter, r *http.Request) {
		if !m.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		m.mu.Lock()
		body := m.userJSON
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	})
	mux.HandleFunc("/user/emails", func(w http.ResponseWriter, r *http.Request) {
		if !m.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		m.mu.Lock()
		body := m.emails
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	})

	m.srv = httptest.NewServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

func (c mockGitHubCode) CodeChallengeCompat() string { return c.Challenge }

func (m *mockGitHubServer) authorized(r *http.Request) bool {
	raw := r.Header.Get("Authorization")
	if !strings.HasPrefix(raw, "Bearer ") {
		return false
	}
	tok := strings.TrimPrefix(raw, "Bearer ")
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.tokens[tok]
	return ok
}

func (m *mockGitHubServer) setProfile(userJSON, emailsJSON string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.userJSON = userJSON
	m.emails = emailsJSON
}

func (m *mockGitHubServer) tokenCalls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tokCalls
}

func (m *mockGitHubServer) githubProvider(clientID, clientSecret, redirectURL string) authentication.OAuth2Provider {
	p := authentication.GitHubOAuth2Provider(clientID, clientSecret, redirectURL)
	p.AuthURL = m.srv.URL + "/login/oauth/authorize"
	p.TokenURL = m.srv.URL + "/login/oauth/access_token"
	p.UserInfoURL = m.srv.URL + "/user"
	p.EmailsURL = m.srv.URL + "/user/emails"
	return p
}

func setupAuthEnvWithConfig(t *testing.T, dsn string, cfgMutator func(*auth.Config)) (*auth.Plugin, *database.Connection, *jobs.Registry, *httptest.Server) {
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

	cfg := auth.Config{
		Logger:  slog.New(slog.DiscardHandler),
		BaseURL: "https://auth.example.test",
	}
	if cfgMutator != nil {
		cfgMutator(&cfg)
	}
	plug := auth.New(cfg)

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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestGitHubOAuthDisabledAndEnvConfig(t *testing.T) {
	ctx := context.Background()

	// 1. When unconfigured, login hides GitHub link and /auth/oauth/github returns 404 with no-store.
	t.Setenv("GITHUB_CLIENT_ID", "")
	t.Setenv("GITHUB_CLIENT_SECRET", "")
	dsn1 := testutil.NewDB(t, testutil.DialectSQLite)
	plugOff, _, _, srvOff := setupAuthEnvWithConfig(t, dsn1, nil)
	if plugOff.GitHubOAuthEnabled() {
		t.Fatal("expected GitHubOAuthEnabled() == false when unconfigured")
	}

	clOff := newNoRedirectClient(t)
	loginResp, loginBody := doRequest(t, clOff, http.MethodGet, srvOff.URL+"/auth/login", nil, "")
	if loginResp.StatusCode != http.StatusOK || strings.Contains(loginBody, "/auth/oauth/github") || strings.Contains(loginBody, "Continue with GitHub") {
		t.Fatalf("expected GitHub button hidden when unconfigured, got status=%d body=%s", loginResp.StatusCode, loginBody)
	}
	for _, p := range []string{"/auth/oauth/github", "/auth/oauth/github/callback"} {
		resp, _ := doRequest(t, clOff, http.MethodGet, srvOff.URL+p, nil, "")
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s when unconfigured = %d, want 404", p, resp.StatusCode)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("GET %s Cache-Control = %q, want no-store", p, cc)
		}
	}

	// 2. When GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET + OAuthHTTPClient are configured,
	// login renders "Continue with GitHub" and /auth/oauth/github starts PKCE flow against GitHub endpoints.
	dsn2 := testutil.NewDB(t, testutil.DialectSQLite)
	t.Setenv("GITHUB_CLIENT_ID", "env-gh-cid")
	t.Setenv("GITHUB_CLIENT_SECRET", "env-gh-csec")
	mock := newMockGitHubServer(t)
	mock.setProfile(`{"id":777,"login":"envuser","name":"Env User"}`, `[{"email":"envuser@example.com","primary":true,"verified":true}]`)

	rewriteClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			cloned := req.Clone(req.Context())
			target, _ := url.Parse(mock.srv.URL)
			cloned.URL.Scheme = target.Scheme
			cloned.URL.Host = target.Host
			return http.DefaultTransport.RoundTrip(cloned)
		}),
	}
	plugOn, _, _, srvOn := setupAuthEnvWithConfig(t, dsn2, func(c *auth.Config) {
		c.OAuthHTTPClient = rewriteClient
	})
	if !plugOn.GitHubOAuthEnabled() {
		t.Fatal("expected GitHubOAuthEnabled() == true with GITHUB_CLIENT_ID env var")
	}

	clOn := newNoRedirectClient(t)
	_, loginOnBody := doRequest(t, clOn, http.MethodGet, srvOn.URL+"/auth/login?redirect=%2Fdashboard", nil, "")
	if !strings.Contains(loginOnBody, `/auth/oauth/github?redirect=%2Fdashboard`) || !strings.Contains(loginOnBody, "Continue with GitHub") {
		t.Fatalf("expected GitHub button on login page, got:\n%s", loginOnBody)
	}
	startResp, _ := doRequest(t, clOn, http.MethodGet, srvOn.URL+"/auth/oauth/github", nil, "")
	if startResp.StatusCode != http.StatusFound {
		t.Fatalf("GET /auth/oauth/github = %d, want 302", startResp.StatusCode)
	}
	loc := startResp.Header.Get("Location")
	authURL, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("parse Location %q: %v", loc, err)
	}
	if authURL.Host != "github.com" || authURL.Query().Get("client_id") != "env-gh-cid" || authURL.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("unexpected GitHub authorize URL: %s", loc)
	}
	_ = ctx
}

func TestGitHubOAuth2PKCEEndToEnd3DB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		t.Setenv("GITHUB_CLIENT_ID", "")
		t.Setenv("GITHUB_CLIENT_SECRET", "")

		mock := newMockGitHubServer(t)
		var (
			auditMu    sync.Mutex
			auditVerbs []string
		)
		auditFn := func(_ context.Context, _, _, verb, _ string, _ map[string]any) error {
			auditMu.Lock()
			auditVerbs = append(auditVerbs, verb)
			auditMu.Unlock()
			return nil
		}

		plug, conn, _, srv := setupAuthEnvWithConfig(t, dsn, func(c *auth.Config) {
			c.Audit = auditFn
			c.BaseURL = ""
			c.OAuthProviders = []authentication.OAuth2Provider{
				mock.githubProvider("cid-gh", "csec-gh", ""),
			}
		})
		if err := routing.SetFullBaseURL(srv.URL); err != nil {
			t.Fatalf("%s: SetFullBaseURL: %v", dialect, err)
		}

		// Helper to drive GET /auth/oauth/github -> mock authorize -> callback URL.
		beginAndApprove := func(cl *http.Client, redirectParam string) (string, *http.Response) {
			t.Helper()
			startURL := srv.URL + "/auth/oauth/github"
			if redirectParam != "" {
				startURL += "?redirect=" + url.QueryEscape(redirectParam)
			}
			startResp, _ := doRequest(t, cl, http.MethodGet, startURL, nil, "")
			if startResp.StatusCode != http.StatusFound {
				t.Fatalf("%s: GET %s = %d", dialect, startURL, startResp.StatusCode)
			}
			if cc := startResp.Header.Get("Cache-Control"); cc != "no-store" {
				t.Fatalf("%s: start OAuth Cache-Control = %q, want no-store", dialect, cc)
			}
			stateCookie := findSetCookie(startResp, authentication.DefaultOAuth2StateCookieName)
			if stateCookie == nil || !stateCookie.HttpOnly || stateCookie.Value == "" {
				t.Fatalf("%s: missing HttpOnly OAuth2 state cookie: %#v", dialect, stateCookie)
			}

			// Follow authorize request to mock GitHub (without following callback redirect).
			mockClient := newNoRedirectClient(t)
			authResp, _ := doRequest(t, mockClient, http.MethodGet, startResp.Header.Get("Location"), nil, "")
			if authResp.StatusCode != http.StatusFound {
				t.Fatalf("%s: mock authorize = %d", dialect, authResp.StatusCode)
			}
			return authResp.Header.Get("Location"), startResp
		}

		// 1. New GitHub user with verified secondary email -> creates user + user_identities -> rotates session -> /dashboard.
		mock.setProfile(
			`{"id":1001,"login":"octocat","name":"Octo Cat","email":""}`,
			`[{"email":"unverified@example.com","primary":true,"verified":false},{"email":"OctoCat@Example.COM","primary":false,"verified":true}]`,
		)
		browser1 := newNoRedirectClient(t)
		// Create a pre-login anonymous session to verify session ID rotation against fixation.
		badCSRF := fetchCSRF(t, browser1, srv.URL+"/auth/login")
		badLoginResp, _ := doPostForm(t, browser1, srv.URL+"/auth/login", url.Values{
			"_csrfToken": {badCSRF},
			"email":      {"nobody@example.com"},
			"password":   {"wrong-password-123"},
		})
		if badLoginResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: seed pre-login session = %d", dialect, badLoginResp.StatusCode)
		}
		preSessID := sessionCookieValue(t, browser1, srv.URL)
		if preSessID == "" {
			t.Fatalf("%s: expected pre-login session cookie", dialect)
		}

		cbURL1, _ := beginAndApprove(browser1, "/dashboard?tab=security")
		cbResp1, _ := doRequest(t, browser1, http.MethodGet, cbURL1, nil, "")
		if cbResp1.StatusCode != http.StatusFound || cbResp1.Header.Get("Location") != srv.URL+"/dashboard?tab=security" {
			t.Fatalf("%s: new GitHub user callback = %d Location=%q", dialect, cbResp1.StatusCode, cbResp1.Header.Get("Location"))
		}
		if cc := cbResp1.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s: callback Cache-Control = %q, want no-store", dialect, cc)
		}
		assertClearedCookie(t, cbResp1, authentication.DefaultOAuth2StateCookieName)
		postSessID := sessionCookieValue(t, browser1, srv.URL)
		if postSessID == "" || postSessID == preSessID {
			t.Fatalf("%s: expected session ID rotation on OAuth login: pre=%q post=%q", dialect, preSessID, postSessID)
		}

		dashResp, dashBody := doRequest(t, browser1, http.MethodGet, srv.URL+"/dashboard", nil, "")
		if dashResp.StatusCode != http.StatusOK || !strings.Contains(dashBody, "octocat@example.com") || !strings.Contains(dashBody, "Verified") {
			t.Fatalf("%s: /dashboard after GitHub OAuth = %d body=%s", dialect, dashResp.StatusCode, dashBody)
		}
		createdUser, err := plug.UserStore().FindByEmail(ctx, "octocat@example.com")
		if err != nil || createdUser == nil || !createdUser.IsVerified() || createdUser.IsSuperAdmin {
			t.Fatalf("%s: unexpected created OAuth user: %+v err=%v", dialect, createdUser, err)
		}
		if cnt := countRows(t, ctx, conn, "SELECT COUNT(*) FROM user_identities WHERE user_id = ? AND provider = ?", createdUser.ID, "github"); cnt != 1 {
			t.Fatalf("%s: user_identities count = %d, want 1", dialect, cnt)
		}

		// 2. Returning GitHub user logs in cleanly without duplicating users or user_identities.
		mock.setProfile(`{"id":1001,"login":"octocat","name":"Octo Renamed"}`, `[{"email":"octocat@example.com","primary":true,"verified":true}]`)
		browser2 := newNoRedirectClient(t)
		cbURL2, _ := beginAndApprove(browser2, "")
		cbResp2, _ := doRequest(t, browser2, http.MethodGet, cbURL2, nil, "")
		if cbResp2.StatusCode != http.StatusFound || cbResp2.Header.Get("Location") != srv.URL+"/dashboard" {
			t.Fatalf("%s: returning GitHub callback = %d Location=%q", dialect, cbResp2.StatusCode, cbResp2.Header.Get("Location"))
		}
		if cnt := countRows(t, ctx, conn, "SELECT COUNT(*) FROM users WHERE email = ?", "octocat@example.com"); cnt != 1 {
			t.Fatalf("%s: duplicate users created for returning OAuth user: %d", dialect, cnt)
		}
		if cnt := countRows(t, ctx, conn, "SELECT COUNT(*) FROM user_identities WHERE provider = ? AND provider_user_id = ?", "github", "1001"); cnt != 1 {
			t.Fatalf("%s: duplicate user_identities created: %d", dialect, cnt)
		}

		// 3. Existing verified local user links GitHub identity cleanly without duplication.
		existingVerified, _, err := plug.UserStore().Register(ctx, map[string]any{
			"email":    "verified.local@example.com",
			"name":     "Verified Local",
			"password": "verified-local-password-123",
		})
		if err != nil {
			t.Fatalf("%s: register verified.local: %v", dialect, err)
		}
		if err := plug.UserStore().MarkEmailVerified(ctx, existingVerified.ID); err != nil {
			t.Fatalf("%s: MarkEmailVerified: %v", dialect, err)
		}
		mock.setProfile(`{"id":2002,"login":"vlocal","name":"V Local"}`, `[{"email":"VERIFIED.LOCAL@example.com","primary":true,"verified":true}]`)
		browser3 := newNoRedirectClient(t)
		cbURL3, _ := beginAndApprove(browser3, "")
		cbResp3, _ := doRequest(t, browser3, http.MethodGet, cbURL3, nil, "")
		if cbResp3.StatusCode != http.StatusFound || cbResp3.Header.Get("Location") != srv.URL+"/dashboard" {
			t.Fatalf("%s: existing verified user OAuth link = %d Location=%q", dialect, cbResp3.StatusCode, cbResp3.Header.Get("Location"))
		}
		if cnt := countRows(t, ctx, conn, "SELECT COUNT(*) FROM user_identities WHERE user_id = ? AND provider = ?", existingVerified.ID, "github"); cnt != 1 {
			t.Fatalf("%s: expected linked user_identities row for %s, count=%d", dialect, existingVerified.ID, cnt)
		}

		// 4. Security: existing verified user with UNVERIFIED OAuth email collision -> blocked cleanly, NO session created, state cookie cleared.
		mock.setProfile(`{"id":9001,"login":"attacker","name":"Attacker"}`, `[{"email":"verified.local@example.com","primary":true,"verified":false}]`)
		attackerBrowser := newNoRedirectClient(t)
		cbURL4, _ := beginAndApprove(attackerBrowser, "")
		cbResp4, cbBody4 := doRequest(t, attackerBrowser, http.MethodGet, cbURL4, nil, "")
		if cbResp4.StatusCode != http.StatusConflict {
			t.Fatalf("%s: unverified email collision = %d, want 409; body=%s", dialect, cbResp4.StatusCode, cbBody4)
		}
		if cc := cbResp4.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s: unverified collision Cache-Control = %q, want no-store", dialect, cc)
		}
		assertClearedCookie(t, cbResp4, authentication.DefaultOAuth2StateCookieName)
		if sessVal := sessionCookieValue(t, attackerBrowser, srv.URL); sessVal != "" {
			t.Fatalf("%s: expected NO session cookie created on unverified collision, got %q", dialect, sessVal)
		}
		dashBlocked, _ := doRequest(t, attackerBrowser, http.MethodGet, srv.URL+"/dashboard", nil, "")
		if dashBlocked.StatusCode != http.StatusFound || !strings.HasPrefix(dashBlocked.Header.Get("Location"), srv.URL+"/auth/login") {
			t.Fatalf("%s: attacker gained /dashboard access after unverified collision: %d", dialect, dashBlocked.StatusCode)
		}
		if cnt := countRows(t, ctx, conn, "SELECT COUNT(*) FROM user_identities WHERE provider_user_id = ?", "9001"); cnt != 0 {
			t.Fatalf("%s: unverified collision must not insert user_identities row", dialect)
		}

		// 4b. Security: existing UNVERIFIED local user collided with verified GitHub email -> ALSO blocked cleanly!
		unverifiedLocal, _, err := plug.UserStore().Register(ctx, map[string]any{
			"email":    "prehijack@example.com",
			"name":     "Pre Hijack",
			"password": "attacker-known-password-123",
		})
		if err != nil {
			t.Fatalf("%s: register unverifiedLocal: %v", dialect, err)
		}
		mock.setProfile(`{"id":9002,"login":"victim","name":"Victim"}`, `[{"email":"prehijack@example.com","primary":true,"verified":true}]`)
		victimBrowser := newNoRedirectClient(t)
		cbURL4b, _ := beginAndApprove(victimBrowser, "")
		cbResp4b, _ := doRequest(t, victimBrowser, http.MethodGet, cbURL4b, nil, "")
		if cbResp4b.StatusCode != http.StatusConflict {
			t.Fatalf("%s: unverified local account collision = %d, want 409", dialect, cbResp4b.StatusCode)
		}
		assertClearedCookie(t, cbResp4b, authentication.DefaultOAuth2StateCookieName)
		if sessVal := sessionCookieValue(t, victimBrowser, srv.URL); sessVal != "" {
			t.Fatalf("%s: expected NO session created on unverified local account collision, got %q", dialect, sessVal)
		}
		if cnt := countRows(t, ctx, conn, "SELECT COUNT(*) FROM user_identities WHERE user_id = ?", unverifiedLocal.ID); cnt != 0 {
			t.Fatalf("%s: unverified local account collision linked identity!", dialect)
		}

		// 4c. Security (Fable H1): brand-new email with UNVERIFIED OAuth email MUST NOT provision
		// a local user or link a provider identity (blocks pre-hijack via password reset).
		mock.setProfile(`{"id":9003,"login":"prehijacker","name":"Pre Hijacker"}`, `[{"email":"brandnew-victim@example.com","primary":true,"verified":false}]`)
		preHijackBrowser := newNoRedirectClient(t)
		cbURL4c, _ := beginAndApprove(preHijackBrowser, "")
		cbResp4c, _ := doRequest(t, preHijackBrowser, http.MethodGet, cbURL4c, nil, "")
		if cbResp4c.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("%s: unverified new OAuth email = %d, want 422", dialect, cbResp4c.StatusCode)
		}
		if cc := cbResp4c.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s: unverified new OAuth email Cache-Control = %q, want no-store", dialect, cc)
		}
		assertClearedCookie(t, cbResp4c, authentication.DefaultOAuth2StateCookieName)
		if sessVal := sessionCookieValue(t, preHijackBrowser, srv.URL); sessVal != "" {
			t.Fatalf("%s: expected NO session cookie created for unverified OAuth email, got %q", dialect, sessVal)
		}
		if cnt := countRows(t, ctx, conn, "SELECT COUNT(*) FROM users WHERE email = ?", "brandnew-victim@example.com"); cnt != 0 {
			t.Fatalf("%s: unverified OAuth email must not create user row", dialect)
		}
		if cnt := countRows(t, ctx, conn, "SELECT COUNT(*) FROM user_identities WHERE provider_user_id = ?", "9003"); cnt != 0 {
			t.Fatalf("%s: unverified OAuth email must not create user_identities row", dialect)
		}

		// 5. Security: tampered state parameter -> rejected cleanly without calling token endpoint.
		tamperBrowser := newNoRedirectClient(t)
		cbURL5, _ := beginAndApprove(tamperBrowser, "")
		u5, _ := url.Parse(cbURL5)
		q5 := u5.Query()
		q5.Set("state", "tampered-state-value")
		u5.RawQuery = q5.Encode()
		callsBefore := mock.tokenCalls()
		cbResp5, _ := doRequest(t, tamperBrowser, http.MethodGet, u5.String(), nil, "")
		if cbResp5.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: tampered state callback = %d, want 400", dialect, cbResp5.StatusCode)
		}
		if mock.tokenCalls() != callsBefore {
			t.Fatalf("%s: tampered state should not call token endpoint", dialect)
		}
		assertClearedCookie(t, cbResp5, authentication.DefaultOAuth2StateCookieName)
		if sessVal := sessionCookieValue(t, tamperBrowser, srv.URL); sessVal != "" {
			t.Fatalf("%s: expected NO session cookie on tampered state, got %q", dialect, sessVal)
		}

		// 6. Security: off-site redirect query param on /auth/oauth/github is blocked and defaults to /dashboard.
		mock.setProfile(`{"id":3003,"login":"safeuser","name":"Safe User"}`, `[{"email":"safeuser@example.com","primary":true,"verified":true}]`)
		safeBrowser := newNoRedirectClient(t)
		cbURL6, _ := beginAndApprove(safeBrowser, "https://evil.example/steal")
		cbResp6, _ := doRequest(t, safeBrowser, http.MethodGet, cbURL6, nil, "")
		if cbResp6.StatusCode != http.StatusFound || cbResp6.Header.Get("Location") != srv.URL+"/dashboard" {
			t.Fatalf("%s: open redirect callback = %d Location=%q", dialect, cbResp6.StatusCode, cbResp6.Header.Get("Location"))
		}

		auditMu.Lock()
		gotAudit := append([]string(nil), auditVerbs...)
		auditMu.Unlock()
		if !containsString(gotAudit, "auth.oauth_login") || !containsString(gotAudit, "auth.oauth_failed") {
			t.Fatalf("%s: expected auth.oauth_login and auth.oauth_failed audit events, got %v", dialect, gotAudit)
		}
	})
}

func TestMultiTokenBearerAPIAndTokenUI3DB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		mem := mailer.NewMemoryTransport()

		var (
			clockMu sync.Mutex
			now     = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
		)
		clock := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}
		advance := func(d time.Duration) {
			clockMu.Lock()
			defer clockMu.Unlock()
			now = now.Add(d)
		}

		var (
			auditMu    sync.Mutex
			auditVerbs []string
		)
		auditFn := func(_ context.Context, _, _, verb, _ string, _ map[string]any) error {
			auditMu.Lock()
			auditVerbs = append(auditVerbs, verb)
			auditMu.Unlock()
			return nil
		}

		plug, conn, reg, srv := setupAuthEnvWithConfig(t, dsn, func(c *auth.Config) {
			c.Transport = mem
			c.Audit = auditFn
			c.Now = clock
			c.APITokenTTL = 10 * time.Minute
		})

		// Register and verify Alice (User A) and Bob (User B).
		alice, _, err := plug.UserStore().Register(ctx, map[string]any{
			"email":    "alice.api@example.com",
			"name":     "Alice API",
			"password": "alice-api-password-123",
		})
		if err != nil {
			t.Fatalf("%s: register alice: %v", dialect, err)
		}
		if err := plug.UserStore().MarkEmailVerified(ctx, alice.ID); err != nil {
			t.Fatalf("%s: verify alice: %v", dialect, err)
		}
		bob, _, err := plug.UserStore().Register(ctx, map[string]any{
			"email":    "bob.api@example.com",
			"name":     "Bob API",
			"password": "bob-api-password-123",
		})
		if err != nil {
			t.Fatalf("%s: register bob: %v", dialect, err)
		}

		browserA := newNoRedirectClient(t)
		browserB := newNoRedirectClient(t)

		// Unauthenticated GET /auth/tokens redirects to /auth/login.
		unauthTokPage, _ := doRequest(t, browserA, http.MethodGet, srv.URL+"/auth/tokens", nil, "")
		if unauthTokPage.StatusCode != http.StatusFound || !strings.HasPrefix(unauthTokPage.Header.Get("Location"), "/auth/login") {
			t.Fatalf("%s: unauth /auth/tokens = %d Location=%q", dialect, unauthTokPage.StatusCode, unauthTokPage.Header.Get("Location"))
		}

		loginAs(t, browserA, srv.URL, "alice.api@example.com", "alice-api-password-123")
		loginAs(t, browserB, srv.URL, "bob.api@example.com", "bob-api-password-123")

		// Dashboard links to API Tokens.
		dashResp, dashBody := doRequest(t, browserA, http.MethodGet, srv.URL+"/dashboard", nil, "")
		if dashResp.StatusCode != http.StatusOK || !strings.Contains(dashBody, `href="/auth/tokens"`) {
			t.Fatalf("%s: dashboard missing /auth/tokens link (%d):\n%s", dialect, dashResp.StatusCode, dashBody)
		}

		// Empty token name returns 422 with Cache-Control: no-store.
		tokPageResp, tokPageBody := doRequest(t, browserA, http.MethodGet, srv.URL+"/auth/tokens", nil, "")
		if tokPageResp.StatusCode != http.StatusOK || tokPageResp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: GET /auth/tokens = (%d, %q)", dialect, tokPageResp.StatusCode, tokPageResp.Header.Get("Cache-Control"))
		}
		csrfA := extractCSRF(t, tokPageBody)
		emptyResp, _ := doPostForm(t, browserA, srv.URL+"/auth/tokens", url.Values{
			"_csrfToken": {csrfA},
			"name":       {"   "},
		})
		if emptyResp.StatusCode != http.StatusUnprocessableEntity || emptyResp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: empty token name = (%d, %q), want (422, no-store)", dialect, emptyResp.StatusCode, emptyResp.Header.Get("Cache-Control"))
		}

		// Create 2 named personal API tokens via POST /auth/tokens.
		createToken := func(name string) string {
			t.Helper()
			csrf := fetchCSRF(t, browserA, srv.URL+"/auth/tokens")
			resp, body := doPostForm(t, browserA, srv.URL+"/auth/tokens", url.Values{
				"_csrfToken": {csrf},
				"name":       {name},
			})
			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("%s: POST /auth/tokens (%s) = %d body=%s", dialect, name, resp.StatusCode, body)
			}
			if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
				t.Fatalf("%s: POST /auth/tokens Cache-Control = %q, want no-store", dialect, cc)
			}
			return extractRawTokenSecret(t, body)
		}

		rawTok1 := createToken("CLI Token")
		rawTok2 := createToken("CI Token")
		if rawTok1 == rawTok2 {
			t.Fatalf("%s: expected distinct raw tokens", dialect)
		}

		// Subsequent GET /auth/tokens lists both token names and revoke URLs, and NEVER shows raw tokens or hashes.
		listResp, listBody := doRequest(t, browserA, http.MethodGet, srv.URL+"/auth/tokens", nil, "")
		if listResp.StatusCode != http.StatusOK || listResp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: GET /auth/tokens list = %d cc=%q", dialect, listResp.StatusCode, listResp.Header.Get("Cache-Control"))
		}
		if !strings.Contains(listBody, "CLI Token") || !strings.Contains(listBody, "CI Token") {
			t.Fatalf("%s: GET /auth/tokens missing token names:\n%s", dialect, listBody)
		}
		if strings.Contains(listBody, rawTok1) || strings.Contains(listBody, rawTok2) ||
			strings.Contains(listBody, authentication.HashToken(rawTok1)) || strings.Contains(listBody, authentication.HashToken(rawTok2)) {
			t.Fatalf("%s: GET /auth/tokens leaked raw token or hash!", dialect)
		}

		// Verify DB only stores SHA-256 hash, never plaintext.
		if cnt := countRows(t, ctx, conn, "SELECT COUNT(*) FROM gocake_auth_tokens WHERE token_hash = ? AND user_id = ? AND purpose = ?",
			authentication.HashToken(rawTok1), alice.ID, authentication.TokenPurposeAPIToken); cnt != 1 {
			t.Fatalf("%s: expected hashed token row in DB, count=%d", dialect, cnt)
		}
		if cnt := countRows(t, ctx, conn, "SELECT COUNT(*) FROM gocake_auth_tokens WHERE token_hash = ?", rawTok1); cnt != 0 {
			t.Fatalf("%s: raw token must never be stored in token_hash!", dialect)
		}

		// Helper to call /api/me with arbitrary client & headers.
		callAPIMe := func(cl *http.Client, path string, headers map[string]string) (*http.Response, string) {
			t.Helper()
			req, reqErr := http.NewRequest(http.MethodGet, srv.URL+path, nil)
			if reqErr != nil {
				t.Fatal(reqErr)
			}
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			resp, doErr := cl.Do(req)
			if doErr != nil {
				t.Fatalf("GET %s: %v", path, doErr)
			}
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return resp, string(raw)
		}

		anonAPI := newNoRedirectClient(t)

		// Both Token 1 and Token 2 authenticate /api/me and return expected JSON.
		for idx, tok := range []string{rawTok1, rawTok2} {
			resp, body := callAPIMe(anonAPI, "/api/me", map[string]string{"Authorization": "Bearer " + tok})
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: GET /api/me token #%d = %d body=%s", dialect, idx+1, resp.StatusCode, body)
			}
			if !strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
				t.Fatalf("%s: /api/me Content-Type = %q", dialect, resp.Header.Get("Content-Type"))
			}
			var me struct {
				ID            string `json:"id"`
				Email         string `json:"email"`
				Name          string `json:"name"`
				EmailVerified bool   `json:"email_verified"`
			}
			if err := json.Unmarshal([]byte(body), &me); err != nil {
				t.Fatalf("%s: invalid /api/me JSON: %v\n%s", dialect, err, body)
			}
			if me.ID != alice.ID || me.Email != "alice.api@example.com" || me.Name != "Alice API" || !me.EmailVerified {
				t.Fatalf("%s: unexpected /api/me payload: %+v", dialect, me)
			}
		}

		// Missing, malformed, or invalid Bearer tokens -> 401 JSON.
		for _, hdrs := range []map[string]string{
			nil,
			{"Authorization": "Bearer wrong-token"},
			{"Authorization": rawTok1},
			{"Authorization": "Basic dXNlcjpwYXNz"},
		} {
			resp, _ := callAPIMe(anonAPI, "/api/me", hdrs)
			if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
				t.Fatalf("%s: /api/me unauth (%v) = (%d, %q), want 401 JSON", dialect, hdrs, resp.StatusCode, resp.Header.Get("Content-Type"))
			}
		}

		// Security: valid browser session cookie alone (no Bearer header) on /api/me and /%61pi/me MUST return 401!
		for _, p := range []string{"/api/me", "/%61pi/me"} {
			cookieResp, _ := callAPIMe(browserA, p, nil)
			if cookieResp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s: %s with browser session cookie only = %d, want 401", dialect, p, cookieResp.StatusCode)
			}
		}

		// Lookup token IDs from DB for revocation and IDOR tests.
		tok1ID := lookupTokenIDByHash(t, ctx, conn, authentication.HashToken(rawTok1))
		tok2ID := lookupTokenIDByHash(t, ctx, conn, authentication.HashToken(rawTok2))

		// Verify revoke form in HTML contains exact revoke URLs.
		revokeMatches := revokeActionRe.FindAllStringSubmatch(listBody, -1)
		if len(revokeMatches) != 2 ||
			!strings.Contains(listBody, fmt.Sprintf("/auth/tokens/%d/revoke", tok1ID)) ||
			!strings.Contains(listBody, fmt.Sprintf("/auth/tokens/%d/revoke", tok2ID)) {
			t.Fatalf("%s: missing revoke form actions in /auth/tokens (matches=%d):\n%s", dialect, len(revokeMatches), listBody)
		}

		// Security (IDOR): User B (Bob) attempting to revoke Alice's Token 1 MUST fail (404) and NOT revoke Token 1!
		if cnt := countRows(t, ctx, conn, "SELECT COUNT(*) FROM gocake_auth_tokens WHERE user_id = ? AND purpose = ?", bob.ID, authentication.TokenPurposeAPIToken); cnt != 0 {
			t.Fatalf("%s: expected 0 tokens for bob (%s), got %d", dialect, bob.ID, cnt)
		}
		_, bobTokPage := doRequest(t, browserB, http.MethodGet, srv.URL+"/auth/tokens", nil, "")
		bobCSRF := extractCSRF(t, bobTokPage)
		idorResp, _ := doPostForm(t, browserB, fmt.Sprintf("%s/auth/tokens/%d/revoke", srv.URL, tok1ID), url.Values{
			"_csrfToken": {bobCSRF},
		})
		if idorResp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: cross-user IDOR revoke = %d, want 404", dialect, idorResp.StatusCode)
		}
		if cc := idorResp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s: IDOR 404 Cache-Control = %q, want no-store", dialect, cc)
		}
		// Token 1 MUST still work after Bob's failed IDOR attempt.
		stillOKResp, _ := callAPIMe(anonAPI, "/api/me", map[string]string{"Authorization": "Bearer " + rawTok1})
		if stillOKResp.StatusCode != http.StatusOK {
			t.Fatalf("%s: Token 1 revoked by Bob IDOR! status=%d", dialect, stillOKResp.StatusCode)
		}

		// Alice revokes Token 1 -> Token 1 immediately returns 401, Token 2 STILL returns 200 OK!
		aliceCSRF := extractCSRF(t, listBody)
		revokeResp, _ := doPostForm(t, browserA, fmt.Sprintf("%s/auth/tokens/%d/revoke", srv.URL, tok1ID), url.Values{
			"_csrfToken": {aliceCSRF},
		})
		if revokeResp.StatusCode != http.StatusFound || revokeResp.Header.Get("Location") != "/auth/tokens" {
			t.Fatalf("%s: Alice revoke Token 1 = %d Location=%q", dialect, revokeResp.StatusCode, revokeResp.Header.Get("Location"))
		}
		if r1, _ := callAPIMe(anonAPI, "/api/me", map[string]string{"Authorization": "Bearer " + rawTok1}); r1.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: revoked Token 1 still accepted: %d", dialect, r1.StatusCode)
		}
		if r2, _ := callAPIMe(anonAPI, "/api/me", map[string]string{"Authorization": "Bearer " + rawTok2}); r2.StatusCode != http.StatusOK {
			t.Fatalf("%s: active Token 2 affected by Token 1 revocation: %d", dialect, r2.StatusCode)
		}

		// Create a short-lived Token 3 and verify clock-based expiry -> 401.
		rawTok3 := createToken("Short Token")
		if r3Ok, _ := callAPIMe(anonAPI, "/api/me", map[string]string{"Authorization": "Bearer " + rawTok3}); r3Ok.StatusCode != http.StatusOK {
			t.Fatalf("%s: Token 3 before expiry = %d, want 200", dialect, r3Ok.StatusCode)
		}
		advance(11 * time.Minute)
		if r3Exp, _ := callAPIMe(anonAPI, "/api/me", map[string]string{"Authorization": "Bearer " + rawTok3}); r3Exp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: expired Token 3 = %d, want 401", dialect, r3Exp.StatusCode)
		}

		// Re-login Alice after clock advance (since 11m < 24m session timeout, Alice's session is active,
		// and create Token 4 so we can verify CompletePasswordReset revokes ALL active API tokens including Token 4!).
		rawTok4 := createToken("Reset Target Token")
		if r4Ok, _ := callAPIMe(anonAPI, "/api/me", map[string]string{"Authorization": "Bearer " + rawTok4}); r4Ok.StatusCode != http.StatusOK {
			t.Fatalf("%s: Token 4 before password reset = %d, want 200", dialect, r4Ok.StatusCode)
		}

		// CompletePasswordReset revokes ALL active API tokens too!
		anonReset := newNoRedirectClient(t)
		forgotCSRF := fetchCSRF(t, anonReset, srv.URL+"/auth/forgot-password")
		fResp, _ := doPostForm(t, anonReset, srv.URL+"/auth/forgot-password", url.Values{
			"_csrfToken": {forgotCSRF},
			"email":      {"alice.api@example.com"},
		})
		if fResp.StatusCode != http.StatusFound {
			t.Fatalf("%s: forgot-password = %d", dialect, fResp.StatusCode)
		}
		if processed, err := jobs.RunAllPending(ctx, conn, reg); err != nil || processed != 2 {
			t.Fatalf("%s: RunAllPending reset = (%d, %v), want (2, nil)", dialect, processed, err)
		}
		resetTok := extractQueryToken(t, mem.Last().GetBodyText(), "https://auth.example.test/auth/reset-password?token=")
		resetCSRF := fetchCSRF(t, anonReset, srv.URL+"/auth/reset-password?token="+url.QueryEscape(resetTok))
		resetResp, _ := doPostForm(t, anonReset, srv.URL+"/auth/reset-password", url.Values{
			"_csrfToken": {resetCSRF},
			"token":      {resetTok},
			"password":   {"alice-new-password-456"},
		})
		if resetResp.StatusCode != http.StatusFound {
			t.Fatalf("%s: reset-password = %d", dialect, resetResp.StatusCode)
		}

		// Token 4 (unexpired) MUST now return 401 after password reset!
		if r4After, _ := callAPIMe(anonAPI, "/api/me", map[string]string{"Authorization": "Bearer " + rawTok4}); r4After.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: Token 4 survived password reset! status=%d", dialect, r4After.StatusCode)
		}

		auditMu.Lock()
		gotAudit := append([]string(nil), auditVerbs...)
		auditMu.Unlock()
		if !containsString(gotAudit, "auth.api_token_created") || !containsString(gotAudit, "auth.api_token_revoked") {
			t.Fatalf("%s: expected api token audit events, got %v", dialect, gotAudit)
		}
	})
}

func TestAPITokensBlockedWhileImpersonating3DB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		ctx := context.Background()
		plug, conn, _, srv := setupAuthEnvWithConfig(t, dsn, nil)

		bob, _, err := plug.UserStore().Register(ctx, map[string]any{
			"email":    "bob.imp.tok@example.com",
			"name":     "Bob Target",
			"password": "bob-target-password-123",
		})
		if err != nil {
			t.Fatalf("%s: register bob: %v", dialect, err)
		}

		// Bob logs in normally and creates 1 active personal API token.
		bobBrowser := newNoRedirectClient(t)
		loginAs(t, bobBrowser, srv.URL, "bob.imp.tok@example.com", "bob-target-password-123")
		bobCSRF := fetchCSRF(t, bobBrowser, srv.URL+"/auth/tokens")
		createResp, createBody := doPostForm(t, bobBrowser, srv.URL+"/auth/tokens", url.Values{
			"_csrfToken": {bobCSRF},
			"name":       {"Bob Legit Token"},
		})
		if createResp.StatusCode != http.StatusCreated {
			t.Fatalf("%s: Bob create legit token = %d body=%s", dialect, createResp.StatusCode, createBody)
		}
		rawLegitTok := extractRawTokenSecret(t, createBody)
		legitTokID := lookupTokenIDByHash(t, ctx, conn, authentication.HashToken(rawLegitTok))

		// Construct an impersonating session (Auth=bob.ID, AuthImpersonate="super-alice-id").
		impSessID := "imp-sess-token-test"
		impPayload, _ := json.Marshal(map[string]any{
			"Auth":            bob.ID,
			"AuthImpersonate": "super-alice-id",
			"Config":          map[string]any{"identified": true},
		})
		if err := plug.SessionHandler().Write(ctx, impSessID, impPayload, cakehttp.SessionWrite{}); err != nil {
			t.Fatalf("%s: Write impersonating session: %v", dialect, err)
		}

		impClient := newNoRedirectClient(t)
		srvURL, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		impClient.Jar.SetCookies(srvURL, []*http.Cookie{{
			Name:  cakehttp.DefaultSessionCookie,
			Value: impSessID,
			Path:  "/",
		}})

		impCSRF := fetchCSRF(t, impClient, srv.URL+"/auth/tokens")

		// POST /auth/tokens while impersonating -> 403 Forbidden and creates 0 new tokens!
		mintResp, mintBody := doPostForm(t, impClient, srv.URL+"/auth/tokens", url.Values{
			"_csrfToken": {impCSRF},
			"name":       {"Backdoor Token"},
		})
		if mintResp.StatusCode != http.StatusForbidden || !strings.Contains(mintBody, "API tokens cannot be modified while impersonating another user.") {
			t.Fatalf("%s: impersonating POST /auth/tokens = (%d, %q), want 403", dialect, mintResp.StatusCode, mintBody)
		}
		if cnt := countRows(t, ctx, conn, "SELECT COUNT(*) FROM gocake_auth_tokens WHERE user_id = ? AND purpose = ?", bob.ID, authentication.TokenPurposeAPIToken); cnt != 1 {
			t.Fatalf("%s: expected Bob token count to remain 1, got %d", dialect, cnt)
		}

		// POST /auth/tokens/{id}/revoke while impersonating -> 403 Forbidden and leaves Bob's token active!
		revokeResp, revokeBody := doPostForm(t, impClient, fmt.Sprintf("%s/auth/tokens/%d/revoke", srv.URL, legitTokID), url.Values{
			"_csrfToken": {impCSRF},
		})
		if revokeResp.StatusCode != http.StatusForbidden || !strings.Contains(revokeBody, "API tokens cannot be modified while impersonating another user.") {
			t.Fatalf("%s: impersonating POST /auth/tokens/%d/revoke = (%d, %q), want 403", dialect, legitTokID, revokeResp.StatusCode, revokeBody)
		}

		apiReq, err := http.NewRequest(http.MethodGet, srv.URL+"/api/me", nil)
		if err != nil {
			t.Fatal(err)
		}
		apiReq.Header.Set("Authorization", "Bearer "+rawLegitTok)
		apiResp, err := newNoRedirectClient(t).Do(apiReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = apiResp.Body.Close()
		if apiResp.StatusCode != http.StatusOK {
			t.Fatalf("%s: Bob's legit token was revoked during impersonation! status=%d", dialect, apiResp.StatusCode)
		}
	})
}

func extractRawTokenSecret(t *testing.T, body string) string {
	t.Helper()
	m := tokenSecretRe.FindStringSubmatch(body)
	if len(m) != 2 || strings.TrimSpace(m[1]) == "" {
		t.Fatalf("missing token-secret in HTML:\n%s", body)
	}
	return html.UnescapeString(strings.TrimSpace(m[1]))
}

func findSetCookie(resp *http.Response, name string) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func assertClearedCookie(t *testing.T, resp *http.Response, name string) {
	t.Helper()
	c := findSetCookie(resp, name)
	if c == nil || (c.MaxAge >= 0 && c.Value != "") {
		t.Fatalf("expected %s cookie cleared in Set-Cookie, got %#v (headers=%v)", name, c, resp.Header.Values("Set-Cookie"))
	}
}

func countRows(t *testing.T, ctx context.Context, conn *database.Connection, query string, args ...any) int {
	t.Helper()
	rows, err := conn.Query(ctx, query, args...)
	if err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	defer func() { _ = rows.Close() }()
	var count int
	if rows.Next() {
		if err := rows.Scan(&count); err != nil {
			t.Fatalf("scan %q: %v", query, err)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows.Err %q: %v", query, err)
	}
	return count
}

func lookupTokenIDByHash(t *testing.T, ctx context.Context, conn *database.Connection, hash string) int64 {
	t.Helper()
	rows, err := conn.Query(ctx, "SELECT id FROM gocake_auth_tokens WHERE token_hash = ?", hash)
	if err != nil {
		t.Fatalf("lookupTokenIDByHash: %v", err)
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		t.Fatalf("no token row found for hash %s", hash)
	}
	var id int64
	if err := rows.Scan(&id); err != nil {
		t.Fatalf("scan token id: %v", err)
	}
	return id
}

func containsString(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}

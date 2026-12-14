package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/console"
	"github.com/gocake-dev/gocake/console/consoletest"
	"github.com/gocake-dev/gocake/database"
	"github.com/gocake-dev/gocake/datasource"
	"github.com/gocake-dev/gocake/deploy"
	"github.com/gocake-dev/gocake/jobs"
	"github.com/gocake-dev/gocake/mailer"
	"github.com/gocake-dev/gocake/routing"

	"github.com/gocake-dev/gocake-saas/internal/app"
	"github.com/gocake-dev/gocake-saas/plugins/billing"
	"github.com/gocake-dev/gocake-saas/testutil"
)

const testValidProdSalt = "a8f3e9c1b4d7025f6a8c3e1b9d4f7a2c5e8b0d3f6a9c1e4b7d0f3a6c9e2b5d8f"

type deployCheckPayload struct {
	OK     bool               `json:"ok"`
	Strict bool               `json:"strict"`
	Items  []deploy.CheckItem `json:"items"`
}

func findCheckItem(t *testing.T, items []deploy.CheckItem, name string) deploy.CheckItem {
	t.Helper()
	for _, it := range items {
		if it.Name == name {
			return it
		}
	}
	t.Fatalf("missing check item %q in %+v", name, items)
	return deploy.CheckItem{}
}

func setValidProdEnv(t *testing.T, dsn string) {
	t.Helper()
	testutil.SetDefaultDSN(t, dsn)
	t.Setenv("DEBUG", "false")
	t.Setenv("SECURITY_SALT", testValidProdSalt)
	t.Setenv("APP_FULL_BASE_URL", "https://saas.example.com")
	t.Setenv("MAILER_URL", "smtp://user:pass@smtp.example.com:587?tls=true")
	t.Setenv("MAIL_FROM", "noreply@saas.example.com")
	t.Setenv("MAILER_TRANSPORT", "")
	t.Setenv("EMAIL_TRANSPORT", "")
	t.Setenv("STRIPE_SECRET_KEY", "sk_test_prod_check_1234567890")
	t.Setenv("STRIPE_WEBHOOK_SECRET", "whsec_prod_check_1234567890")
	t.Setenv("STRIPE_PRICE_PRO", "price_pro_123")
	t.Setenv("STRIPE_PRICE_TEAM", "price_team_123")
	t.Setenv("TRUSTED_PROXIES", "172.16.0.0/12,fdaa::/16")
	t.Setenv("TRUST_PROXY", "")
	t.Setenv("GITHUB_CLIENT_ID", "")
	t.Setenv("GITHUB_CLIENT_SECRET", "")
	t.Setenv("GOCAKE_DEV_PORT", "")
}

func runDeployCheckCLI(t *testing.T, args ...string) (int, string, string, error) {
	t.Helper()
	datasource.Drop("default")
	a, err := app.New(
		app.WithLogger(slog.New(slog.DiscardHandler)),
		app.WithOptionalSecuritySalt(),
		app.WithAllowDevBillingInProd(),
		app.WithDeployCheckMode(),
	)
	if err != nil {
		return console.CodeError, "", "", err
	}
	defer func() { _ = a.Close() }()

	out := consoletest.NewStubOutput()
	errOut := consoletest.NewStubOutput()
	cio := console.NewConsoleIo(out, errOut, nil)
	code, runErr := console.NewCommandRunner(a, "cake").Run(
		context.Background(),
		append([]string{"cake", "deploy", "check"}, args...),
		cio,
	)
	return code, out.Output(), errOut.Output(), runErr
}

func TestDeployCheckStrictMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		setValidProdEnv(t, dsn)

		// Unmigrated database must fail migrations check.
		code, out, errOut, err := runDeployCheckCLI(t, "--strict", "--json")
		if err != nil || code != console.CodeError {
			t.Fatalf("%s unmigrated deploy check: code=%d err=%v errOut=%s out=%s", dialect, code, err, errOut, out)
		}
		var unmigrated deployCheckPayload
		if err := json.Unmarshal([]byte(out), &unmigrated); err != nil {
			t.Fatalf("%s invalid JSON: %v\n%s", dialect, err, out)
		}
		if unmigrated.OK {
			t.Fatalf("%s expected ok=false on unmigrated DB", dialect)
		}
		if got := findCheckItem(t, unmigrated.Items, "migrations"); got.Status != deploy.StatusFail {
			t.Fatalf("%s migrations status = %s, want fail (%+v)", dialect, got.Status, got)
		}

		// Run all migrations, then `deploy check --strict --json` must pass.
		datasource.Drop("default")
		migApp, err := app.New(
			app.WithLogger(slog.New(slog.DiscardHandler)),
			app.WithSecuritySalt(testValidProdSalt),
		)
		if err != nil {
			t.Fatalf("%s app.New for migrate: %v", dialect, err)
		}
		migOut := consoletest.NewStubOutput()
		migErrOut := consoletest.NewStubOutput()
		migCode, migErr := console.NewCommandRunner(migApp, "cake").Run(
			context.Background(),
			[]string{"cake", "migrations", "migrate", "--no-lock"},
			console.NewConsoleIo(migOut, migErrOut, nil),
		)
		_ = migApp.Close()
		if migErr != nil || migCode != console.CodeSuccess {
			t.Fatalf("%s migrate failed: code=%d err=%v out=%s errOut=%s", dialect, migCode, migErr, migOut.Output(), migErrOut.Output())
		}

		code, out, errOut, err = runDeployCheckCLI(t, "--strict", "--json")
		if err != nil || code != console.CodeSuccess {
			t.Fatalf("%s valid prod deploy check failed: code=%d err=%v errOut=%s out=%s", dialect, code, err, errOut, out)
		}
		var valid deployCheckPayload
		if err := json.Unmarshal([]byte(out), &valid); err != nil {
			t.Fatalf("%s valid JSON decode failed: %v\n%s", dialect, err, out)
		}
		if !valid.OK || !valid.Strict {
			t.Fatalf("%s expected ok=true strict=true, got %+v", dialect, valid)
		}
		for _, name := range []string{
			"debug",
			"security_salt",
			"app_full_base_url",
			"database_url",
			"database_ping",
			"migrations",
			"mailer_transport",
			"mailer_url",
			"billing_provider",
			"github_oauth",
			"mail_from",
			"proxy_trust",
		} {
			if item := findCheckItem(t, valid.Items, name); item.Status != deploy.StatusPass {
				t.Fatalf("%s check %q status = %s, want pass (%+v)", dialect, name, item.Status, item)
			}
		}
	})
}

func TestDeployCheckStrictRejectsMisconfigurations(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "prod-checks.sqlite")
	dsn := "sqlite:///" + dbPath
	setValidProdEnv(t, dsn)

	// Migrate once so only the targeted failure triggers in each subtest.
	migApp, err := app.New(app.WithLogger(slog.New(slog.DiscardHandler)), app.WithSecuritySalt(testValidProdSalt))
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	if code, runErr := console.NewCommandRunner(migApp, "cake").Run(
		context.Background(),
		[]string{"cake", "migrations", "migrate", "--no-lock"},
		console.NewConsoleIo(consoletest.NewStubOutput(), consoletest.NewStubOutput(), nil),
	); runErr != nil || code != console.CodeSuccess {
		t.Fatalf("migrate failed: code=%d err=%v", code, runErr)
	}
	_ = migApp.Close()

	cases := []struct {
		name      string
		mutateEnv func(t *testing.T)
		wantItem  string
	}{
		{
			name:      "debug_true",
			mutateEnv: func(t *testing.T) { t.Setenv("DEBUG", "true") },
			wantItem:  "debug",
		},
		{
			name:      "missing_security_salt",
			mutateEnv: func(t *testing.T) { t.Setenv("SECURITY_SALT", "") },
			wantItem:  "security_salt",
		},
		{
			name:      "weak_placeholder_salt",
			mutateEnv: func(t *testing.T) { t.Setenv("SECURITY_SALT", "replace-with-at-least-32-random-bytes") },
			wantItem:  "security_salt",
		},
		{
			name:      "short_security_salt",
			mutateEnv: func(t *testing.T) { t.Setenv("SECURITY_SALT", "short-salt-123") },
			wantItem:  "security_salt",
		},
		{
			name:      "http_base_url",
			mutateEnv: func(t *testing.T) { t.Setenv("APP_FULL_BASE_URL", "http://saas.example.com") },
			wantItem:  "app_full_base_url",
		},
		{
			name:      "malformed_base_url",
			mutateEnv: func(t *testing.T) { t.Setenv("APP_FULL_BASE_URL", "://bad-url") },
			wantItem:  "app_full_base_url",
		},
		{
			name: "memory_mailer_url",
			mutateEnv: func(t *testing.T) {
				t.Setenv("MAILER_URL", "memory://")
			},
			wantItem: "mailer_transport",
		},
		{
			name: "memory_mailer_transport_env",
			mutateEnv: func(t *testing.T) {
				t.Setenv("MAILER_URL", "")
				t.Setenv("MAILER_TRANSPORT", "memory")
			},
			wantItem: "mailer_transport",
		},
		{
			name: "missing_mailer",
			mutateEnv: func(t *testing.T) {
				t.Setenv("MAILER_URL", "")
				t.Setenv("MAILER_TRANSPORT", "")
			},
			wantItem: "mailer_transport",
		},
		{
			name: "mailer_transport_env_without_mailer_url",
			mutateEnv: func(t *testing.T) {
				t.Setenv("MAILER_URL", "")
				t.Setenv("MAILER_TRANSPORT", "smtp")
			},
			wantItem: "mailer_transport",
		},
		{
			name: "unsupported_mailer_url_scheme",
			mutateEnv: func(t *testing.T) {
				t.Setenv("MAILER_URL", "bogus://x")
			},
			wantItem: "mailer_url",
		},
		{
			name: "malformed_mailer_url",
			mutateEnv: func(t *testing.T) {
				t.Setenv("MAILER_URL", "://invalid-mailer")
			},
			wantItem: "mailer_url",
		},
		{
			name: "missing_stripe_credentials",
			mutateEnv: func(t *testing.T) {
				t.Setenv("STRIPE_SECRET_KEY", "")
				t.Setenv("STRIPE_WEBHOOK_SECRET", "")
			},
			wantItem: "billing_provider",
		},
		{
			name: "partial_stripe_credentials",
			mutateEnv: func(t *testing.T) {
				t.Setenv("STRIPE_SECRET_KEY", "sk_test_only")
				t.Setenv("STRIPE_WEBHOOK_SECRET", "")
			},
			wantItem: "billing_provider",
		},
		{
			name: "missing_stripe_price_pro",
			mutateEnv: func(t *testing.T) {
				t.Setenv("STRIPE_PRICE_PRO", "")
			},
			wantItem: "billing_provider",
		},
		{
			name: "missing_stripe_price_team",
			mutateEnv: func(t *testing.T) {
				t.Setenv("STRIPE_PRICE_TEAM", "")
			},
			wantItem: "billing_provider",
		},
		{
			name: "raw_slug_stripe_price_pro",
			mutateEnv: func(t *testing.T) {
				t.Setenv("STRIPE_PRICE_PRO", "pro")
			},
			wantItem: "billing_provider",
		},
		{
			name: "http_stripe_api_base_url",
			mutateEnv: func(t *testing.T) {
				t.Setenv("STRIPE_API_BASE_URL", "http://attacker.example")
			},
			wantItem: "billing_provider",
		},
		{
			name: "unset_mail_from",
			mutateEnv: func(t *testing.T) {
				t.Setenv("MAIL_FROM", "")
			},
			wantItem: "mail_from",
		},
		{
			name: "partial_github_oauth_id_only",
			mutateEnv: func(t *testing.T) {
				t.Setenv("GITHUB_CLIENT_ID", "gh_client_123")
				t.Setenv("GITHUB_CLIENT_SECRET", "")
			},
			wantItem: "github_oauth",
		},
		{
			name: "partial_github_oauth_secret_only",
			mutateEnv: func(t *testing.T) {
				t.Setenv("GITHUB_CLIENT_ID", "")
				t.Setenv("GITHUB_CLIENT_SECRET", "gh_secret_123")
			},
			wantItem: "github_oauth",
		},
		{
			name: "invalid_mail_from",
			mutateEnv: func(t *testing.T) {
				t.Setenv("MAIL_FROM", "not-an-email")
			},
			wantItem: "mail_from",
		},
		{
			name: "unset_proxy_trust",
			mutateEnv: func(t *testing.T) {
				t.Setenv("TRUSTED_PROXIES", "")
				t.Setenv("TRUST_PROXY", "")
			},
			wantItem: "proxy_trust",
		},
		{
			name: "invalid_trusted_proxies",
			mutateEnv: func(t *testing.T) {
				t.Setenv("TRUSTED_PROXIES", "not-a-cidr")
			},
			wantItem: "proxy_trust",
		},
		{
			name: "blanket_trust_proxy_without_cidrs",
			mutateEnv: func(t *testing.T) {
				t.Setenv("TRUSTED_PROXIES", "")
				t.Setenv("TRUST_PROXY", "true")
			},
			wantItem: "proxy_trust",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setValidProdEnv(t, dsn)
			tc.mutateEnv(t)

			code, out, errOut, err := runDeployCheckCLI(t, "--strict", "--json")
			if err != nil || code != console.CodeError {
				t.Fatalf("expected CodeError with nil run err, got code=%d err=%v errOut=%s out=%s", code, err, errOut, out)
			}
			var payload deployCheckPayload
			if err := json.Unmarshal([]byte(out), &payload); err != nil {
				t.Fatalf("invalid JSON: %v\n%s", err, out)
			}
			if payload.OK {
				t.Fatalf("expected ok=false for %s, got %+v", tc.name, payload)
			}
			item := findCheckItem(t, payload.Items, tc.wantItem)
			if item.Status != deploy.StatusFail && item.Status != deploy.StatusWarn {
				t.Fatalf("expected item %q to be fail/warn, got %+v", tc.wantItem, item)
			}
		})
	}

	// Non-strict mode allows warnings (memory mailer) while strict fails.
	setValidProdEnv(t, dsn)
	t.Setenv("MAILER_URL", "memory://")
	code, out, _, err := runDeployCheckCLI(t, "--json")
	if err != nil || code != console.CodeSuccess {
		t.Fatalf("non-strict memory mailer should pass with warning, got code=%d err=%v out=%s", code, err, out)
	}
	var warnPayload deployCheckPayload
	if err := json.Unmarshal([]byte(out), &warnPayload); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if !warnPayload.OK || findCheckItem(t, warnPayload.Items, "mailer_transport").Status != deploy.StatusWarn {
		t.Fatalf("expected ok=true and mailer_transport=warn in non-strict mode, got %+v", warnPayload)
	}

	// Unset MAIL_FROM emits warn (allowed in non-strict, rejected in --strict).
	setValidProdEnv(t, dsn)
	t.Setenv("MAIL_FROM", "")
	code, out, _, err = runDeployCheckCLI(t, "--json")
	if err != nil || code != console.CodeSuccess {
		t.Fatalf("non-strict unset MAIL_FROM should warn and pass, got code=%d err=%v out=%s", code, err, out)
	}
	var mailWarnPayload deployCheckPayload
	if err := json.Unmarshal([]byte(out), &mailWarnPayload); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if !mailWarnPayload.OK || findCheckItem(t, mailWarnPayload.Items, "mail_from").Status != deploy.StatusWarn {
		t.Fatalf("expected ok=true and mail_from=warn in non-strict mode, got %+v", mailWarnPayload)
	}

	// Unsupported MAILER_URL (e.g. bogus://x) must explicitly FAIL even in non-strict mode.
	setValidProdEnv(t, dsn)
	t.Setenv("MAILER_URL", "bogus://x")
	code, out, _, err = runDeployCheckCLI(t, "--json")
	if err != nil || code != console.CodeError {
		t.Fatalf("unsupported MAILER_URL should fail even without --strict, got code=%d err=%v out=%s", code, err, out)
	}
	var bogusMailerPayload deployCheckPayload
	if err := json.Unmarshal([]byte(out), &bogusMailerPayload); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if bogusMailerPayload.OK || findCheckItem(t, bogusMailerPayload.Items, "mailer_url").Status != deploy.StatusFail {
		t.Fatalf("expected ok=false and mailer_url=fail for bogus://x, got %+v", bogusMailerPayload)
	}

	// Table output succeeds for valid prod env.
	setValidProdEnv(t, dsn)
	code, out, _, err = runDeployCheckCLI(t, "--strict")
	if err != nil || code != console.CodeSuccess || !strings.Contains(out, "All production preflight checks passed.") {
		t.Fatalf("table deploy check failed: code=%d err=%v out=%s", code, err, out)
	}
}

func TestAppProductionBootGuardsAndMailFrom(t *testing.T) {
	t.Setenv("SECURITY_SALT", testValidProdSalt)
	t.Setenv("GOCAKE_DEV_PORT", "")
	t.Setenv("DEBUG", "false")
	t.Setenv("STRIPE_SECRET_KEY", "")
	t.Setenv("STRIPE_WEBHOOK_SECRET", "")

	// DEBUG=false refuses DevBillingProvider when Stripe credentials are absent.
	if _, err := app.New(app.WithLogger(slog.New(slog.DiscardHandler))); !errors.Is(err, billing.ErrDevBillingInProduction) {
		t.Fatalf("expected ErrDevBillingInProduction, got %v", err)
	}

	// Partial Stripe credentials fail cleanly.
	t.Setenv("STRIPE_SECRET_KEY", "sk_test_partial")
	if _, err := app.New(app.WithLogger(slog.New(slog.DiscardHandler))); err == nil || !strings.Contains(err.Error(), "STRIPE_WEBHOOK_SECRET") {
		t.Fatalf("expected clear STRIPE_WEBHOOK_SECRET error, got %v", err)
	}

	// Valid Stripe credentials + MAIL_FROM succeed in DEBUG=false and propagate From address.
	dbPath := filepath.Join(t.TempDir(), "prod-boot.sqlite")
	testutil.SetDefaultDSN(t, "sqlite:///"+dbPath)
	t.Setenv("APP_FULL_BASE_URL", "https://saas.example.com")
	t.Cleanup(func() { _ = routing.SetFullBaseURL("") })
	t.Setenv("STRIPE_WEBHOOK_SECRET", "whsec_valid_123")
	t.Setenv("STRIPE_PRICE_PRO", "price_prod_pro_123")
	t.Setenv("STRIPE_PRICE_TEAM", "price_prod_team_123")
	t.Setenv("MAIL_FROM", "support@saas.example.com")

	migApp, err := app.New(
		app.WithLogger(slog.New(slog.DiscardHandler)),
	)
	if err != nil {
		t.Fatalf("app.New for migrate: %v", err)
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
	memMailer := mailer.NewMemoryTransport()
	a, err := app.New(
		app.WithLogger(slog.New(slog.DiscardHandler)),
		app.WithMailerTransport(memMailer),
	)
	if err != nil {
		t.Fatalf("app.New with valid prod config: %v", err)
	}
	defer func() { _ = a.Close() }()
	if a.Billing() == nil || a.Billing().IsDevProvider() || a.Billing().Provider().Name() != billing.ProviderStripe {
		t.Fatalf("expected StripeProvider active in DEBUG=false")
	}
	if err := a.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if err := a.InitJobs(); err != nil {
		t.Fatalf("InitJobs: %v", err)
	}
	srvCfg, err := a.ServerConfig()
	if err != nil {
		t.Fatalf("ServerConfig: %v", err)
	}
	srv := httptest.NewServer(cakehttp.NewServer(a, srvCfg, slog.New(slog.DiscardHandler)))
	defer srv.Close()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	_, regPage := mustGet(t, client, srv.URL+"/auth/register")
	regCSRF := extractInputCSRF(t, regPage)
	regResp, regBody := mustPostForm(t, client, srv.URL+"/auth/register", map[string]string{
		"_csrfToken": regCSRF,
		"name":       "Prod User",
		"email":      "prod@example.com",
		"password":   "correct-password-123",
	})
	if regResp.StatusCode != http.StatusFound {
		t.Fatalf("POST /auth/register = %d body=%s", regResp.StatusCode, regBody)
	}
	rawConn, err := datasource.Get("default")
	if err != nil {
		t.Fatal(err)
	}
	conn := rawConn.(*database.Connection)
	if processed, jobErr := jobs.RunAllPending(context.Background(), conn, a.JobRegistry()); jobErr != nil || processed != 1 {
		t.Fatalf("RunAllPending = (%d, %v)", processed, jobErr)
	}
	memMailer.AssertCount(t, 1)
	if gotFrom := memMailer.Last().GetFrom(); gotFrom["support@saas.example.com"] == "" {
		t.Fatalf("expected From address support@saas.example.com from MAIL_FROM, got %+v", gotFrom)
	}
}

func TestDeploymentArtifactsInSyncWithCLI(t *testing.T) {
	root := repoRoot(t)

	dockerfileRaw, err := os.ReadFile(filepath.Join(root, "Dockerfile"))
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	dockerfile := string(dockerfileRaw)
	for _, want := range []string{
		"FROM golang:1.27 AS builder",
		"CGO_ENABLED=0 GOOS=linux go build",
		"./cmd/cake",
		"FROM gcr.io/distroless/static-debian12:nonroot",
		"USER nonroot:nonroot",
		`ENTRYPOINT ["/app/cake"]`,
		`CMD ["server", "-H", "0.0.0.0", "-p", "8080"]`,
	} {
		if !strings.Contains(dockerfile, want) {
			t.Errorf("Dockerfile missing %q:\n%s", want, dockerfile)
		}
	}

	dockerignoreRaw, err := os.ReadFile(filepath.Join(root, ".dockerignore"))
	if err != nil {
		t.Fatalf("read .dockerignore: %v", err)
	}
	dockerignore := string(dockerignoreRaw)
	for _, want := range []string{".git", ".env", "!.env.example", "*.sqlite"} {
		if !strings.Contains(dockerignore, want) {
			t.Errorf(".dockerignore missing %q:\n%s", want, dockerignore)
		}
	}

	envRaw, err := os.ReadFile(filepath.Join(root, ".env.example"))
	if err != nil {
		t.Fatalf("read .env.example: %v", err)
	}
	envExample := string(envRaw)
	for _, want := range []string{
		"DEBUG=false",
		"SECURITY_SALT=",
		"APP_FULL_BASE_URL=",
		"PORT=8080",
		"TRUSTED_PROXIES=",
		"DATABASE_URL=",
		"MAILER_URL=",
		"MAIL_FROM=",
		"REALTIME_BROKER=dbpoll",
		"EMBEDDED_WORKER=false",
		"STRIPE_SECRET_KEY=",
		"STRIPE_WEBHOOK_SECRET=",
		"STRIPE_PRICE_PRO=",
		"STRIPE_PRICE_TEAM=",
		"GITHUB_CLIENT_ID=",
		"GITHUB_CLIENT_SECRET=",
	} {
		if !strings.Contains(envExample, want) {
			t.Errorf(".env.example missing %q", want)
		}
	}
	for _, forbidden := range []string{"sk_live_", "whsec_", "ghp_", "\nTRUST_PROXY=true", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		if strings.Contains(envExample, forbidden) {
			t.Errorf(".env.example contains unsafe/secret-like literal %q", forbidden)
		}
	}

	flyRaw, err := os.ReadFile(filepath.Join(root, "fly.toml"))
	if err != nil {
		t.Fatalf("read fly.toml: %v", err)
	}
	flyTOML := string(flyRaw)
	for _, want := range []string{
		`app = "gocake-saas"`,
		`TRUSTED_PROXIES = "172.16.0.0/12,fdaa::/16"`,
		`REALTIME_BROKER = "dbpoll"`,
		`EMBEDDED_WORKER = "false"`,
		`release_command = "migrations migrate"`,
		`web = "server -H 0.0.0.0 -p 8080"`,
		`worker = "jobs work"`,
		`path = "/healthz"`,
		`processes = ["web"]`,
	} {
		if !strings.Contains(flyTOML, want) {
			t.Errorf("fly.toml missing %q:\n%s", want, flyTOML)
		}
	}
	if strings.Contains("\n"+flyTOML, "\n  TRUST_PROXY = \"true\"") || strings.Contains("\n"+flyTOML, "\nTRUST_PROXY = \"true\"") {
		t.Errorf("fly.toml must not enable blanket TRUST_PROXY without TRUSTED_PROXIES:\n%s", flyTOML)
	}

	// Verify commands referenced in Dockerfile & fly.toml exist on Application.Console.
	dbPath := filepath.Join(t.TempDir(), "commands.sqlite")
	testutil.SetDefaultDSN(t, "sqlite:///"+dbPath)
	a, err := app.New(
		app.WithLogger(slog.New(slog.DiscardHandler)),
		app.WithOptionalSecuritySalt(),
		app.WithAllowDevBillingInProd(),
	)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	defer func() { _ = a.Close() }()
	if err := a.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	cmds := a.Console(console.NewCommandCollection())
	for _, cmdName := range []string{
		"server",
		"migrations migrate",
		"jobs work",
		"deploy check",
		"deploy init",
		"deploy run",
	} {
		if !cmds.Has(cmdName) {
			t.Errorf("CLI missing command %q referenced by deployment config", cmdName)
		}
	}
}

func TestProductionSessionCookieSecureWithoutProxyHeaders(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "session-secure.sqlite")
	setValidProdEnv(t, "sqlite:///"+dbPath)
	t.Setenv("TRUSTED_PROXIES", "")
	t.Setenv("TRUST_PROXY", "")

	prodApp, err := app.New(app.WithLogger(slog.New(slog.DiscardHandler)))
	if err != nil {
		t.Fatalf("app.New prod: %v", err)
	}
	defer func() { _ = prodApp.Close() }()
	if err := prodApp.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap prod: %v", err)
	}
	cfg, err := prodApp.ServerConfig()
	if err != nil {
		t.Fatalf("ServerConfig prod: %v", err)
	}
	if !cfg.Session.Secure {
		t.Fatalf("expected Session.Secure=true when DEBUG=false and APP_FULL_BASE_URL is https")
	}

	// Debug mode must keep Session.Secure=false so local HTTP development works.
	t.Setenv("DEBUG", "true")
	datasource.Drop("default")
	devApp, err := app.New(app.WithLogger(slog.New(slog.DiscardHandler)))
	if err != nil {
		t.Fatalf("app.New dev: %v", err)
	}
	defer func() { _ = devApp.Close() }()
	if err := devApp.Bootstrap(context.Background()); err != nil {
		t.Fatalf("Bootstrap dev: %v", err)
	}
	devCfg, err := devApp.ServerConfig()
	if err != nil {
		t.Fatalf("ServerConfig dev: %v", err)
	}
	if devCfg.Session.Secure {
		t.Fatalf("expected Session.Secure=false when DEBUG=true")
	}
}

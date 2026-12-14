package billing_test

import (
	"bytes"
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
	"sync/atomic"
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
	"github.com/gocake-dev/gocake/migrations"
	"github.com/gocake-dev/gocake/routing"
	"github.com/gocake-dev/gocake/utility"
	"github.com/gocake-dev/gocake/view"

	"github.com/gocake-dev/gocake-saas/plugins/billing"
	"github.com/gocake-dev/gocake-saas/testutil"
)

var billingCSRFRe = regexp.MustCompile(`name="_csrfToken"\s+value="([^"]+)"`)

type testTenant struct {
	wsID string
	slug string
	role string
}

type mockStripeServer struct {
	srv *httptest.Server

	mu             sync.Mutex
	subStatus      string
	subPlan        string
	subPriceID     string
	subWorkspaceID string
	subCustomerID  string
	subPeriodEnd   int64
	subsByID       map[string]billing.ProviderSubscription
	checkoutCalls  int
	portalCalls    int
	fetchCalls     int
	lastAuthHeader string
	lastIdempKey   string
	lastForm       url.Values
	checkoutURL    string
	portalURL      string
	oversizeFetch  bool
	failStatusCode int
}

func newMockStripeServer(t *testing.T) *mockStripeServer {
	t.Helper()
	m := &mockStripeServer{
		subStatus:      billing.StatusActive,
		subPlan:        billing.PlanPro,
		subPriceID:     "price_pro_test",
		subWorkspaceID: "ws-alpha",
		subCustomerID:  "cus_test_123",
		subPeriodEnd:   time.Now().Add(30 * 24 * time.Hour).UTC().Unix(),
		checkoutURL:    "https://checkout.stripe.com/c/pay/cs_test_123",
		portalURL:      "https://billing.stripe.com/p/session/bps_test_123",
	}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.lastAuthHeader = r.Header.Get("Authorization")
		m.lastIdempKey = r.Header.Get("Idempotency-Key")
		failCode := m.failStatusCode
		oversize := m.oversizeFetch
		checkoutURL := m.checkoutURL
		portalURL := m.portalURL
		subStatus := m.subStatus
		subPlan := m.subPlan
		subPriceID := m.subPriceID
		subWS := m.subWorkspaceID
		subCust := m.subCustomerID
		subEnd := m.subPeriodEnd
		m.mu.Unlock()

		if failCode >= 400 {
			if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/subscriptions/") {
				m.mu.Lock()
				m.fetchCalls++
				m.mu.Unlock()
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(failCode)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{"message": "simulated stripe failure"},
			})
			return
		}

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/checkout/sessions":
			raw, _ := io.ReadAll(r.Body)
			vals, _ := url.ParseQuery(string(raw))
			m.mu.Lock()
			m.checkoutCalls++
			m.lastForm = vals
			m.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":  "cs_test_123",
				"url": checkoutURL,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/billing_portal/sessions":
			raw, _ := io.ReadAll(r.Body)
			vals, _ := url.ParseQuery(string(raw))
			m.mu.Lock()
			m.portalCalls++
			m.lastForm = vals
			m.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":  "bps_test_123",
				"url": portalURL,
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/subscriptions/"):
			subID := strings.TrimPrefix(r.URL.Path, "/v1/subscriptions/")
			m.mu.Lock()
			m.fetchCalls++
			byID, hasOverride := m.subsByID[subID]
			m.mu.Unlock()
			if oversize {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(bytes.Repeat([]byte(" "), (1<<20)+128))
				return
			}
			if hasOverride {
				subCust = byID.CustomerID
				subStatus = byID.Status
				subWS = byID.WorkspaceID
				subPlan = byID.PlanCode
				subPriceID = byID.PriceID
				if byID.CurrentPeriodEnd != nil && !byID.CurrentPeriodEnd.IsZero() {
					subEnd = byID.CurrentPeriodEnd.UTC().Unix()
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                 subID,
				"object":             "subscription",
				"customer":           map[string]any{"id": subCust},
				"status":             subStatus,
				"current_period_end": subEnd,
				"metadata": map[string]string{
					"workspace_id": subWS,
					"plan_code":    subPlan,
				},
				"items": map[string]any{
					"data": []map[string]any{
						{
							"price": map[string]any{
								"id":       subPriceID,
								"metadata": map[string]string{"plan_code": subPlan},
							},
						},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockStripeServer) setSubscription(status, plan, priceID, wsID, custID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.subStatus = status
	m.subPlan = plan
	m.subPriceID = priceID
	m.subWorkspaceID = wsID
	m.subCustomerID = custID
}

func (m *mockStripeServer) setSubscriptionForID(sub billing.ProviderSubscription) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.subsByID == nil {
		m.subsByID = make(map[string]billing.ProviderSubscription)
	}
	m.subsByID[sub.ID] = sub
}

func (m *mockStripeServer) setFailStatusCode(code int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failStatusCode = code
}

func (m *mockStripeServer) counts() (checkoutCalls, portalCalls, fetchCalls int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.checkoutCalls, m.portalCalls, m.fetchCalls
}

func (m *mockStripeServer) lastFormValues() url.Values {
	m.mu.Lock()
	defer m.mu.Unlock()
	copied := make(url.Values, len(m.lastForm))
	for k, v := range m.lastForm {
		copied[k] = append([]string(nil), v...)
	}
	return copied
}

type standaloneBillingApp struct {
	base    *cakehttp.BaseApplication
	routes  *routing.RouteCollection
	tmpl    *view.Templates
	plug    *billing.Plugin
	tenants map[string]map[string]testTenant // userID -> slug -> tenant
	mu      sync.RWMutex
}

func (a *standaloneBillingApp) Middleware(q *cakehttp.MiddlewareQueue) *cakehttp.MiddlewareQueue {
	csrf := cakehttp.NewCsrfProtectionMiddleware(cakehttp.CsrfConfig{
		HTTPOnly: true,
		SkipCheck: func(req *cakehttp.ServerRequest) bool {
			return req != nil && req.Path() == billing.WebhookPath
		},
	})
	crossOrigin, err := cakehttp.NewCrossOriginProtectionMiddleware(cakehttp.CrossOriginProtectionConfig{
		SkipCheck: func(req *cakehttp.ServerRequest) bool {
			return req != nil && req.Path() == billing.WebhookPath
		},
	})
	if err != nil {
		panic(err)
	}
	return q.Add(
		cakeerror.NewMiddleware(cakeerror.Config{Templates: a.tmpl, Logger: slog.New(slog.DiscardHandler)}),
		// Run PreserveRawBodyMiddleware BEFORE BodyParserMiddleware to prove
		// BodyParserMiddleware cannot destroy raw webhook bytes for HMAC verification.
		billing.PreserveRawBodyMiddleware(billing.WebhookPath),
		cakehttp.NewBodyParserMiddleware(cakehttp.BodyParserConfig{}),
		crossOrigin,
		csrf,
		cakehttp.MiddlewareFunc(func(req *cakehttp.ServerRequest, next cakehttp.Handler) (*cakehttp.Response, error) {
			if req == nil || !strings.HasPrefix(req.Path(), "/w/") {
				return next.Handle(req)
			}
			uid := req.HeaderLine("X-Test-User")
			if uid == "" {
				return nil, &cakehttp.HTTPError{Code: http.StatusUnauthorized, Message: "Authentication required."}
			}
			rest := strings.TrimPrefix(req.Path(), "/w/")
			slug, _, _ := strings.Cut(rest, "/")
			a.mu.RLock()
			bySlug := a.tenants[uid]
			ten, ok := bySlug[slug]
			a.mu.RUnlock()
			if !ok {
				return nil, cakehttp.NewNotFoundError("Workspace not found.")
			}
			req = req.WithAttribute("test_user_id", uid).WithAttribute("test_tenant", ten)
			return next.Handle(req)
		}),
		routing.NewRoutingMiddleware(a.routes),
	)
}

func (a *standaloneBillingApp) Handle(req *cakehttp.ServerRequest) (*cakehttp.Response, error) {
	return a.base.Handle(req)
}

func configureConn(t *testing.T, dsn string) *database.Connection {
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

func migrateBillingTestDB(t *testing.T, ctx context.Context, conn *database.Connection) {
	t.Helper()
	src := migrations.NewSource()
	jobs.RegisterMigrations(src)
	billing.RegisterMigrations(src)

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

type billingTestEnv struct {
	plug   *billing.Plugin
	conn   *database.Connection
	reg    *jobs.Registry
	queue  *jobs.Queue
	srv    *httptest.Server
	app    *standaloneBillingApp
	now    atomic.Int64
	audits []string
	auditM sync.Mutex
}

func setupStandaloneBillingEnv(t *testing.T, dsn string, cfgMutator func(*billing.Config, *billingTestEnv)) *billingTestEnv {
	t.Helper()
	utility.SetSalt("test-salt-at-least-32-characters-long-for-hmac-billing")
	t.Cleanup(func() {
		_ = routing.SetFullBaseURL("")
	})

	conn := configureConn(t, dsn)
	ctx := context.Background()
	migrateBillingTestDB(t, ctx, conn)

	reg := jobs.NewRegistry()
	queue := jobs.NewQueue(conn)

	env := &billingTestEnv{
		conn:  conn,
		reg:   reg,
		queue: queue,
	}
	env.now.Store(time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC).Unix())

	tenants := map[string]map[string]testTenant{
		"user-alice": {
			"alpha": {wsID: "ws-alpha", slug: "alpha", role: billing.RoleOwner},
		},
		"user-bob": {
			"alpha": {wsID: "ws-alpha", slug: "alpha", role: "member"},
			"beta":  {wsID: "ws-beta", slug: "beta", role: billing.RoleOwner},
		},
		"user-carol": {
			"alpha": {wsID: "ws-alpha", slug: "alpha", role: "admin"},
		},
	}

	cfg := billing.Config{
		JobQueue: queue,
		BaseURL:  "https://billing.example.test",
		Logger:   slog.New(slog.DiscardHandler),
		Now: func() time.Time {
			return time.Unix(env.now.Load(), 0).UTC()
		},
		CurrentUserIDFromRequest: func(req *cakehttp.ServerRequest) (string, bool) {
			if raw, ok := req.Attribute("test_user_id"); ok {
				if uid, ok := raw.(string); ok && uid != "" {
					return uid, true
				}
			}
			return "", false
		},
		TenantFromRequest: func(req *cakehttp.ServerRequest) (wsID, slug, role string, ok bool) {
			if raw, has := req.Attribute("test_tenant"); has {
				if ten, ok := raw.(testTenant); ok && ten.wsID != "" {
					return ten.wsID, ten.slug, ten.role, true
				}
			}
			return "", "", "", false
		},
		SeatUsage: func(_ context.Context, wsID string) (int, error) {
			if wsID == "ws-alpha" {
				return 3, nil
			}
			return 1, nil
		},
		Audit: func(_ context.Context, wsID, actorID, verb, object string, meta map[string]any) error {
			env.auditM.Lock()
			env.audits = append(env.audits, verb+":"+wsID+":"+actorID+":"+object)
			env.auditM.Unlock()
			return nil
		},
	}
	if cfgMutator != nil {
		cfgMutator(&cfg, env)
	}

	plug := billing.New(cfg)
	env.plug = plug
	if err := plug.RegisterJobs(queue, reg, nil); err != nil {
		t.Fatalf("RegisterJobs: %v", err)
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

	tmpl := view.NewTemplates(appFS, false)
	name, subFS := plug.Templates()
	tmpl.AddPluginTemplates(name, subFS)

	factory := controller.NewFactory().SetTemplates(tmpl)
	plug.RegisterControllers(factory)

	routes := routing.NewRouteCollection()
	plug.Routes(routing.NewRouteBuilder(routes, "/", nil))

	app := &standaloneBillingApp{
		base:    cakehttp.NewBaseApplication("", nil, factory),
		routes:  routes,
		tmpl:    tmpl,
		plug:    plug,
		tenants: tenants,
	}
	env.app = app
	env.srv = httptest.NewServer(cakehttp.NewServer(app, cakehttp.ServerConfig{}, slog.New(slog.DiscardHandler)))
	t.Cleanup(env.srv.Close)
	return env
}

func TestProductionConfigGuardAndStripeConfigValidation(t *testing.T) {
	devPlug := billing.New()
	if !devPlug.IsDevProvider() {
		t.Fatal("expected zero-config billing.New() to default to DevBillingProvider")
	}
	if err := devPlug.ValidateProductionConfig(false); !errors.Is(err, billing.ErrDevBillingInProduction) {
		t.Fatalf("ValidateProductionConfig(false) = %v, want ErrDevBillingInProduction", err)
	}
	if err := devPlug.ValidateProductionConfig(true); err != nil {
		t.Fatalf("ValidateProductionConfig(true) = %v, want nil", err)
	}

	partialPlug := billing.New(billing.Config{StripeSecretKey: "sk_test_only"})
	if partialPlug.IsDevProvider() {
		t.Fatal("partial Stripe config must not silently masquerade as DevBillingProvider")
	}
	if err := partialPlug.ValidateProviderConfig(); err == nil {
		t.Fatal("expected ValidateProviderConfig to fail when STRIPE_WEBHOOK_SECRET is missing")
	}
	if err := partialPlug.ValidateProductionConfig(true); err == nil {
		t.Fatal("expected ValidateProductionConfig(true) to reject partial Stripe config")
	}

	stripeMissingPrices := billing.New(billing.Config{
		StripeSecretKey:     "sk_test_123",
		StripeWebhookSecret: "whsec_test_123",
	})
	if stripeMissingPrices.IsDevProvider() {
		t.Fatal("expected StripeProvider not to report IsDevProvider")
	}
	if err := stripeMissingPrices.ValidateProductionConfig(false); err == nil || !strings.Contains(err.Error(), "STRIPE_PRICE_PRO") {
		t.Fatalf("expected missing STRIPE_PRICE_PRO error in ValidateProductionConfig(false), got %v", err)
	}

	stripeRawSlugPrice := billing.New(billing.Config{
		StripeSecretKey:     "sk_test_123",
		StripeWebhookSecret: "whsec_test_123",
		StripePriceIDs: map[string]string{
			billing.PlanPro:  "pro",
			billing.PlanTeam: "price_team_123",
		},
	})
	if err := stripeRawSlugPrice.ValidateProductionConfig(false); err == nil || !strings.Contains(err.Error(), "STRIPE_PRICE_PRO") {
		t.Fatalf("expected raw-slug STRIPE_PRICE_PRO rejected, got %v", err)
	}

	stripeHTTPBase := billing.New(billing.Config{
		StripeSecretKey:     "sk_test_123",
		StripeWebhookSecret: "whsec_test_123",
		StripeAPIBaseURL:    "http://attacker.example",
		StripePriceIDs: map[string]string{
			billing.PlanPro:  "price_pro_123",
			billing.PlanTeam: "price_team_123",
		},
	})
	if err := stripeHTTPBase.ValidateProductionConfig(false); err == nil || !strings.Contains(err.Error(), "STRIPE_API_BASE_URL") {
		t.Fatalf("expected non-HTTPS STRIPE_API_BASE_URL rejected when DEBUG=false, got %v", err)
	}

	stripePlug := billing.New(billing.Config{
		StripeSecretKey:     "sk_test_123",
		StripeWebhookSecret: "whsec_test_123",
		StripePriceIDs: map[string]string{
			billing.PlanPro:  "price_pro_123",
			billing.PlanTeam: "price_team_123",
		},
	})
	if stripePlug.IsDevProvider() {
		t.Fatal("expected StripeProvider not to report IsDevProvider")
	}
	if err := stripePlug.ValidateProductionConfig(false); err != nil {
		t.Fatalf("ValidateProductionConfig(false) with valid Stripe config = %v, want nil", err)
	}
}

func TestStripeProviderHTTPAndCryptoVerification(t *testing.T) {
	mock := newMockStripeServer(t)
	sp, err := billing.NewStripeProvider(billing.StripeConfig{
		SecretKey:        "sk_test_super_secret",
		WebhookSecret:    "whsec_test_secret_123",
		APIBaseURL:       mock.srv.URL,
		WebhookTolerance: 5 * time.Minute,
		PriceIDs: map[string]string{
			billing.PlanPro:  "price_pro_test",
			billing.PlanTeam: "price_team_test",
		},
	})
	if err != nil {
		t.Fatalf("NewStripeProvider: %v", err)
	}

	ctx := context.Background()
	cs, err := sp.CreateCheckoutSession(ctx, billing.CheckoutRequest{
		WorkspaceID:    "ws-alpha",
		PlanCode:       billing.PlanPro,
		SuccessURL:     "https://app.example.com/w/alpha/billing?checkout=success",
		CancelURL:      "https://app.example.com/w/alpha/billing?checkout=cancel",
		IdempotencyKey: "idem-123",
	})
	if err != nil {
		t.Fatalf("CreateCheckoutSession: %v", err)
	}
	if cs.URL != "https://checkout.stripe.com/c/pay/cs_test_123" || cs.ID != "cs_test_123" {
		t.Fatalf("unexpected CheckoutSession: %+v", cs)
	}
	if mock.lastAuthHeader != "Bearer sk_test_super_secret" || mock.lastIdempKey != "idem-123" {
		t.Fatalf("unexpected auth/idempotency headers: auth=%q idem=%q", mock.lastAuthHeader, mock.lastIdempKey)
	}
	if mock.lastForm.Get("line_items[0][price]") != "price_pro_test" || mock.lastForm.Get("client_reference_id") != "ws-alpha" {
		t.Fatalf("unexpected Stripe checkout form params: %v", mock.lastForm)
	}

	ps, err := sp.CreatePortalSession(ctx, billing.PortalRequest{
		WorkspaceID: "ws-alpha",
		CustomerID:  "cus_test_123",
		ReturnURL:   "https://app.example.com/w/alpha/billing",
	})
	if err != nil || ps.URL != "https://billing.stripe.com/p/session/bps_test_123" {
		t.Fatalf("CreatePortalSession = (%+v, %v)", ps, err)
	}

	sub, err := sp.FetchSubscription(ctx, "sub_123")
	if err != nil {
		t.Fatalf("FetchSubscription: %v", err)
	}
	if sub.ID != "sub_123" || sub.CustomerID != "cus_test_123" || sub.PlanCode != billing.PlanPro || sub.Status != billing.StatusActive {
		t.Fatalf("unexpected ProviderSubscription: %+v", sub)
	}

	// Oversized Stripe API response is rejected by io.LimitReader cap.
	mock.mu.Lock()
	mock.oversizeFetch = true
	mock.mu.Unlock()
	if _, err := sp.FetchSubscription(ctx, "sub_123"); err == nil {
		t.Fatal("expected error for oversized Stripe response")
	}
	mock.mu.Lock()
	mock.oversizeFetch = false
	mock.failStatusCode = http.StatusBadGateway
	mock.mu.Unlock()
	if _, err := sp.FetchSubscription(ctx, "sub_123"); !errors.Is(err, billing.ErrStripeAPI) || strings.Contains(err.Error(), "sk_test_super_secret") {
		t.Fatalf("expected ErrStripeAPI without secret leak, got %v", err)
	}

	// VerifyWebhook: valid, rotated v1, tampered raw byte, wrong secret, malformed, expired & future timestamps.
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	rawBody := []byte(`{"id":"evt_1","type":"checkout.session.completed","data":{"object":{"client_reference_id":"ws-alpha","customer":"cus_1","subscription":"sub_1","payment_status":"paid"}}}`)
	validSig := billing.SignWebhookPayload("whsec_test_secret_123", rawBody, now)
	if ev, err := sp.VerifyWebhook(rawBody, validSig, now); err != nil || ev.EventID != "evt_1" || ev.ProviderSubscriptionID != "sub_1" {
		t.Fatalf("valid VerifyWebhook = (%+v, %v)", ev, err)
	}
	// Multiple v1 signatures (secret rotation): second v1 matches.
	_, v1Part, _ := strings.Cut(validSig, ",v1=")
	rotatedSig := "t=" + strings.TrimPrefix(strings.Split(validSig, ",")[0], "t=") + ",v1=deadbeef,v1=" + v1Part
	if _, err := sp.VerifyWebhook(rawBody, rotatedSig, now); err != nil {
		t.Fatalf("rotated v1 signature failed: %v", err)
	}
	// Single whitespace tamper breaks HMAC verification.
	tampered := append(bytes.Clone(rawBody), ' ')
	if _, err := sp.VerifyWebhook(tampered, validSig, now); !errors.Is(err, billing.ErrInvalidWebhookSignature) {
		t.Fatalf("tampered body should fail with ErrInvalidWebhookSignature, got %v", err)
	}
	// Expired (10m old) and far-future (10m ahead) timestamps rejected.
	expiredSig := billing.SignWebhookPayload("whsec_test_secret_123", rawBody, now.Add(-10*time.Minute))
	if _, err := sp.VerifyWebhook(rawBody, expiredSig, now); !errors.Is(err, billing.ErrInvalidWebhookSignature) {
		t.Fatalf("expired webhook should fail, got %v", err)
	}
	futureSig := billing.SignWebhookPayload("whsec_test_secret_123", rawBody, now.Add(10*time.Minute))
	if _, err := sp.VerifyWebhook(rawBody, futureSig, now); !errors.Is(err, billing.ErrInvalidWebhookSignature) {
		t.Fatalf("future webhook should fail, got %v", err)
	}
	// Malformed / missing header.
	for _, bad := range []string{"", "v1=abc", "t=notint,v1=abc", "t=123"} {
		if _, err := sp.VerifyWebhook(rawBody, bad, now); !errors.Is(err, billing.ErrInvalidWebhookSignature) {
			t.Fatalf("bad signature %q should fail, got %v", bad, err)
		}
	}
}

func TestStripeWebhookRawBodyIdempotencyAndReconciliationMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		mock := newMockStripeServer(t)
		const webhookSecret = "whsec_multidb_test_secret"
		env := setupStandaloneBillingEnv(t, dsn, func(cfg *billing.Config, _ *billingTestEnv) {
			cfg.StripeSecretKey = "sk_test_multidb"
			cfg.StripeWebhookSecret = webhookSecret
			cfg.StripeAPIBaseURL = mock.srv.URL
			cfg.StripePriceIDs = map[string]string{
				billing.PlanPro:  "price_pro_test",
				billing.PlanTeam: "price_team_test",
			}
		})
		ctx := context.Background()

		// Absent subscription defaults to free (3 seats).
		if plan, err := env.plug.Plan(ctx, "ws-alpha"); err != nil || plan != billing.PlanFree {
			t.Fatalf("%s: initial Plan = (%q, %v), want free", dialect, plan, err)
		}
		if limit, err := env.plug.SeatLimit(ctx, "ws-alpha"); err != nil || limit != billing.DefaultFreeSeats {
			t.Fatalf("%s: initial SeatLimit = (%d, %v), want 3", dialect, limit, err)
		}

		// Raw JSON with unusual spacing/formatting + Content-Type: application/json + cross-site headers
		// proving BodyParserMiddleware, CrossOriginProtection, and CSRF do NOT break or mutate raw bytes.
		rawPayload := []byte("{\n  \"id\" : \"evt_stripe_pro_1\",\n  \"type\" : \"checkout.session.completed\",\n  \"data\" : {\n    \"object\" : {\n      \"client_reference_id\" : \"ws-alpha\",\n      \"customer\" : \"cus_test_123\",\n      \"subscription\" : \"sub_test_pro_1\",\n      \"status\" : \"complete\",\n      \"payment_status\" : \"paid\",\n      \"metadata\" : { \"workspace_id\" : \"ws-alpha\", \"plan_code\" : \"pro\" }\n    }\n  }\n}")
		now := time.Unix(env.now.Load(), 0).UTC()
		sig := billing.SignWebhookPayload(webhookSecret, rawPayload, now)

		// 1. Tampered body & wrong signature & expired timestamp are rejected BEFORE touching DB/jobs.
		postWebhook := func(body []byte, sigHdr string) (*http.Response, string) {
			req, err := http.NewRequest(http.MethodPost, env.srv.URL+billing.WebhookPath, bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Sec-Fetch-Site", "cross-site")
			if sigHdr != "" {
				req.Header.Set("Stripe-Signature", sigHdr)
			}
			resp, err := env.srv.Client().Do(req)
			if err != nil {
				t.Fatalf("%s: POST webhook: %v", dialect, err)
			}
			out, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return resp, string(out)
		}

		tamperedResp, _ := postWebhook(append(bytes.Clone(rawPayload), ' '), sig)
		if tamperedResp.StatusCode != http.StatusBadRequest && tamperedResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: tampered webhook status = %d, want 400/401", dialect, tamperedResp.StatusCode)
		}
		expiredSig := billing.SignWebhookPayload(webhookSecret, rawPayload, now.Add(-10*time.Minute))
		expiredResp, _ := postWebhook(rawPayload, expiredSig)
		if expiredResp.StatusCode != http.StatusBadRequest && expiredResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: expired webhook status = %d, want 400/401", dialect, expiredResp.StatusCode)
		}
		if ev, err := env.plug.Store().FindBillingEventByEventID(ctx, "evt_stripe_pro_1"); err != nil || ev != nil {
			t.Fatalf("%s: failed webhooks must not persist event, got (%+v, %v)", dialect, ev, err)
		}
		if processed, err := jobs.RunAllPending(ctx, env.conn, env.reg); err != nil || processed != 0 {
			t.Fatalf("%s: failed webhooks must enqueue 0 jobs, got (%d, %v)", dialect, processed, err)
		}

		// Oversized payload (> 1 MiB) returns 413.
		oversized := bytes.Repeat([]byte("a"), int(billing.MaxWebhookBodyBytes)+100)
		oversizedResp, _ := postWebhook(oversized, sig)
		if oversizedResp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("%s: oversized webhook status = %d, want 413", dialect, oversizedResp.StatusCode)
		}

		// 2. Valid Stripe-signed webhook -> 200 OK, billing_events inserted, job enqueued & processed.
		okResp, okBody := postWebhook(rawPayload, sig)
		if okResp.StatusCode != http.StatusOK || !strings.Contains(okBody, `"received":true`) {
			t.Fatalf("%s: valid webhook = (%d, %s)", dialect, okResp.StatusCode, okBody)
		}
		evRow, err := env.plug.Store().FindBillingEventByEventID(ctx, "evt_stripe_pro_1")
		if err != nil || evRow == nil || evRow.ProcessedAt != nil {
			t.Fatalf("%s: expected unprocessed billing_event row, got (%+v, %v)", dialect, evRow, err)
		}

		processed, err := jobs.RunAllPending(ctx, env.conn, env.reg)
		if err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending = (%d, %v), want (1, nil)", dialect, processed, err)
		}
		if mock.fetchCalls != 1 {
			t.Fatalf("%s: expected FetchSubscription called once, got %d", dialect, mock.fetchCalls)
		}

		// Verify Plan, SeatLimit, and processed_at updated atomically.
		if plan, err := env.plug.Plan(ctx, "ws-alpha"); err != nil || plan != billing.PlanPro {
			t.Fatalf("%s: Plan after webhook = (%q, %v), want pro", dialect, plan, err)
		}
		if limit, err := env.plug.SeatLimit(ctx, "ws-alpha"); err != nil || limit != billing.DefaultProSeats {
			t.Fatalf("%s: SeatLimit after webhook = (%d, %v), want 25", dialect, limit, err)
		}
		evDone, err := env.plug.Store().FindBillingEventByEventID(ctx, "evt_stripe_pro_1")
		if err != nil || evDone == nil || evDone.ProcessedAt == nil {
			t.Fatalf("%s: expected processed_at populated, got (%+v, %v)", dialect, evDone, err)
		}

		// 3. Durable replay AFTER first job finished & left active jobs table -> 200 OK, 0 new jobs!
		replayResp, replayBody := postWebhook(rawPayload, sig)
		if replayResp.StatusCode != http.StatusOK || !strings.Contains(replayBody, `"duplicate":true`) {
			t.Fatalf("%s: replay webhook = (%d, %s), want 200 duplicate:true", dialect, replayResp.StatusCode, replayBody)
		}
		if processed2, err := jobs.RunAllPending(ctx, env.conn, env.reg); err != nil || processed2 != 0 {
			t.Fatalf("%s: duplicate replay enqueued unexpected job: (%d, %v)", dialect, processed2, err)
		}

		// 4. Out-of-order webhook reconciliation: webhook claims "active" for team,
		// but authoritative Stripe GET /v1/subscriptions/{id} returns "canceled" -> drops back to free (3 seats).
		mock.setSubscription(billing.StatusCanceled, billing.PlanTeam, "price_team_test", "ws-alpha", "cus_test_123")
		stalePayload := []byte(`{"id":"evt_stripe_stale_2","type":"customer.subscription.updated","data":{"object":{"id":"sub_test_pro_1","object":"subscription","customer":"cus_test_123","status":"active","metadata":{"workspace_id":"ws-alpha","plan_code":"team"}}}}`)
		staleResp, _ := postWebhook(stalePayload, billing.SignWebhookPayload(webhookSecret, stalePayload, now))
		if staleResp.StatusCode != http.StatusOK {
			t.Fatalf("%s: stale webhook status = %d", dialect, staleResp.StatusCode)
		}
		if processed3, err := jobs.RunAllPending(ctx, env.conn, env.reg); err != nil || processed3 != 1 {
			t.Fatalf("%s: stale job = (%d, %v)", dialect, processed3, err)
		}
		if plan, err := env.plug.Plan(ctx, "ws-alpha"); err != nil || plan != billing.PlanFree {
			t.Fatalf("%s: canceled subscription must revert Plan to free, got (%q, %v)", dialect, plan, err)
		}
		if limit, err := env.plug.SeatLimit(ctx, "ws-alpha"); err != nil || limit != billing.DefaultFreeSeats {
			t.Fatalf("%s: canceled subscription must revert SeatLimit to 3, got (%d, %v)", dialect, limit, err)
		}

		// 5. Past-due subscription also reverts SeatLimit to free (3 seats); trialing keeps paid seats (100).
		if _, err := env.plug.Store().UpsertSubscription(ctx, &billing.Subscription{
			WorkspaceID: "ws-alpha",
			Provider:    billing.ProviderStripe,
			PlanCode:    billing.PlanTeam,
			Status:      billing.StatusTrialing,
		}); err != nil {
			t.Fatalf("%s: UpsertSubscription trialing: %v", dialect, err)
		}
		if limit, err := env.plug.SeatLimit(ctx, "ws-alpha"); err != nil || limit != billing.DefaultTeamSeats {
			t.Fatalf("%s: trialing team SeatLimit = (%d, %v), want 100", dialect, limit, err)
		}
		if _, err := env.plug.Store().UpsertSubscription(ctx, &billing.Subscription{
			WorkspaceID: "ws-alpha",
			Provider:    billing.ProviderStripe,
			PlanCode:    billing.PlanTeam,
			Status:      billing.StatusPastDue,
		}); err != nil {
			t.Fatalf("%s: UpsertSubscription past_due: %v", dialect, err)
		}
		if limit, err := env.plug.SeatLimit(ctx, "ws-alpha"); err != nil || limit != billing.DefaultFreeSeats {
			t.Fatalf("%s: past_due SeatLimit = (%d, %v), want 3", dialect, limit, err)
		}
	})
}

func TestBillingRBACAntiIDORURLSafetyAndConcurrentWebhooksMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		mock := newMockStripeServer(t)
		const webhookSecret = "whsec_rbac_test_secret"
		env := setupStandaloneBillingEnv(t, dsn, func(cfg *billing.Config, _ *billingTestEnv) {
			cfg.StripeSecretKey = "sk_test_rbac"
			cfg.StripeWebhookSecret = webhookSecret
			cfg.StripeAPIBaseURL = mock.srv.URL
		})
		ctx := context.Background()

		newClient := func() *http.Client {
			jar, _ := cookiejar.New(nil)
			return &http.Client{
				Jar: jar,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
		}
		doReq := func(cl *http.Client, method, path, userID string, form map[string]string, extraHdrs map[string]string) (*http.Response, string) {
			var bodyReader io.Reader
			if form != nil {
				vals := url.Values{}
				for k, v := range form {
					vals.Set(k, v)
				}
				bodyReader = strings.NewReader(vals.Encode())
			}
			req, err := http.NewRequest(method, env.srv.URL+path, bodyReader)
			if err != nil {
				t.Fatal(err)
			}
			if userID != "" {
				req.Header.Set("X-Test-User", userID)
			}
			if form != nil {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			for k, v := range extraHdrs {
				req.Header.Set(k, v)
			}
			resp, err := cl.Do(req)
			if err != nil {
				t.Fatalf("%s: %s %s: %v", dialect, method, path, err)
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return resp, string(b)
		}

		alice := newClient()
		bob := newClient()
		carol := newClient()

		// 1. Anti-IDOR: Alice (not a member of beta) receives 404 on /w/beta/billing and /w/beta/billing/checkout.
		rIDOR, _ := doReq(alice, http.MethodGet, "/w/beta/billing", "user-alice", nil, nil)
		if rIDOR.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: cross-tenant GET /w/beta/billing = %d, want 404", dialect, rIDOR.StatusCode)
		}
		_, alphaHTML := doReq(alice, http.MethodGet, "/w/alpha/billing", "user-alice", nil, nil)
		aliceCSRF := extractBillingCSRF(t, alphaHTML)
		rIDORPost, _ := doReq(alice, http.MethodPost, "/w/beta/billing/checkout", "user-alice", map[string]string{
			"_csrfToken": aliceCSRF,
			"plan":       billing.PlanPro,
		}, nil)
		if rIDORPost.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: cross-tenant POST /w/beta/billing/checkout = %d, want 404", dialect, rIDORPost.StatusCode)
		}

		// 2. RBAC: Member (Bob) and Admin (Carol) can view /w/alpha/billing (200),
		// but receive 403 Forbidden on POST /checkout and POST /portal.
		for _, tc := range []struct {
			cl     *http.Client
			userID string
		}{
			{bob, "user-bob"},
			{carol, "user-carol"},
		} {
			viewResp, viewBody := doReq(tc.cl, http.MethodGet, "/w/alpha/billing", tc.userID, nil, nil)
			if viewResp.StatusCode != http.StatusOK || !strings.Contains(viewBody, "3 / 3") {
				t.Fatalf("%s: %s GET /w/alpha/billing = (%d, len=%d)", dialect, tc.userID, viewResp.StatusCode, len(viewBody))
			}
			m := billingCSRFRe.FindStringSubmatch(viewBody)
			var csrf string
			if len(m) == 2 {
				csrf = html.UnescapeString(m[1])
			} else {
				// Re-fetch CSRF via cookie if form is hidden for non-owners.
				csrf = extractCSRFCookieOrSkip(t, tc.cl, env.srv.URL)
			}
			cResp, _ := doReq(tc.cl, http.MethodPost, "/w/alpha/billing/checkout", tc.userID, map[string]string{
				"_csrfToken": csrf,
				"plan":       billing.PlanPro,
			}, nil)
			if cResp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s: non-owner %s POST /checkout = %d, want 403", dialect, tc.userID, cResp.StatusCode)
			}
			pResp, _ := doReq(tc.cl, http.MethodPost, "/w/alpha/billing/portal", tc.userID, map[string]string{
				"_csrfToken": csrf,
			}, nil)
			if pResp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s: non-owner %s POST /portal = %d, want 403", dialect, tc.userID, pResp.StatusCode)
			}
		}

		// 3. Owner checkout redirects to validated https:// Stripe URL, and rejects unsafe URLs.
		chkResp, _ := doReq(alice, http.MethodPost, "/w/alpha/billing/checkout", "user-alice", map[string]string{
			"_csrfToken": aliceCSRF,
			"plan":       billing.PlanPro,
		}, nil)
		if chkResp.StatusCode != http.StatusFound || chkResp.Header.Get("Location") != "https://checkout.stripe.com/c/pay/cs_test_123" {
			t.Fatalf("%s: owner checkout = (%d, Location=%q)", dialect, chkResp.StatusCode, chkResp.Header.Get("Location"))
		}

		// HTMX request returns HX-Redirect.
		hxResp, _ := doReq(alice, http.MethodPost, "/w/alpha/billing/checkout", "user-alice", map[string]string{
			"_csrfToken": aliceCSRF,
			"plan":       billing.PlanTeam,
		}, map[string]string{"HX-Request": "true"})
		if hxResp.StatusCode != http.StatusOK || hxResp.Header.Get("HX-Redirect") != "https://checkout.stripe.com/c/pay/cs_test_123" {
			t.Fatalf("%s: HTMX checkout = (%d, HX-Redirect=%q)", dialect, hxResp.StatusCode, hxResp.Header.Get("HX-Redirect"))
		}

		// Reject unsafe redirect schemes from a compromised/misconfigured provider response.
		mock.mu.Lock()
		mock.checkoutURL = "javascript:alert(1)"
		mock.mu.Unlock()
		unsafeResp, _ := doReq(alice, http.MethodPost, "/w/alpha/billing/checkout", "user-alice", map[string]string{
			"_csrfToken": aliceCSRF,
			"plan":       billing.PlanPro,
		}, nil)
		if unsafeResp.StatusCode < 400 {
			t.Fatalf("%s: unsafe javascript: redirect should fail, got %d", dialect, unsafeResp.StatusCode)
		}
		mock.mu.Lock()
		mock.checkoutURL = "https://checkout.stripe.com/c/pay/cs_test_123"
		mock.mu.Unlock()

		// 4. Concurrent duplicate webhook delivery race check.
		racePayload := []byte(`{"id":"evt_race_1","type":"customer.subscription.updated","data":{"object":{"id":"sub_race_1","object":"subscription","customer":"cus_test_123","status":"active","metadata":{"workspace_id":"ws-alpha","plan_code":"team"}}}}`)
		raceSig := billing.SignWebhookPayload(webhookSecret, racePayload, time.Unix(env.now.Load(), 0).UTC())
		mock.setSubscription(billing.StatusActive, billing.PlanTeam, "price_team_test", "ws-alpha", "cus_test_123")

		const racers = 6
		statuses := make([]int, racers)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range racers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				req, reqErr := http.NewRequest(http.MethodPost, env.srv.URL+billing.WebhookPath, bytes.NewReader(racePayload))
				if reqErr != nil {
					return
				}
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Stripe-Signature", raceSig)
				resp, doErr := env.srv.Client().Do(req)
				if doErr == nil {
					statuses[idx] = resp.StatusCode
					_ = resp.Body.Close()
				}
			}(i)
		}
		close(start)
		wg.Wait()
		for i, st := range statuses {
			if st != http.StatusOK {
				t.Fatalf("%s: racer %d status = %d, want 200 (all statuses=%v)", dialect, i, st, statuses)
			}
		}
		if processed, err := jobs.RunAllPending(ctx, env.conn, env.reg); err != nil || processed != 1 {
			t.Fatalf("%s: concurrent duplicate webhooks must process exactly 1 job, got (%d, %v)", dialect, processed, err)
		}
		if plan, err := env.plug.Plan(ctx, "ws-alpha"); err != nil || plan != billing.PlanTeam {
			t.Fatalf("%s: Plan after concurrent webhook = (%q, %v), want team", dialect, plan, err)
		}
	})
}

func TestDevBillingProviderSwitchAndRollbackOnNilQueueMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		env := setupStandaloneBillingEnv(t, dsn, nil)
		ctx := context.Background()

		if !env.plug.IsDevProvider() {
			t.Fatalf("%s: expected DevBillingProvider", dialect)
		}

		// Transactional rollback test: RecordWebhookEventAndEnqueue with nil queue must fail without inserting event.
		if _, err := env.plug.Store().RecordWebhookEventAndEnqueue(ctx, nil, billing.BillingEvent{
			EventID:     "evt_rollback_1",
			Provider:    billing.ProviderDev,
			EventType:   "subscription.updated",
			WorkspaceID: "ws-alpha",
			PayloadJSON: `{"id":"evt_rollback_1","type":"subscription.updated"}`,
		}); err == nil {
			t.Fatalf("%s: expected error when queue is nil", dialect)
		}
		if ev, err := env.plug.Store().FindBillingEventByEventID(ctx, "evt_rollback_1"); err != nil || ev != nil {
			t.Fatalf("%s: failed RecordWebhookEventAndEnqueue should not persist event: (%+v, %v)", dialect, ev, err)
		}

		// Dev checkout switches plan immediately in DB & updates SeatLimit.
		jar, _ := cookiejar.New(nil)
		cl := &http.Client{
			Jar: jar,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/w/alpha/billing", nil)
		req.Header.Set("X-Test-User", "user-alice")
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		csrf := extractBillingCSRF(t, string(bodyBytes))

		form := url.Values{"_csrfToken": {csrf}, "plan": {billing.PlanPro}}
		chkReq, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/w/alpha/billing/checkout", strings.NewReader(form.Encode()))
		chkReq.Header.Set("X-Test-User", "user-alice")
		chkReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		chkResp, err := cl.Do(chkReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = chkResp.Body.Close()
		if chkResp.StatusCode != http.StatusFound {
			t.Fatalf("%s: dev checkout status = %d, want 302", dialect, chkResp.StatusCode)
		}
		if limit, err := env.plug.SeatLimit(ctx, "ws-alpha"); err != nil || limit != billing.DefaultProSeats {
			t.Fatalf("%s: dev checkout SeatLimit = (%d, %v), want 25", dialect, limit, err)
		}

		// Active DevBillingProvider workspace MUST still support instant plan switching to Team (not routed to portal).
		upgradeForm := url.Values{"_csrfToken": {csrf}, "plan": {billing.PlanTeam}}
		upReq, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/w/alpha/billing/checkout", strings.NewReader(upgradeForm.Encode()))
		upReq.Header.Set("X-Test-User", "user-alice")
		upReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		upResp, err := cl.Do(upReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = upResp.Body.Close()
		if upResp.StatusCode != http.StatusFound || !strings.Contains(upResp.Header.Get("Location"), "checkout=success") {
			t.Fatalf("%s: dev active upgrade = (%d, Location=%q), want 302 to checkout=success", dialect, upResp.StatusCode, upResp.Header.Get("Location"))
		}
		if limit, err := env.plug.SeatLimit(ctx, "ws-alpha"); err != nil || limit != billing.DefaultTeamSeats {
			t.Fatalf("%s: dev upgrade SeatLimit = (%d, %v), want 100", dialect, limit, err)
		}
	})
}

func TestBillingReconciliationAndPortalRegressionMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		mock := newMockStripeServer(t)
		const webhookSecret = "whsec_fable_regression_secret"
		env := setupStandaloneBillingEnv(t, dsn, func(cfg *billing.Config, _ *billingTestEnv) {
			cfg.StripeSecretKey = "sk_test_fable_reg"
			cfg.StripeWebhookSecret = webhookSecret
			cfg.StripeAPIBaseURL = mock.srv.URL
			cfg.StripePriceIDs = map[string]string{
				billing.PlanPro:  "price_pro_test",
				billing.PlanTeam: "price_team_test",
			}
		})
		ctx := context.Background()
		now := time.Unix(env.now.Load(), 0).UTC()

		postSignedWebhook := func(raw []byte) {
			t.Helper()
			req, err := http.NewRequest(http.MethodPost, env.srv.URL+billing.WebhookPath, bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Stripe-Signature", billing.SignWebhookPayload(webhookSecret, raw, now))
			resp, err := env.srv.Client().Do(req)
			if err != nil {
				t.Fatalf("%s: POST webhook: %v", dialect, err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: POST webhook status = %d, body = %s", dialect, resp.StatusCode, string(body))
			}
		}

		// Scenario 3: Active Stripe Pro workspace (sub_pro, cus_A) posting to
		// POST /w/{slug}/billing/checkout is routed to Billing Portal, NOT a duplicate Checkout session.
		if _, err := env.plug.Store().UpsertSubscription(ctx, &billing.Subscription{
			WorkspaceID:            "ws-alpha",
			Provider:               billing.ProviderStripe,
			ProviderCustomerID:     "cus_A",
			ProviderSubscriptionID: "sub_pro",
			PlanCode:               billing.PlanPro,
			Status:                 billing.StatusActive,
		}); err != nil {
			t.Fatalf("%s: seed sub_pro: %v", dialect, err)
		}

		jar, _ := cookiejar.New(nil)
		alice := &http.Client{
			Jar: jar,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		getReq, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/w/alpha/billing", nil)
		getReq.Header.Set("X-Test-User", "user-alice")
		getResp, err := alice.Do(getReq)
		if err != nil {
			t.Fatal(err)
		}
		htmlBytes, _ := io.ReadAll(getResp.Body)
		_ = getResp.Body.Close()
		csrf := extractBillingCSRF(t, string(htmlBytes))

		postCheckout := func(plan string, htmx bool) *http.Response {
			form := url.Values{"_csrfToken": {csrf}, "plan": {plan}}
			req, reqErr := http.NewRequest(http.MethodPost, env.srv.URL+"/w/alpha/billing/checkout", strings.NewReader(form.Encode()))
			if reqErr != nil {
				t.Fatal(reqErr)
			}
			req.Header.Set("X-Test-User", "user-alice")
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if htmx {
				req.Header.Set("HX-Request", "true")
			}
			resp, doErr := alice.Do(req)
			if doErr != nil {
				t.Fatalf("%s: POST checkout: %v", dialect, doErr)
			}
			_ = resp.Body.Close()
			return resp
		}

		portalRedirect := postCheckout(billing.PlanTeam, false)
		if portalRedirect.StatusCode != http.StatusFound || portalRedirect.Header.Get("Location") != "https://billing.stripe.com/p/session/bps_test_123" {
			t.Fatalf("%s: active Stripe checkout = (%d, Location=%q), want 302 to billing portal", dialect, portalRedirect.StatusCode, portalRedirect.Header.Get("Location"))
		}
		hxPortal := postCheckout(billing.PlanTeam, true)
		if hxPortal.StatusCode != http.StatusOK || hxPortal.Header.Get("HX-Redirect") != "https://billing.stripe.com/p/session/bps_test_123" {
			t.Fatalf("%s: HTMX active Stripe checkout = (%d, HX-Redirect=%q), want 200 to billing portal", dialect, hxPortal.StatusCode, hxPortal.Header.Get("HX-Redirect"))
		}
		chkCalls, portalCalls, _ := mock.counts()
		if chkCalls != 0 || portalCalls != 2 {
			t.Fatalf("%s: expected checkoutCalls=0 portalCalls=2, got (%d, %d)", dialect, chkCalls, portalCalls)
		}
		if gotCust := mock.lastFormValues().Get("customer"); gotCust != "cus_A" {
			t.Fatalf("%s: portal customer = %q, want cus_A", dialect, gotCust)
		}

		// Also verify trialing Stripe workspace routes to Billing Portal.
		if _, err := env.plug.Store().UpsertSubscription(ctx, &billing.Subscription{
			WorkspaceID:            "ws-alpha",
			Provider:               billing.ProviderStripe,
			ProviderCustomerID:     "cus_A",
			ProviderSubscriptionID: "sub_pro",
			PlanCode:               billing.PlanPro,
			Status:                 billing.StatusTrialing,
		}); err != nil {
			t.Fatalf("%s: seed trialing sub_pro: %v", dialect, err)
		}
		trialPortal := postCheckout(billing.PlanTeam, false)
		if trialPortal.StatusCode != http.StatusFound || trialPortal.Header.Get("Location") != "https://billing.stripe.com/p/session/bps_test_123" {
			t.Fatalf("%s: trialing Stripe checkout = (%d, Location=%q), want 302 to billing portal", dialect, trialPortal.StatusCode, trialPortal.Header.Get("Location"))
		}
		chkCalls, portalCalls, _ = mock.counts()
		if chkCalls != 0 || portalCalls != 3 {
			t.Fatalf("%s: trialing expected checkoutCalls=0 portalCalls=3, got (%d, %d)", dialect, chkCalls, portalCalls)
		}

		// Also verify past_due Stripe workspace routes to Billing Portal (prevents duplicate billing).
		if _, err := env.plug.Store().UpsertSubscription(ctx, &billing.Subscription{
			WorkspaceID:            "ws-alpha",
			Provider:               billing.ProviderStripe,
			ProviderCustomerID:     "cus_A",
			ProviderSubscriptionID: "sub_pro",
			PlanCode:               billing.PlanPro,
			Status:                 billing.StatusPastDue,
		}); err != nil {
			t.Fatalf("%s: seed past_due sub_pro: %v", dialect, err)
		}
		pastDuePortal := postCheckout(billing.PlanTeam, false)
		if pastDuePortal.StatusCode != http.StatusFound || pastDuePortal.Header.Get("Location") != "https://billing.stripe.com/p/session/bps_test_123" {
			t.Fatalf("%s: past_due Stripe checkout = (%d, Location=%q), want 302 to billing portal", dialect, pastDuePortal.StatusCode, pastDuePortal.Header.Get("Location"))
		}
		chkCalls, portalCalls, _ = mock.counts()
		if chkCalls != 0 || portalCalls != 4 {
			t.Fatalf("%s: past_due expected checkoutCalls=0 portalCalls=4, got (%d, %d)", dialect, chkCalls, portalCalls)
		}

		// Scenario 1: Active Team workspace (sub_new, cus_A) receives
		// customer.subscription.deleted for sub_old -> stays active Team (100 seats), event marked processed.
		if _, err := env.plug.Store().UpsertSubscription(ctx, &billing.Subscription{
			WorkspaceID:            "ws-alpha",
			Provider:               billing.ProviderStripe,
			ProviderCustomerID:     "cus_A",
			ProviderSubscriptionID: "sub_new",
			PlanCode:               billing.PlanTeam,
			Status:                 billing.StatusActive,
		}); err != nil {
			t.Fatalf("%s: seed sub_new team: %v", dialect, err)
		}
		mock.setSubscriptionForID(billing.ProviderSubscription{
			ID:          "sub_new",
			CustomerID:  "cus_A",
			WorkspaceID: "ws-alpha",
			PlanCode:    billing.PlanTeam,
			PriceID:     "price_team_test",
			Status:      billing.StatusActive,
		})
		mock.setSubscriptionForID(billing.ProviderSubscription{
			ID:          "sub_old",
			CustomerID:  "cus_A",
			WorkspaceID: "ws-alpha",
			PlanCode:    billing.PlanPro,
			PriceID:     "price_pro_test",
			Status:      billing.StatusCanceled,
		})

		postSignedWebhook([]byte(`{"id":"evt_del_sub_old","type":"customer.subscription.deleted","data":{"object":{"id":"sub_old","object":"subscription","customer":"cus_A","status":"canceled","metadata":{"workspace_id":"ws-alpha","plan_code":"pro"}}}}`))
		if processed, err := jobs.RunAllPending(ctx, env.conn, env.reg); err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending sub_old deleted = (%d, %v), want (1, nil)", dialect, processed, err)
		}
		if plan, err := env.plug.Plan(ctx, "ws-alpha"); err != nil || plan != billing.PlanTeam {
			t.Fatalf("%s: Plan after sub_old deletion = (%q, %v), want team", dialect, plan, err)
		}
		if limit, err := env.plug.SeatLimit(ctx, "ws-alpha"); err != nil || limit != billing.DefaultTeamSeats {
			t.Fatalf("%s: SeatLimit after sub_old deletion = (%d, %v), want 100", dialect, limit, err)
		}
		if sub, err := env.plug.Store().FindSubscription(ctx, "ws-alpha"); err != nil || sub == nil || sub.ProviderSubscriptionID != "sub_new" || sub.Status != billing.StatusActive {
			t.Fatalf("%s: subscription after sub_old deletion = (%+v, %v), want sub_new active", dialect, sub, err)
		}
		if ev, err := env.plug.Store().FindBillingEventByEventID(ctx, "evt_del_sub_old"); err != nil || ev == nil || ev.ProcessedAt == nil {
			t.Fatalf("%s: evt_del_sub_old should be marked processed, got (%+v, %v)", dialect, ev, err)
		}

		// Scenario 2: Workspace (cus_A) receives webhook/subscription with metadata
		// naming ws-alpha but cus_B -> ignored/rejected, cus_A and plan unchanged, event marked processed.
		mock.setSubscriptionForID(billing.ProviderSubscription{
			ID:          "sub_cus_b",
			CustomerID:  "cus_B",
			WorkspaceID: "ws-alpha",
			PlanCode:    billing.PlanPro,
			PriceID:     "price_pro_test",
			Status:      billing.StatusCanceled,
		})
		postSignedWebhook([]byte(`{"id":"evt_cross_cus_b","type":"customer.subscription.updated","data":{"object":{"id":"sub_cus_b","object":"subscription","customer":"cus_B","status":"canceled","metadata":{"workspace_id":"ws-alpha","plan_code":"pro"}}}}`))
		if processed, err := jobs.RunAllPending(ctx, env.conn, env.reg); err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending cross customer = (%d, %v), want (1, nil)", dialect, processed, err)
		}
		if plan, err := env.plug.Plan(ctx, "ws-alpha"); err != nil || plan != billing.PlanTeam {
			t.Fatalf("%s: Plan after cus_B webhook = (%q, %v), want team", dialect, plan, err)
		}
		if limit, err := env.plug.SeatLimit(ctx, "ws-alpha"); err != nil || limit != billing.DefaultTeamSeats {
			t.Fatalf("%s: SeatLimit after cus_B webhook = (%d, %v), want 100", dialect, limit, err)
		}
		if sub, err := env.plug.Store().FindSubscription(ctx, "ws-alpha"); err != nil || sub == nil || sub.ProviderCustomerID != "cus_A" || sub.ProviderSubscriptionID != "sub_new" || sub.PlanCode != billing.PlanTeam {
			t.Fatalf("%s: subscription after cus_B webhook = (%+v, %v), want cus_A/sub_new/team", dialect, sub, err)
		}
		if ev, err := env.plug.Store().FindBillingEventByEventID(ctx, "evt_cross_cus_b"); err != nil || ev == nil || ev.ProcessedAt == nil {
			t.Fatalf("%s: evt_cross_cus_b should be marked processed, got (%+v, %v)", dialect, ev, err)
		}

		// Scenario 5: Active Team workspace receives subscription-less invoice.payment_failed ->
		// stays active Team (100 seats), NOT downgraded to 3 seats, and FetchSubscription is not called.
		_, _, fetchBefore := mock.counts()
		postSignedWebhook([]byte(`{"id":"evt_oneoff_inv_fail","type":"invoice.payment_failed","data":{"object":{"id":"in_oneoff_fail_1","object":"invoice","customer":"cus_A","status":"open","metadata":{"workspace_id":"ws-alpha"}}}}`))
		if processed, err := jobs.RunAllPending(ctx, env.conn, env.reg); err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending one-off invoice.payment_failed = (%d, %v), want (1, nil)", dialect, processed, err)
		}
		_, _, fetchAfter := mock.counts()
		if fetchAfter != fetchBefore {
			t.Fatalf("%s: subscription-less invoice.payment_failed called FetchSubscription (%d -> %d)", dialect, fetchBefore, fetchAfter)
		}
		if plan, err := env.plug.Plan(ctx, "ws-alpha"); err != nil || plan != billing.PlanTeam {
			t.Fatalf("%s: Plan after subscription-less invoice.payment_failed = (%q, %v), want team", dialect, plan, err)
		}
		if limit, err := env.plug.SeatLimit(ctx, "ws-alpha"); err != nil || limit != billing.DefaultTeamSeats {
			t.Fatalf("%s: SeatLimit after subscription-less invoice.payment_failed = (%d, %v), want 100", dialect, limit, err)
		}
		if sub, err := env.plug.Store().FindSubscription(ctx, "ws-alpha"); err != nil || sub == nil || sub.Status != billing.StatusActive || sub.PlanCode != billing.PlanTeam {
			t.Fatalf("%s: subscription after subscription-less invoice.payment_failed = (%+v, %v), want active team", dialect, sub, err)
		}
		if ev, err := env.plug.Store().FindBillingEventByEventID(ctx, "evt_oneoff_inv_fail"); err != nil || ev == nil || ev.ProcessedAt == nil {
			t.Fatalf("%s: evt_oneoff_inv_fail should be marked processed, got (%+v, %v)", dialect, ev, err)
		}

		// Scenario 4: Canceled Team workspace receives subscription-less invoice.paid ->
		// stays canceled (3 seats), NOT resurrected to 100 seats.
		mock.setSubscriptionForID(billing.ProviderSubscription{
			ID:          "sub_new",
			CustomerID:  "cus_A",
			WorkspaceID: "ws-alpha",
			PlanCode:    billing.PlanTeam,
			PriceID:     "price_team_test",
			Status:      billing.StatusCanceled,
		})
		postSignedWebhook([]byte(`{"id":"evt_del_sub_new","type":"customer.subscription.deleted","data":{"object":{"id":"sub_new","object":"subscription","customer":"cus_A","status":"canceled","metadata":{"workspace_id":"ws-alpha","plan_code":"team"}}}}`))
		if processed, err := jobs.RunAllPending(ctx, env.conn, env.reg); err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending sub_new deleted = (%d, %v), want (1, nil)", dialect, processed, err)
		}
		if limit, err := env.plug.SeatLimit(ctx, "ws-alpha"); err != nil || limit != billing.DefaultFreeSeats {
			t.Fatalf("%s: SeatLimit after sub_new cancel = (%d, %v), want 3", dialect, limit, err)
		}

		_, _, fetchBefore = mock.counts()
		postSignedWebhook([]byte(`{"id":"evt_oneoff_inv_paid","type":"invoice.paid","data":{"object":{"id":"in_oneoff_paid_1","object":"invoice","customer":"cus_A","status":"paid","metadata":{"workspace_id":"ws-alpha"}}}}`))
		if processed, err := jobs.RunAllPending(ctx, env.conn, env.reg); err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending one-off invoice.paid = (%d, %v), want (1, nil)", dialect, processed, err)
		}
		_, _, fetchAfter = mock.counts()
		if fetchAfter != fetchBefore {
			t.Fatalf("%s: subscription-less invoice.paid called FetchSubscription (%d -> %d)", dialect, fetchBefore, fetchAfter)
		}
		if plan, err := env.plug.Plan(ctx, "ws-alpha"); err != nil || plan != billing.PlanFree {
			t.Fatalf("%s: Plan after subscription-less invoice.paid = (%q, %v), want free", dialect, plan, err)
		}
		if limit, err := env.plug.SeatLimit(ctx, "ws-alpha"); err != nil || limit != billing.DefaultFreeSeats {
			t.Fatalf("%s: SeatLimit after subscription-less invoice.paid = (%d, %v), want 3", dialect, limit, err)
		}
		if sub, err := env.plug.Store().FindSubscription(ctx, "ws-alpha"); err != nil || sub == nil || sub.Status != billing.StatusCanceled || sub.PlanCode != billing.PlanTeam {
			t.Fatalf("%s: subscription after subscription-less invoice.paid = (%+v, %v), want canceled team", dialect, sub, err)
		}
		if ev, err := env.plug.Store().FindBillingEventByEventID(ctx, "evt_oneoff_inv_paid"); err != nil || ev == nil || ev.ProcessedAt == nil {
			t.Fatalf("%s: evt_oneoff_inv_paid should be marked processed, got (%+v, %v)", dialect, ev, err)
		}

		// Medium #2 transient error check: invoice.paid WITH subscription when FetchSubscription
		// fails with 502 MUST NOT guess StatusActive from event_type; it leaves processed_at NULL
		// for retry and only applies once authoritative FetchSubscription succeeds.
		mock.setFailStatusCode(http.StatusBadGateway)
		mock.setSubscriptionForID(billing.ProviderSubscription{
			ID:          "sub_retry_team",
			CustomerID:  "cus_A",
			WorkspaceID: "ws-alpha",
			PlanCode:    billing.PlanTeam,
			PriceID:     "price_team_test",
			Status:      billing.StatusActive,
		})
		_, _, fetchBefore = mock.counts()
		postSignedWebhook([]byte(`{"id":"evt_inv_paid_with_sub_retry","type":"invoice.paid","data":{"object":{"id":"in_sub_1","object":"invoice","customer":"cus_A","subscription":"sub_retry_team","status":"paid","metadata":{"workspace_id":"ws-alpha"}}}}`))
		if processed, err := jobs.RunAllPending(ctx, env.conn, env.reg); err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending retryable attempt = (%d, %v), want (1, nil)", dialect, processed, err)
		}
		_, _, fetchAfter = mock.counts()
		if fetchAfter != fetchBefore+1 {
			t.Fatalf("%s: expected FetchSubscription attempted on invoice.paid with subscription (%d -> %d)", dialect, fetchBefore, fetchAfter)
		}
		if limit, err := env.plug.SeatLimit(ctx, "ws-alpha"); err != nil || limit != billing.DefaultFreeSeats {
			t.Fatalf("%s: failed FetchSubscription must NOT synthesize active status; SeatLimit = (%d, %v), want 3", dialect, limit, err)
		}
		if ev, err := env.plug.Store().FindBillingEventByEventID(ctx, "evt_inv_paid_with_sub_retry"); err != nil || ev == nil || ev.ProcessedAt != nil {
			t.Fatalf("%s: evt_inv_paid_with_sub_retry processed_at must remain nil for retry, got (%+v, %v)", dialect, ev, err)
		}

		// Stripe recovers -> retry applies authoritative subscription (Team, 100 seats).
		mock.setFailStatusCode(0)
		futureNow := time.Now().UTC().Add(1 * time.Hour)
		if processed, err := jobs.RunAllPending(ctx, env.conn, env.reg, jobs.WithWorkerClock(func() time.Time { return futureNow })); err != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending recovered retry = (%d, %v), want (1, nil)", dialect, processed, err)
		}
		if limit, err := env.plug.SeatLimit(ctx, "ws-alpha"); err != nil || limit != billing.DefaultTeamSeats {
			t.Fatalf("%s: SeatLimit after authoritative retry = (%d, %v), want 100", dialect, limit, err)
		}
		if ev, err := env.plug.Store().FindBillingEventByEventID(ctx, "evt_inv_paid_with_sub_retry"); err != nil || ev == nil || ev.ProcessedAt == nil {
			t.Fatalf("%s: evt_inv_paid_with_sub_retry should be marked processed after retry, got (%+v, %v)", dialect, ev, err)
		}
	})
}

func extractBillingCSRF(t *testing.T, body string) string {
	t.Helper()
	m := billingCSRFRe.FindStringSubmatch(body)
	if len(m) != 2 || m[1] == "" {
		t.Fatalf("missing _csrfToken hidden input in HTML:\n%s", body)
	}
	return html.UnescapeString(m[1])
}

func extractCSRFCookieOrSkip(t *testing.T, cl *http.Client, baseURL string) string {
	t.Helper()
	u, _ := url.Parse(baseURL)
	for _, c := range cl.Jar.Cookies(u) {
		if strings.HasPrefix(c.Name, "csrfToken") && c.Value != "" {
			return c.Value
		}
	}
	t.Fatal("missing CSRF token in both HTML and cookie jar")
	return ""
}

func TestBillingCheckoutAndPortalRequireBaseURLAndIgnoreHost3DB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		mock := newMockStripeServer(t)
		env := setupStandaloneBillingEnv(t, dsn, func(cfg *billing.Config, _ *billingTestEnv) {
			cfg.StripeSecretKey = "sk_test_host_guard"
			cfg.StripeWebhookSecret = "whsec_host_guard"
			cfg.StripeAPIBaseURL = mock.srv.URL
			cfg.BaseURL = "https://billing.trusted.test"
			cfg.StripePriceIDs = map[string]string{
				billing.PlanPro:  "price_pro_test",
				billing.PlanTeam: "price_team_test",
			}
		})

		noJarCl := &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		getReq, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/w/alpha/billing", nil)
		getReq.Header.Set("X-Test-User", "user-alice")
		getResp, err := noJarCl.Do(getReq)
		if err != nil {
			t.Fatal(err)
		}
		bodyBytes, _ := io.ReadAll(getResp.Body)
		_ = getResp.Body.Close()
		csrf := extractBillingCSRF(t, string(bodyBytes))
		csrfCookies := getResp.Cookies()

		// Spoofed Host: evil.tld must be completely ignored for Stripe Checkout redirects.
		form := url.Values{"_csrfToken": {csrf}, "plan": {billing.PlanPro}}
		chkReq, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/w/alpha/billing/checkout", strings.NewReader(form.Encode()))
		chkReq.Host = "evil.tld"
		chkReq.Header.Set("X-Test-User", "user-alice")
		chkReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, c := range csrfCookies {
			chkReq.AddCookie(c)
		}
		chkResp, err := noJarCl.Do(chkReq)
		if err != nil {
			t.Fatal(err)
		}
		chkBody, _ := io.ReadAll(chkResp.Body)
		_ = chkResp.Body.Close()
		if chkResp.StatusCode != http.StatusFound {
			t.Fatalf("%s: checkout status = %d, want 302 body=%s", dialect, chkResp.StatusCode, string(chkBody))
		}
		mock.mu.Lock()
		successURL := mock.lastForm.Get("success_url")
		cancelURL := mock.lastForm.Get("cancel_url")
		mock.mu.Unlock()
		if !strings.HasPrefix(successURL, "https://billing.trusted.test/") || !strings.HasPrefix(cancelURL, "https://billing.trusted.test/") ||
			strings.Contains(successURL+cancelURL, "evil.tld") {
			t.Fatalf("%s: unsafe checkout redirect URLs: success=%q cancel=%q", dialect, successURL, cancelURL)
		}

		// Same Host guard on Stripe Portal.
		if _, err := env.plug.Store().UpsertSubscription(context.Background(), &billing.Subscription{
			WorkspaceID:            "ws-alpha",
			Provider:               billing.ProviderStripe,
			ProviderCustomerID:     "cus_host_guard",
			ProviderSubscriptionID: "sub_host_guard",
			PlanCode:               billing.PlanPro,
			Status:                 billing.StatusActive,
		}); err != nil {
			t.Fatal(err)
		}
		portalForm := url.Values{"_csrfToken": {csrf}}
		portalReq, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/w/alpha/billing/portal", strings.NewReader(portalForm.Encode()))
		portalReq.Host = "evil.tld"
		portalReq.Header.Set("X-Test-User", "user-alice")
		portalReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, c := range csrfCookies {
			portalReq.AddCookie(c)
		}
		portalResp, err := noJarCl.Do(portalReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = portalResp.Body.Close()
		if portalResp.StatusCode != http.StatusFound {
			t.Fatalf("%s: portal status = %d, want 302", dialect, portalResp.StatusCode)
		}
		mock.mu.Lock()
		returnURL := mock.lastForm.Get("return_url")
		mock.mu.Unlock()
		if returnURL != "https://billing.trusted.test/w/alpha/billing" || strings.Contains(returnURL, "evil.tld") {
			t.Fatalf("%s: unsafe portal return_url = %q", dialect, returnURL)
		}
	})

	// Without BaseURL, Stripe checkout & portal fail closed instead of falling back to Host header.
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		mock := newMockStripeServer(t)
		noBaseEnv := setupStandaloneBillingEnv(t, dsn, func(cfg *billing.Config, _ *billingTestEnv) {
			cfg.StripeSecretKey = "sk_test_nobase"
			cfg.StripeWebhookSecret = "whsec_nobase"
			cfg.StripeAPIBaseURL = mock.srv.URL
			cfg.BaseURL = ""
		})
		_ = routing.SetFullBaseURL("")
		noJarCl := &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		g2, _ := http.NewRequest(http.MethodGet, noBaseEnv.srv.URL+"/w/alpha/billing", nil)
		g2.Header.Set("X-Test-User", "user-alice")
		r2, err := noJarCl.Do(g2)
		if err != nil {
			t.Fatal(err)
		}
		b2, _ := io.ReadAll(r2.Body)
		_ = r2.Body.Close()
		csrf2 := extractBillingCSRF(t, string(b2))

		c2Form := url.Values{"_csrfToken": {csrf2}, "plan": {billing.PlanPro}}
		c2Req, _ := http.NewRequest(http.MethodPost, noBaseEnv.srv.URL+"/w/alpha/billing/checkout", strings.NewReader(c2Form.Encode()))
		c2Req.Host = "evil.tld"
		c2Req.Header.Set("X-Test-User", "user-alice")
		c2Req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, c := range r2.Cookies() {
			c2Req.AddCookie(c)
		}
		c2Resp, err := noJarCl.Do(c2Req)
		if err != nil {
			t.Fatal(err)
		}
		_ = c2Resp.Body.Close()
		if c2Resp.StatusCode == http.StatusFound || strings.Contains(c2Resp.Header.Get("Location"), "evil.tld") {
			t.Fatalf("%s: missing BaseURL must fail closed instead of redirecting via Host header (status=%d loc=%q)",
				dialect, c2Resp.StatusCode, c2Resp.Header.Get("Location"))
		}
	})
}

func TestWebhookRetryBudgetAndRedeliveryRecovery3DB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		mock := newMockStripeServer(t)
		const webhookSecret = "whsec_redelivery_recovery"
		env := setupStandaloneBillingEnv(t, dsn, func(cfg *billing.Config, _ *billingTestEnv) {
			cfg.StripeSecretKey = "sk_test_redelivery"
			cfg.StripeWebhookSecret = webhookSecret
			cfg.StripeAPIBaseURL = mock.srv.URL
			cfg.StripePriceIDs = map[string]string{
				billing.PlanPro:  "price_pro_test",
				billing.PlanTeam: "price_team_test",
			}
		})
		ctx := context.Background()
		now := time.Unix(env.now.Load(), 0).UTC()

		postSignedWebhook := func(raw []byte) string {
			t.Helper()
			req, err := http.NewRequest(http.MethodPost, env.srv.URL+billing.WebhookPath, bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Stripe-Signature", billing.SignWebhookPayload(webhookSecret, raw, now))
			resp, err := env.srv.Client().Do(req)
			if err != nil {
				t.Fatalf("%s: POST webhook: %v", dialect, err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: POST webhook status = %d body=%s", dialect, resp.StatusCode, string(body))
			}
			return string(body)
		}

		// Simulate transient Stripe API 502 on initial delivery.
		mock.setFailStatusCode(http.StatusBadGateway)
		mock.setSubscriptionForID(billing.ProviderSubscription{
			ID:          "sub_redeliver_1",
			CustomerID:  "cus_redeliver_1",
			WorkspaceID: "ws-alpha",
			PlanCode:    billing.PlanPro,
			PriceID:     "price_pro_test",
			Status:      billing.StatusActive,
		})

		rawEvent := []byte(`{"id":"evt_redeliver_1","type":"customer.subscription.updated","data":{"object":{"id":"sub_redeliver_1","object":"subscription","customer":"cus_redeliver_1","status":"active","metadata":{"workspace_id":"ws-alpha","plan_code":"pro"}}}}`)
		firstResp := postSignedWebhook(rawEvent)
		if strings.Contains(firstResp, `"duplicate":true`) {
			t.Fatalf("%s: initial delivery reported duplicate: %s", dialect, firstResp)
		}

		// Verify retry budget is >= 10 attempts (WebhookMaxAttempts).
		qi := env.conn.QuoteIdentifier
		jobQuery := fmt.Sprintf("SELECT %s, %s, %s FROM %s WHERE %s = ? ORDER BY %s DESC",
			qi("id"), qi("max_attempts"), qi("state"), qi(jobs.DefaultTable), qi("kind"), qi("id"))
		var (
			jobID       int64
			maxAttempts int
			state       string
		)
		rows, err := env.conn.Query(ctx, jobQuery, billing.WebhookProcessJobKind)
		if err != nil {
			t.Fatal(err)
		}
		if rows.Next() {
			_ = rows.Scan(&jobID, &maxAttempts, &state)
		}
		_ = rows.Close()
		if maxAttempts != billing.WebhookMaxAttempts || maxAttempts < 10 {
			t.Fatalf("%s: webhook job max_attempts = %d, want %d (>= 10)", dialect, maxAttempts, billing.WebhookMaxAttempts)
		}

		// Exhaust all attempts while Stripe returns 502 so the job reaches dead state
		// with billing_events.processed_at still NULL.
		workerClock := time.Now().UTC()
		for attempt := 0; attempt < billing.WebhookMaxAttempts; attempt++ {
			workerClock = workerClock.Add(2 * time.Hour)
			if _, runErr := jobs.RunAllPending(ctx, env.conn, env.reg, jobs.WithWorkerClock(func() time.Time { return workerClock })); runErr != nil {
				t.Fatalf("%s: RunAllPending attempt %d: %v", dialect, attempt+1, runErr)
			}
		}
		deadJob, err := env.queue.Get(ctx, jobID)
		if err != nil || deadJob.State != jobs.StateDead {
			t.Fatalf("%s: expected exhausted job to be dead, got state=%q err=%v", dialect, deadJob.State, err)
		}
		if ev, evErr := env.plug.Store().FindBillingEventByEventID(ctx, "evt_redeliver_1"); evErr != nil || ev == nil || ev.ProcessedAt != nil {
			t.Fatalf("%s: processed_at must stay NULL after dead job, got (%+v, %v)", dialect, ev, evErr)
		}

		// Redelivery while first retryable/active job is NOT active (dead) + Stripe recovered:
		// MUST return 200 and re-enqueue a new job that processes the upgrade!
		mock.setFailStatusCode(0)
		redeliverResp := postSignedWebhook(rawEvent)
		if !strings.Contains(redeliverResp, `"received":true`) {
			t.Fatalf("%s: redelivery response = %s", dialect, redeliverResp)
		}
		if processed, runErr := jobs.RunAllPending(ctx, env.conn, env.reg); runErr != nil || processed != 1 {
			t.Fatalf("%s: RunAllPending after redelivery = (%d, %v), want (1, nil)", dialect, processed, runErr)
		}
		if limit, limErr := env.plug.SeatLimit(ctx, "ws-alpha"); limErr != nil || limit != billing.DefaultProSeats {
			t.Fatalf("%s: SeatLimit after redelivery recovery = (%d, %v), want 25", dialect, limit, limErr)
		}
		if ev, evErr := env.plug.Store().FindBillingEventByEventID(ctx, "evt_redeliver_1"); evErr != nil || ev == nil || ev.ProcessedAt == nil {
			t.Fatalf("%s: evt_redeliver_1 must be marked processed after redelivery, got (%+v, %v)", dialect, ev, evErr)
		}

		// Subsequent redelivery AFTER processed_at IS NOT NULL must be an idempotent no-op (0 jobs enqueued).
		var beforeJobs int
		cntRows, err := env.conn.Query(ctx, fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE %s = ?", qi(jobs.DefaultTable), qi("kind")), billing.WebhookProcessJobKind)
		if err != nil {
			t.Fatal(err)
		}
		if cntRows.Next() {
			_ = cntRows.Scan(&beforeJobs)
		}
		_ = cntRows.Close()

		postSignedWebhook(rawEvent)
		var afterJobs int
		cntRows2, err := env.conn.Query(ctx, fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE %s = ?", qi(jobs.DefaultTable), qi("kind")), billing.WebhookProcessJobKind)
		if err != nil {
			t.Fatal(err)
		}
		if cntRows2.Next() {
			_ = cntRows2.Scan(&afterJobs)
		}
		_ = cntRows2.Close()
		if afterJobs != beforeJobs {
			t.Fatalf("%s: post-processed duplicate webhook enqueued %d extra job(s)", dialect, afterJobs-beforeJobs)
		}
	})
}

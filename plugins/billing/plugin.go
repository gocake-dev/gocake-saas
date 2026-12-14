package billing

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/core"
	"github.com/gocake-dev/gocake/database"
	"github.com/gocake-dev/gocake/datasource"
	"github.com/gocake-dev/gocake/jobs"
	"github.com/gocake-dev/gocake/migrations"
	"github.com/gocake-dev/gocake/orm"
	"github.com/gocake-dev/gocake/routing"
)

//go:embed templates
var embeddedTemplates embed.FS

// Plugin implements GoCake's workspace billing plugin: plans, seat limits,
// pure-Go Stripe Checkout/Portal/Webhooks, DevBillingProvider, and async
// webhook reconciliation jobs.
type Plugin struct {
	*core.BasePlugin

	cfg         Config
	logger      *slog.Logger
	catalog     PlanCatalog
	store       *Store
	provider    BillingProvider
	configErr   error
	webhookPath string

	mu             sync.RWMutex
	tenant         TenantFunc
	tenantReq      TenantFromRequestFunc
	currentUser    CurrentUserIDFunc
	currentUserReq CurrentUserIDFromRequestFunc
	seatUsage      SeatUsageFunc
	audit          AuditFunc
	jobQueue       *jobs.Queue
	jobQueueFunc   func() *jobs.Queue
	jobsEnabled    atomic.Bool
}

var (
	_ core.Plugin          = (*Plugin)(nil)
	_ routing.RoutesPlugin = (*Plugin)(nil)
)

// New constructs a billing Plugin from optional Config.
func New(configs ...Config) *Plugin {
	var cfg Config
	if len(configs) > 0 {
		cfg = configs[0]
	}
	if strings.TrimSpace(cfg.ConnectionName) == "" {
		cfg.ConnectionName = "default"
	}
	webhookPath := strings.TrimSpace(cfg.WebhookPath)
	if webhookPath == "" {
		webhookPath = WebhookPath
	}
	if !strings.HasPrefix(webhookPath, "/") {
		webhookPath = "/" + webhookPath
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	catalog := DefaultPlanCatalog()
	if cfg.Catalog != nil {
		catalog = *cfg.Catalog
	}
	if len(cfg.StripePriceIDs) > 0 {
		plans := catalog.Plans()
		for i := range plans {
			if pid := strings.TrimSpace(cfg.StripePriceIDs[plans[i].Code]); pid != "" {
				plans[i].StripePriceID = pid
			}
		}
		if updated, err := NewPlanCatalog(plans...); err == nil {
			catalog = updated
		}
	}

	var storeOpts []StoreOption
	if cfg.Now != nil {
		storeOpts = append(storeOpts, WithStoreClock(cfg.Now))
	}
	store := NewStore(cfg.ConnectionName, storeOpts...)

	var (
		provider  BillingProvider
		configErr error
	)
	switch {
	case cfg.Provider != nil:
		provider = cfg.Provider
	case strings.TrimSpace(cfg.StripeSecretKey) != "" || strings.TrimSpace(cfg.StripeWebhookSecret) != "":
		priceIDs := make(map[string]string)
		for _, plan := range catalog.Plans() {
			if plan.StripePriceID != "" {
				priceIDs[plan.Code] = plan.StripePriceID
			}
		}
		for k, v := range cfg.StripePriceIDs {
			if strings.TrimSpace(v) != "" {
				priceIDs[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
			}
		}
		provider, configErr = NewStripeProvider(StripeConfig{
			SecretKey:     cfg.StripeSecretKey,
			WebhookSecret: cfg.StripeWebhookSecret,
			APIBaseURL:    cfg.StripeAPIBaseURL,
			HTTPClient:    cfg.StripeHTTPClient,
			PriceIDs:      priceIDs,
		})
	default:
		provider = NewDevBillingProvider(cfg.DevWebhookSecret)
	}

	return &Plugin{
		BasePlugin: core.NewBasePlugin(core.PluginOptions{
			Name: PluginName,
		}),
		cfg:            cfg,
		logger:         logger,
		catalog:        catalog,
		store:          store,
		provider:       provider,
		configErr:      configErr,
		webhookPath:    webhookPath,
		tenant:         cfg.Tenant,
		tenantReq:      cfg.TenantFromRequest,
		currentUser:    cfg.CurrentUserID,
		currentUserReq: cfg.CurrentUserIDFromRequest,
		seatUsage:      cfg.SeatUsage,
		audit:          cfg.Audit,
		jobQueue:       cfg.JobQueue,
		jobQueueFunc:   cfg.JobQueueFunc,
	}
}

// RegisterMigrations registers plugins/billing schema migrations on src.
func (p *Plugin) RegisterMigrations(src *migrations.Source) {
	RegisterMigrations(src)
}

// Templates returns the embedded templates filesystem for the Billing plugin.
func (p *Plugin) Templates() (string, fs.FS) {
	sub, err := fs.Sub(embeddedTemplates, "templates")
	if err != nil {
		panic(err)
	}
	return p.Name(), sub
}

// RegisterControllers registers Billing.Billing on factory.
func (p *Plugin) RegisterControllers(factory *controller.Factory) {
	factory.Register("Billing.Billing", func() controller.Controller {
		return &BillingController{plugin: p}
	})
}

// Routes connects workspace billing management and webhook routes.
func (p *Plugin) Routes(routes *routing.RouteBuilder) {
	b := routes.Scope("/", map[string]string{
		"plugin":     p.Name(),
		"controller": "Billing",
	}, func(br *routing.RouteBuilder) {
		br.Connect("/w/{slug}/billing", map[string]string{"action": "index"}, routing.RouteOptions{
			Name:    "billing.index",
			Methods: []string{"GET"},
		})
		br.Connect("/w/{slug}/billing/checkout", map[string]string{"action": "checkout"}, routing.RouteOptions{
			Name:    "billing.checkout",
			Methods: []string{"POST"},
		})
		br.Connect("/w/{slug}/billing/portal", map[string]string{"action": "portal"}, routing.RouteOptions{
			Name:    "billing.portal",
			Methods: []string{"POST"},
		})
		br.Connect(p.webhookPath, map[string]string{"action": "webhook"}, routing.RouteOptions{
			Name:    "billing.webhook",
			Methods: []string{"POST"},
		})
	})
	_ = b
}

// RegisterJobs records the job queue reference and registers WebhookProcessJobKind.
func (p *Plugin) RegisterJobs(q *jobs.Queue, reg *jobs.Registry, _ *jobs.Scheduler) error {
	p.jobsEnabled.Store(true)
	if q != nil {
		p.mu.Lock()
		p.jobQueue = q
		p.mu.Unlock()
	}
	if reg != nil && !reg.Has(WebhookProcessJobKind) {
		jobs.Register(reg, WebhookProcessJobKind, p.processWebhookJob)
	}
	return nil
}

// Store returns the backing transactional billing Store.
func (p *Plugin) Store() *Store { return p.store }

// Subscriptions returns the typed *orm.Table[Subscription].
func (p *Plugin) Subscriptions() *orm.Table[Subscription] { return p.store.Subscriptions() }

// BillingEvents returns the typed *orm.Table[BillingEvent].
func (p *Plugin) BillingEvents() *orm.Table[BillingEvent] { return p.store.BillingEvents() }

// Catalog returns the configured PlanCatalog.
func (p *Plugin) Catalog() PlanCatalog { return p.catalog }

// Provider returns the configured BillingProvider.
func (p *Plugin) Provider() BillingProvider { return p.provider }

// WebhookPath returns the exact route path for incoming provider webhooks.
func (p *Plugin) WebhookPath() string { return p.webhookPath }

// IsDevProvider reports whether the plugin is currently running with DevBillingProvider.
func (p *Plugin) IsDevProvider() bool {
	if p.provider == nil {
		return false
	}
	if p.provider.Name() == ProviderDev {
		return true
	}
	_, isDev := p.provider.(*DevBillingProvider)
	return isDev
}

// ValidateProviderConfig returns any provider initialization error or
// ErrProviderUnavailable when no BillingProvider is configured.
func (p *Plugin) ValidateProviderConfig() error {
	if p.configErr != nil {
		return p.configErr
	}
	if p.provider == nil {
		return ErrProviderUnavailable
	}
	return nil
}

// ValidateProductionConfig refuses DevBillingProvider when debug is false and
// validates that the active provider, Stripe API base URL, and paid plan price
// IDs are properly configured for production.
func (p *Plugin) ValidateProductionConfig(debug bool) error {
	if err := p.ValidateProviderConfig(); err != nil {
		return err
	}
	if debug {
		return nil
	}
	if p.IsDevProvider() {
		return ErrDevBillingInProduction
	}
	if rawBase := strings.TrimSpace(p.cfg.StripeAPIBaseURL); rawBase != "" {
		parsed, err := url.Parse(strings.TrimRight(rawBase, "/"))
		if err != nil || parsed.Host == "" || !strings.EqualFold(parsed.Scheme, "https") {
			return fmt.Errorf("%w: STRIPE_API_BASE_URL must use https:// when DEBUG=false (got %q)", ErrProviderUnavailable, rawBase)
		}
	}
	if sp, ok := p.provider.(*StripeProvider); ok && sp != nil {
		if sp.baseURL == nil || sp.baseURL.Host == "" || !strings.EqualFold(sp.baseURL.Scheme, "https") {
			return fmt.Errorf("%w: STRIPE_API_BASE_URL must use https:// when DEBUG=false", ErrProviderUnavailable)
		}
	}
	if p.provider != nil && p.provider.Name() == ProviderStripe {
		requiredPlans := []struct {
			code   string
			envVar string
		}{
			{code: PlanPro, envVar: "STRIPE_PRICE_PRO"},
			{code: PlanTeam, envVar: "STRIPE_PRICE_TEAM"},
		}
		for _, req := range requiredPlans {
			def, ok := p.catalog.Get(req.code)
			pid := strings.TrimSpace(def.StripePriceID)
			if !ok || pid == "" ||
				strings.EqualFold(pid, PlanFree) ||
				strings.EqualFold(pid, PlanPro) ||
				strings.EqualFold(pid, PlanTeam) ||
				strings.ContainsAny(pid, " \t\r\n") {
				return fmt.Errorf("%w: %s must be set to a valid Stripe price ID when DEBUG=false", ErrProviderUnavailable, req.envVar)
			}
		}
	}
	return nil
}

// Plan returns the effective active plan code for wsID ("free" when no active
// or trialing subscription row exists).
func (p *Plugin) Plan(ctx context.Context, wsID string) (string, error) {
	id := strings.TrimSpace(wsID)
	if id == "" {
		return PlanFree, nil
	}
	sub, err := p.store.FindSubscription(ctx, id)
	if err != nil {
		return "", err
	}
	if sub == nil || !sub.IsActivePlan() {
		return PlanFree, nil
	}
	code := sub.EffectivePlanCode()
	if _, ok := p.catalog.Get(code); !ok {
		return PlanFree, nil
	}
	return code, nil
}

// SeatLimit returns the enforced seat cap for wsID based on its effective plan.
// Canceled or past_due subscriptions automatically fall back to the free plan cap.
func (p *Plugin) SeatLimit(ctx context.Context, wsID string) (int, error) {
	planCode, err := p.Plan(ctx, wsID)
	if err != nil {
		return 0, err
	}
	return p.catalog.SeatLimit(planCode), nil
}

// SetSeatUsage updates the optional workspace seat usage callback.
func (p *Plugin) SetSeatUsage(fn SeatUsageFunc) {
	p.mu.Lock()
	p.seatUsage = fn
	p.mu.Unlock()
}

// SetAudit updates the optional audit callback.
func (p *Plugin) SetAudit(fn AuditFunc) {
	p.mu.Lock()
	p.audit = fn
	p.mu.Unlock()
}

// SetTenant updates the context-based TenantFunc port.
func (p *Plugin) SetTenant(fn TenantFunc) {
	p.mu.Lock()
	p.tenant = fn
	p.mu.Unlock()
}

// SetTenantFromRequest updates the request-based TenantFromRequestFunc port.
func (p *Plugin) SetTenantFromRequest(fn TenantFromRequestFunc) {
	p.mu.Lock()
	p.tenantReq = fn
	p.mu.Unlock()
}

func (p *Plugin) processWebhookJob(ctx context.Context, payload WebhookProcessPayload) error {
	eventID := strings.TrimSpace(payload.EventID)
	if eventID == "" {
		return jobs.Discard(ErrBillingEventNotFound)
	}
	if err := p.ValidateProviderConfig(); err != nil {
		return err
	}

	evRow, err := p.store.FindBillingEventByEventID(ctx, eventID)
	if err != nil {
		return err
	}
	if evRow == nil {
		return jobs.Discard(ErrBillingEventNotFound)
	}
	if evRow.ProcessedAt != nil {
		return nil
	}

	parsedEv, parseErr := parseWebhookEventJSON([]byte(evRow.PayloadJSON), evRow.Provider)
	if parseErr != nil {
		return jobs.Discard(parseErr)
	}
	if parsedEv.WorkspaceID == "" {
		parsedEv.WorkspaceID = strings.TrimSpace(evRow.WorkspaceID)
	}

	subID := strings.TrimSpace(parsedEv.ProviderSubscriptionID)
	if subID == "" {
		// Events without a subscription ID (e.g. one-off invoice.paid or
		// invoice.payment_failed) have no authoritative subscription to fetch
		// and must never synthesize or mutate subscription state.
		return p.markWebhookEventProcessedTx(ctx, eventID, firstNonEmpty(parsedEv.WorkspaceID, evRow.WorkspaceID))
	}

	authSub, fetchErr := p.provider.FetchSubscription(ctx, subID)
	if fetchErr != nil {
		return fetchErr
	}

	wsID, err := p.resolveWebhookWorkspaceID(ctx, authSub, parsedEv, evRow)
	if err != nil {
		return err
	}
	if wsID == "" {
		return jobs.Discard(errors.New("billing: webhook event missing workspace_id"))
	}

	conn, err := p.conn()
	if err != nil {
		return err
	}

	var (
		updatedSub     *Subscription
		appliedChanges bool
		ignoredReason  string
		conflictID     string
		resolvedCustID string
		resolvedSubID  string
	)
	err = retrySQLiteBusy(ctx, conn, func() error {
		appliedChanges = false
		updatedSub = nil
		ignoredReason = ""
		conflictID = ""
		resolvedCustID = ""
		resolvedSubID = ""
		return p.store.withTx(ctx, conn, func(txCtx context.Context) error {
			lockedEv, lockErr := p.store.lockBillingEventTx(txCtx, conn, eventID)
			if lockErr != nil {
				return lockErr
			}
			if lockedEv == nil {
				return jobs.Discard(ErrBillingEventNotFound)
			}
			if lockedEv.ProcessedAt != nil {
				return nil
			}

			existing, findErr := p.store.FindSubscription(txCtx, wsID)
			if findErr != nil {
				return findErr
			}

			custID := firstNonEmpty(authSub.CustomerID, parsedEv.ProviderCustomerID)
			resolvedSubID = firstNonEmpty(authSub.ID, subID)
			resolvedCustID = firstNonEmpty(parsedEv.ProviderCustomerID, custID)

			reason, conflict, bindErr := p.checkWebhookSubscriptionBinding(
				txCtx, wsID, existing, custID, parsedEv.ProviderCustomerID, resolvedSubID,
			)
			if bindErr != nil {
				return bindErr
			}
			if reason != "" {
				ignoredReason = reason
				conflictID = conflict
				return p.store.MarkBillingEventProcessed(txCtx, eventID, "")
			}

			if custID == "" && existing != nil {
				custID = existing.ProviderCustomerID
			}
			if resolvedSubID == "" && existing != nil {
				resolvedSubID = existing.ProviderSubscriptionID
			}

			planCode := p.resolveEffectiveWebhookPlan(authSub, existing)
			status := NormalizeStatus(authSub.Status)
			periodEnd := authSub.CurrentPeriodEnd
			if periodEnd == nil && existing != nil && existing.ProviderSubscriptionID == resolvedSubID {
				periodEnd = existing.CurrentPeriodEnd
			}

			providerName := firstNonEmpty(evRow.Provider, p.provider.Name())
			saved, saveErr := p.store.UpsertSubscription(txCtx, &Subscription{
				WorkspaceID:            wsID,
				Provider:               providerName,
				ProviderCustomerID:     custID,
				ProviderSubscriptionID: resolvedSubID,
				PlanCode:               planCode,
				Status:                 status,
				CurrentPeriodEnd:       periodEnd,
			})
			if saveErr != nil {
				return saveErr
			}
			if markErr := p.store.MarkBillingEventProcessed(txCtx, eventID, wsID); markErr != nil {
				return markErr
			}
			updatedSub = saved
			appliedChanges = true
			return nil
		})
	})
	if err != nil {
		return err
	}

	if ignoredReason != "" {
		p.logger.WarnContext(
			ctx,
			"billing: ignored webhook event due to subscription/customer binding mismatch",
			"reason", ignoredReason,
			"event_id", evRow.EventID,
			"event_type", evRow.EventType,
			"workspace_id", wsID,
			"conflict_id", conflictID,
			"incoming_customer_id", resolvedCustID,
			"incoming_subscription_id", resolvedSubID,
		)
		return nil
	}

	if appliedChanges && updatedSub != nil {
		p.emitAudit(ctx, wsID, "", "billing.subscription_updated", "subscription:"+wsID, map[string]any{
			"plan_code":  updatedSub.PlanCode,
			"status":     updatedSub.Status,
			"provider":   updatedSub.Provider,
			"event_id":   evRow.EventID,
			"event_type": evRow.EventType,
		})
	}
	return nil
}

func (p *Plugin) checkWebhookSubscriptionBinding(
	txCtx context.Context,
	wsID string,
	existing *Subscription,
	custID, parsedCustID, subID string,
) (ignoredReason, conflictID string, err error) {
	if existing != nil {
		existingCustID := strings.TrimSpace(existing.ProviderCustomerID)
		if existingCustID != "" {
			if (custID != "" && custID != existingCustID) ||
				(parsedCustID != "" && parsedCustID != existingCustID) {
				return "customer_mismatch", existingCustID, nil
			}
		}

		existingSubID := strings.TrimSpace(existing.ProviderSubscriptionID)
		if existingSubID != "" &&
			existing.IsActivePlan() &&
			subID != "" &&
			subID != existingSubID {
			return "active_subscription_mismatch", existingSubID, nil
		}
	}

	if subID != "" {
		boundSub, findErr := p.store.FindSubscriptionByProviderSubID(txCtx, subID)
		if findErr != nil {
			return "", "", findErr
		}
		if boundSub != nil && strings.TrimSpace(boundSub.WorkspaceID) != wsID {
			return "subscription_owned_by_other_workspace", strings.TrimSpace(boundSub.WorkspaceID), nil
		}
	}
	return "", "", nil
}

func (p *Plugin) markWebhookEventProcessedTx(ctx context.Context, eventID, workspaceID string) error {
	conn, err := p.conn()
	if err != nil {
		return err
	}
	return retrySQLiteBusy(ctx, conn, func() error {
		return p.store.withTx(ctx, conn, func(txCtx context.Context) error {
			lockedEv, lockErr := p.store.lockBillingEventTx(txCtx, conn, eventID)
			if lockErr != nil {
				return lockErr
			}
			if lockedEv == nil {
				return jobs.Discard(ErrBillingEventNotFound)
			}
			if lockedEv.ProcessedAt != nil {
				return nil
			}
			return p.store.MarkBillingEventProcessed(txCtx, eventID, workspaceID)
		})
	})
}

func (p *Plugin) resolveWebhookWorkspaceID(
	ctx context.Context,
	authSub ProviderSubscription,
	parsedEv WebhookEvent,
	evRow *BillingEvent,
) (string, error) {
	if wsID := firstNonEmpty(authSub.WorkspaceID, parsedEv.WorkspaceID, evRow.WorkspaceID); wsID != "" {
		return wsID, nil
	}
	if subID := firstNonEmpty(authSub.ID, parsedEv.ProviderSubscriptionID); subID != "" {
		sub, err := p.store.FindSubscriptionByProviderSubID(ctx, subID)
		if err != nil {
			return "", err
		}
		if sub != nil && strings.TrimSpace(sub.WorkspaceID) != "" {
			return sub.WorkspaceID, nil
		}
	}
	if custID := firstNonEmpty(authSub.CustomerID, parsedEv.ProviderCustomerID); custID != "" {
		sub, err := p.store.FindSubscriptionByProviderCustomerID(ctx, custID)
		if err != nil {
			return "", err
		}
		if sub != nil && strings.TrimSpace(sub.WorkspaceID) != "" {
			return sub.WorkspaceID, nil
		}
	}
	return "", nil
}

func (p *Plugin) resolveEffectiveWebhookPlan(
	authSub ProviderSubscription,
	existing *Subscription,
) string {
	candidates := make([]string, 0, 3)
	if def, ok := p.catalog.PlanByPriceID(authSub.PriceID); ok {
		candidates = append(candidates, def.Code)
	}
	candidates = append(candidates, authSub.PlanCode)
	if existing != nil {
		candidates = append(candidates, existing.PlanCode)
	}
	for _, c := range candidates {
		if def, ok := p.catalog.Get(c); ok {
			return def.Code
		}
	}
	return PlanFree
}

func (p *Plugin) now() time.Time {
	if p.cfg.Now != nil {
		return p.cfg.Now().UTC().Truncate(time.Microsecond)
	}
	return utcNow()
}

func (p *Plugin) conn() (*database.Connection, error) {
	raw, err := datasource.Get(p.cfg.ConnectionName)
	if err != nil {
		return nil, err
	}
	conn, ok := raw.(*database.Connection)
	if !ok || conn == nil {
		return nil, fmt.Errorf("billing: datasource %q is not a *database.Connection", p.cfg.ConnectionName)
	}
	return conn, nil
}

func (p *Plugin) resolveJobQueue() *jobs.Queue {
	p.mu.RLock()
	fn := p.jobQueueFunc
	q := p.jobQueue
	p.mu.RUnlock()
	if q != nil {
		return q
	}
	if fn != nil {
		if resolved := fn(); resolved != nil {
			return resolved
		}
	}
	if p.jobsEnabled.Load() {
		if conn, err := p.conn(); err == nil {
			return jobs.NewQueue(conn)
		}
	}
	return nil
}

func (p *Plugin) currentUserID(ctx context.Context, req *cakehttp.ServerRequest) (string, bool) {
	p.mu.RLock()
	reqFn := p.currentUserReq
	ctxFn := p.currentUser
	p.mu.RUnlock()
	if req != nil && reqFn != nil {
		if id, ok := normalizeID(reqFn(req)); ok {
			return id, true
		}
	}
	if ctx != nil && ctxFn != nil {
		if id, ok := normalizeID(ctxFn(ctx)); ok {
			return id, true
		}
	}
	return "", false
}

func (p *Plugin) resolveTenant(ctx context.Context, req *cakehttp.ServerRequest) (wsID, slug, role string, ok bool) {
	p.mu.RLock()
	reqFn := p.tenantReq
	ctxFn := p.tenant
	p.mu.RUnlock()
	if req != nil && reqFn != nil {
		if wsID, slug, role, ok = reqFn(req); ok && strings.TrimSpace(wsID) != "" {
			return strings.TrimSpace(wsID), strings.TrimSpace(slug), strings.TrimSpace(role), true
		}
	}
	if ctx != nil && ctxFn != nil {
		if wsID, slug, role, ok = ctxFn(ctx); ok && strings.TrimSpace(wsID) != "" {
			return strings.TrimSpace(wsID), strings.TrimSpace(slug), strings.TrimSpace(role), true
		}
	}
	return "", "", "", false
}

func (p *Plugin) currentSeatUsage(ctx context.Context, wsID string) (int, error) {
	p.mu.RLock()
	fn := p.seatUsage
	p.mu.RUnlock()
	if fn == nil {
		return 0, nil
	}
	return fn(ctx, wsID)
}

func (p *Plugin) emitAudit(ctx context.Context, wsID, actorID, verb, object string, meta map[string]any) {
	p.mu.RLock()
	fn := p.audit
	p.mu.RUnlock()
	if fn == nil {
		return
	}
	if err := fn(ctx, wsID, actorID, verb, object, meta); err != nil && !errors.Is(err, context.Canceled) {
		p.logger.ErrorContext(ctx, "billing: audit callback failed", "verb", verb, "error", err)
	}
}

func (p *Plugin) resolveBaseURL() string {
	if b := strings.TrimSpace(p.cfg.BaseURL); b != "" {
		return strings.TrimRight(b, "/")
	}
	if b := strings.TrimSpace(routing.FullBaseURL()); b != "" {
		return strings.TrimRight(b, "/")
	}
	if b, ok := core.AppConfig().Read("App.fullBaseUrl").(string); ok && strings.TrimSpace(b) != "" {
		return strings.TrimRight(strings.TrimSpace(b), "/")
	}
	return ""
}

func normalizeID(id string, ok bool) (string, bool) {
	if !ok {
		return "", false
	}
	trimmed := strings.TrimSpace(id)
	if trimmed == "" || trimmed == "<nil>" {
		return "", false
	}
	return trimmed, true
}

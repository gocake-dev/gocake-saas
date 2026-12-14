package billing

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gocake-dev/gocake/authentication"
	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/event"
	"github.com/gocake-dev/gocake/routing"
	"github.com/gocake-dev/gocake/utility"
)

const rawWebhookBodyAttr = "billing.raw_webhook_body"

// BillingController serves workspace billing management views, Stripe/dev
// checkout and portal redirects, and signed webhook ingestion.
type BillingController struct {
	controller.BaseController
	plugin *Plugin
}

// BeforeRender ensures csrfToken is available in Billing templates even when
// mounted outside internal/app's custom view class.
func (c *BillingController) BeforeRender(_ context.Context, _ *event.Event) error {
	if req := c.Request(); req != nil && !c.ViewBuilder().HasVar(cakehttp.CsrfAttribute) {
		if tok, ok := req.Attribute(cakehttp.CsrfAttribute); ok && tok != nil {
			c.Set(cakehttp.CsrfAttribute, tok)
		}
	}
	return nil
}

// Index handles GET /w/{slug}/billing.
func (c *BillingController) Index(ctx context.Context) error {
	wsID, slug, role, _, err := c.requireTenant(ctx)
	if err != nil {
		return err
	}
	return c.populateBillingView(ctx, wsID, slug, role)
}

// Checkout handles POST /w/{slug}/billing/checkout (owner-only).
func (c *BillingController) Checkout(ctx context.Context) error {
	wsID, slug, role, userID, err := c.requireOwnerTenant(ctx)
	if err != nil {
		return err
	}

	body := c.Request().ParsedBody()
	planCode := strings.ToLower(strings.TrimSpace(firstNonEmpty(mapString(body, "plan"), mapString(body, "plan_code"))))
	planDef, ok := c.plugin.catalog.Get(planCode)
	if !ok {
		return c.renderBillingError(ctx, wsID, slug, role, http.StatusUnprocessableEntity, "Selected billing plan is invalid.")
	}

	existing, err := c.plugin.store.GetSubscription(ctx, wsID)
	if err != nil {
		return err
	}

	if planDef.Code == PlanFree {
		return c.handleFreePlanSelection(ctx, wsID, slug, userID, existing)
	}

	// Any non-canceled Stripe subscription (active, trialing, or past_due) must
	// be managed in the Billing Portal instead of creating a duplicate Checkout
	// subscription that could double-bill the workspace if payment recovers.
	if !c.plugin.IsDevProvider() &&
		existing.Status != StatusCanceled &&
		strings.TrimSpace(existing.ProviderSubscriptionID) != "" &&
		strings.TrimSpace(existing.ProviderCustomerID) != "" {
		return c.redirectToPortal(ctx, wsID, slug, existing.ProviderCustomerID)
	}

	baseURL := c.plugin.resolveBaseURL()
	if baseURL == "" && !c.plugin.IsDevProvider() {
		return ErrMissingBaseURL
	}
	successURL := baseURL + "/w/" + slug + "/billing?checkout=success"
	cancelURL := baseURL + "/w/" + slug + "/billing?checkout=cancel"
	if baseURL == "" {
		successURL = "/w/" + slug + "/billing?checkout=success"
		cancelURL = "/w/" + slug + "/billing?checkout=cancel"
	}

	sess, err := c.plugin.provider.CreateCheckoutSession(ctx, CheckoutRequest{
		WorkspaceID:    wsID,
		WorkspaceSlug:  slug,
		UserID:         userID,
		PlanCode:       planDef.Code,
		PriceID:        planDef.StripePriceID,
		SuccessURL:     successURL,
		CancelURL:      cancelURL,
		CustomerID:     existing.ProviderCustomerID,
		IdempotencyKey: utility.UUID(),
	})
	if err != nil {
		return err
	}

	safeURL, err := validateProviderRedirectURL(sess.URL, c.plugin.IsDevProvider())
	if err != nil {
		return err
	}

	if sess.AppliedImmediately {
		if err := c.applyDevCheckout(ctx, wsID, userID, planDef, existing); err != nil {
			return err
		}
		c.Flash().Success("Switched workspace plan to " + planDef.Name + ".")
	}
	return c.redirectExternalOrLocal(safeURL)
}

// Portal handles POST /w/{slug}/billing/portal (owner-only).
func (c *BillingController) Portal(ctx context.Context) error {
	wsID, slug, role, _, err := c.requireOwnerTenant(ctx)
	if err != nil {
		return err
	}

	existing, err := c.plugin.store.GetSubscription(ctx, wsID)
	if err != nil {
		return err
	}
	if !c.plugin.IsDevProvider() && strings.TrimSpace(existing.ProviderCustomerID) == "" {
		return c.renderBillingError(ctx, wsID, slug, role, http.StatusUnprocessableEntity, "No active billing customer account exists yet. Upgrade to a paid plan first.")
	}

	return c.redirectToPortal(ctx, wsID, slug, existing.ProviderCustomerID)
}

// Webhook handles POST /webhooks/billing with raw-byte HMAC signature verification
// and durable DB idempotency + transactional background job enqueue.
func (c *BillingController) Webhook(ctx context.Context) error {
	if err := c.Request().AllowMethod(http.MethodPost); err != nil {
		return err
	}
	if err := c.plugin.ValidateProviderConfig(); err != nil {
		return err
	}

	rawBody, err := readWebhookBody(c.Request())
	if err != nil {
		return err
	}
	if len(rawBody) == 0 {
		return cakehttp.NewBadRequestError("Empty webhook payload.")
	}

	sigHeader := c.Request().HeaderLine("Stripe-Signature")
	if sigHeader == "" && c.plugin.IsDevProvider() {
		sigHeader = c.Request().HeaderLine("X-Dev-Signature")
	}

	ev, err := c.plugin.provider.VerifyWebhook(rawBody, sigHeader, c.plugin.now())
	if err != nil {
		c.plugin.logger.WarnContext(ctx, "billing: webhook signature verification failed", "provider", c.plugin.provider.Name(), "error", err)
		return cakehttp.NewBadRequestError("Invalid webhook signature.")
	}

	q := c.plugin.resolveJobQueue()
	if q == nil {
		return errors.New("billing: background job queue is not initialized")
	}

	dup, err := c.plugin.store.RecordWebhookEventAndEnqueue(ctx, q, BillingEvent{
		EventID:     ev.EventID,
		Provider:    firstNonEmpty(ev.Provider, c.plugin.provider.Name()),
		EventType:   ev.EventType,
		WorkspaceID: ev.WorkspaceID,
		PayloadJSON: ev.RawPayload,
	})
	if err != nil {
		return err
	}

	respBody, err := json.Marshal(struct {
		Received  bool `json:"received"`
		Duplicate bool `json:"duplicate,omitempty"`
	}{
		Received:  true,
		Duplicate: dup,
	})
	if err != nil {
		return err
	}
	c.DisableAutoRender()
	c.Response().SetStatus(http.StatusOK)
	if err := c.Response().SetType("application/json"); err != nil {
		return err
	}
	c.Response().SetBody(string(respBody))
	return nil
}

// PreserveRawBodyMiddleware buffers raw request bytes (capped at MaxWebhookBodyBytes)
// for exact paths before BodyParserMiddleware runs, ensuring raw webhook bytes
// remain intact even when mounted behind BodyParserMiddleware.
func PreserveRawBodyMiddleware(paths ...string) cakehttp.Middleware {
	allowed := make(map[string]bool, len(paths))
	for _, p := range paths {
		if p != "" {
			allowed[p] = true
		}
	}
	return cakehttp.MiddlewareFunc(func(req *cakehttp.ServerRequest, next cakehttp.Handler) (*cakehttp.Response, error) {
		if req == nil || !allowed[req.Path()] {
			return next.Handle(req)
		}
		if r := req.HTTPRequest(); r != nil && r.Body != nil {
			raw, tooBig, err := readLimitedBody(r.Body)
			if err != nil {
				return nil, err
			}
			if tooBig {
				return nil, &cakehttp.HTTPError{Code: http.StatusRequestEntityTooLarge, Message: "Webhook payload exceeds maximum size."}
			}
			req = req.WithAttribute(rawWebhookBodyAttr, raw).WithBody(cakehttp.NewStreamFromBytes(raw))
		}
		return next.Handle(req)
	})
}

func (c *BillingController) handleFreePlanSelection(ctx context.Context, wsID, slug, userID string, existing *Subscription) error {
	if c.plugin.IsDevProvider() {
		saved, err := c.plugin.store.UpsertSubscription(ctx, &Subscription{
			WorkspaceID:            wsID,
			Provider:               ProviderDev,
			ProviderCustomerID:     existing.ProviderCustomerID,
			ProviderSubscriptionID: existing.ProviderSubscriptionID,
			PlanCode:               PlanFree,
			Status:                 StatusActive,
		})
		if err != nil {
			return err
		}
		c.plugin.emitAudit(ctx, wsID, userID, "billing.subscription_updated", "subscription:"+wsID, map[string]any{
			"plan_code": saved.PlanCode,
			"status":    saved.Status,
			"provider":  saved.Provider,
		})
		c.Flash().Success("Switched workspace plan to Free.")
		return c.Redirect("/w/" + slug + "/billing")
	}
	if strings.TrimSpace(existing.ProviderCustomerID) != "" {
		return c.redirectToPortal(ctx, wsID, slug, existing.ProviderCustomerID)
	}
	c.Flash().Info("This workspace is already on the Free plan.")
	return c.Redirect("/w/" + slug + "/billing")
}

func (c *BillingController) redirectToPortal(ctx context.Context, wsID, slug, customerID string) error {
	returnURL := "/w/" + slug + "/billing"
	baseURL := c.plugin.resolveBaseURL()
	if baseURL == "" && !c.plugin.IsDevProvider() {
		return ErrMissingBaseURL
	}
	if baseURL != "" {
		returnURL = baseURL + returnURL
	}
	sess, err := c.plugin.provider.CreatePortalSession(ctx, PortalRequest{
		WorkspaceID:   wsID,
		WorkspaceSlug: slug,
		CustomerID:    strings.TrimSpace(customerID),
		ReturnURL:     returnURL,
	})
	if err != nil {
		return err
	}
	safeURL, err := validateProviderRedirectURL(sess.URL, c.plugin.IsDevProvider())
	if err != nil {
		return err
	}
	return c.redirectExternalOrLocal(safeURL)
}

func (c *BillingController) applyDevCheckout(ctx context.Context, wsID, userID string, planDef PlanDefinition, existing *Subscription) error {
	subID := "sub_dev_" + wsID
	custID := firstNonEmpty(existing.ProviderCustomerID, "cus_dev_"+wsID)
	var periodEnd *time.Time
	if fetched, err := c.plugin.provider.FetchSubscription(ctx, subID); err == nil {
		custID = firstNonEmpty(fetched.CustomerID, custID)
		periodEnd = fetched.CurrentPeriodEnd
	}
	saved, err := c.plugin.store.UpsertSubscription(ctx, &Subscription{
		WorkspaceID:            wsID,
		Provider:               ProviderDev,
		ProviderCustomerID:     custID,
		ProviderSubscriptionID: subID,
		PlanCode:               planDef.Code,
		Status:                 StatusActive,
		CurrentPeriodEnd:       periodEnd,
	})
	if err != nil {
		return err
	}
	c.plugin.emitAudit(ctx, wsID, userID, "billing.subscription_updated", "subscription:"+wsID, map[string]any{
		"plan_code": saved.PlanCode,
		"status":    saved.Status,
		"provider":  saved.Provider,
	})
	return nil
}

func (c *BillingController) redirectExternalOrLocal(safeURL string) error {
	if strings.EqualFold(c.Request().HeaderLine("HX-Request"), "true") {
		c.DisableAutoRender()
		c.Response().Header().Set("HX-Redirect", safeURL)
		c.Response().SetStatus(http.StatusOK)
		return nil
	}
	return c.Redirect(safeURL)
}

func (c *BillingController) requireOwnerTenant(ctx context.Context) (wsID, slug, role, userID string, err error) {
	if err := c.Request().AllowMethod(http.MethodPost); err != nil {
		return "", "", "", "", err
	}
	wsID, slug, role, userID, err = c.requireTenant(ctx)
	if err != nil {
		return "", "", "", "", err
	}
	if role != RoleOwner {
		return "", "", "", "", cakehttp.NewForbiddenError("Only workspace owners can manage billing.")
	}
	if err := c.plugin.ValidateProviderConfig(); err != nil {
		return "", "", "", "", err
	}
	return wsID, slug, role, userID, nil
}

func (c *BillingController) requireTenant(ctx context.Context) (wsID, slug, role, userID string, err error) {
	req := c.Request()
	uid, ok := c.plugin.currentUserID(ctx, req)
	if !ok {
		return "", "", "", "", authentication.ErrUnauthenticated
	}
	wsID, slug, role, hasTenant := c.plugin.resolveTenant(ctx, req)
	if !hasTenant || wsID == "" {
		return "", "", "", "", cakehttp.NewNotFoundError("Workspace not found.")
	}
	if slug == "" {
		slug = c.routeParam("slug")
	}
	return wsID, slug, role, uid, nil
}

func (c *BillingController) routeParam(name string) string {
	if params, ok := routing.RequestParams(c.Request()); ok && params != nil {
		if v := strings.TrimSpace(params.Named[name]); v != "" {
			return v
		}
	}
	if req := c.Request(); req != nil {
		if v, ok := req.Param(name).(string); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func (c *BillingController) populateBillingView(ctx context.Context, wsID, slug, role string) error {
	sub, err := c.plugin.store.GetSubscription(ctx, wsID)
	if err != nil {
		return err
	}
	effectiveCode := sub.EffectivePlanCode()
	currentDef, ok := c.plugin.catalog.Get(effectiveCode)
	if !ok {
		effectiveCode = PlanFree
		currentDef, _ = c.plugin.catalog.Get(PlanFree)
	}
	seatsUsed, err := c.plugin.currentSeatUsage(ctx, wsID)
	if err != nil {
		return err
	}
	seatLimit := c.plugin.catalog.SeatLimit(effectiveCode)
	periodEndLabel := ""
	if sub.CurrentPeriodEnd != nil && !sub.CurrentPeriodEnd.IsZero() {
		periodEndLabel = sub.CurrentPeriodEnd.UTC().Format("2006-01-02 15:04") + " UTC"
	}

	c.Set("workspaceID", wsID)
	c.Set("workspaceSlug", slug)
	c.Set("membershipRole", role)
	c.Set("canManage", role == RoleOwner)
	c.Set("providerName", c.plugin.provider.Name())
	c.Set("isDevProvider", c.plugin.IsDevProvider())
	c.Set("subscription", sub)
	c.Set("currentPlan", effectiveCode)
	c.Set("currentPlanName", currentDef.Name)
	c.Set("subscriptionStatus", sub.Status)
	c.Set("hasPortal", c.plugin.IsDevProvider() || strings.TrimSpace(sub.ProviderCustomerID) != "")
	c.Set("seatsUsed", seatsUsed)
	c.Set("seatLimit", seatLimit)
	c.Set("plans", c.plugin.catalog.Plans())
	c.Set("periodEndLabel", periodEndLabel)
	c.Set("checkoutState", strings.TrimSpace(c.Request().Query().Get("checkout")))
	return nil
}

func (c *BillingController) renderBillingError(ctx context.Context, wsID, slug, role string, status int, msg string) error {
	c.Flash().Error(msg)
	c.Response().SetStatus(status)
	if err := c.populateBillingView(ctx, wsID, slug, role); err != nil {
		return err
	}
	return c.Render(ctx, "/Billing/index")
}

func readWebhookBody(req *cakehttp.ServerRequest) ([]byte, error) {
	if req == nil {
		return nil, cakehttp.NewBadRequestError("Missing webhook request.")
	}
	if rawCached, hasAttr := req.Attribute(rawWebhookBodyAttr); hasAttr {
		if cached, ok := rawCached.([]byte); ok {
			return cached, nil
		}
	}
	r := req.HTTPRequest()
	if r == nil || r.Body == nil {
		return nil, nil
	}
	raw, tooBig, err := readLimitedBody(r.Body)
	if err != nil {
		return nil, err
	}
	if tooBig {
		return nil, &cakehttp.HTTPError{Code: http.StatusRequestEntityTooLarge, Message: "Webhook payload exceeds maximum size."}
	}
	return raw, nil
}

func readLimitedBody(body io.Reader) (raw []byte, tooBig bool, err error) {
	raw, err = io.ReadAll(io.LimitReader(body, MaxWebhookBodyBytes+1))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, false, &cakehttp.HTTPError{Code: http.StatusRequestEntityTooLarge, Message: "Webhook payload exceeds maximum size."}
		}
		return nil, false, cakehttp.NewBadRequestError("Unable to read webhook request body.")
	}
	if int64(len(raw)) > MaxWebhookBodyBytes {
		return nil, true, nil
	}
	return raw, false, nil
}

func validateProviderRedirectURL(rawURL string, allowLocal bool) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\t\x00\\") {
		return "", ErrInvalidCheckoutURL
	}
	if strings.HasPrefix(trimmed, "/") {
		if !allowLocal || strings.HasPrefix(trimmed, "//") {
			return "", ErrInvalidCheckoutURL
		}
		return trimmed, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", ErrInvalidCheckoutURL
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return trimmed, nil
	}
	if allowLocal && scheme == "http" {
		host := strings.ToLower(u.Hostname())
		if host == "127.0.0.1" || host == "localhost" || host == "::1" {
			return trimmed, nil
		}
	}
	return "", ErrInvalidCheckoutURL
}

func mapString(data map[string]any, key string) string {
	if data == nil {
		return ""
	}
	v, ok := data[key].(string)
	if !ok {
		return ""
	}
	return v
}

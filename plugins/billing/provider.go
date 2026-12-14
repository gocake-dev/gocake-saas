package billing

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gocake-dev/gocake/utility"
)

const (
	// DefaultWebhookTolerance is the maximum allowed clock skew / replay window
	// for signed billing webhooks (matching Stripe's 5-minute default).
	DefaultWebhookTolerance = 5 * time.Minute

	defaultDevWebhookSecret = "dev-only-insecure-billing-webhook-secret" //nolint:gosec // explicit local dev/test default; refused when DEBUG=false
)

// CheckoutRequest describes a workspace plan upgrade/change checkout request.
type CheckoutRequest struct {
	WorkspaceID    string
	WorkspaceSlug  string
	UserID         string
	PlanCode       string
	PriceID        string
	SuccessURL     string
	CancelURL      string
	CustomerID     string
	IdempotencyKey string
}

// CheckoutSession represents a provider-created checkout session.
type CheckoutSession struct {
	ID                 string
	URL                string
	Provider           string
	AppliedImmediately bool
}

// PortalRequest describes a customer billing portal session request.
type PortalRequest struct {
	WorkspaceID   string
	WorkspaceSlug string
	CustomerID    string
	ReturnURL     string
}

// PortalSession represents a provider-created billing portal session.
type PortalSession struct {
	ID       string
	URL      string
	Provider string
}

// WebhookEvent represents a cryptographically verified incoming webhook event.
type WebhookEvent struct {
	EventID                string
	EventType              string
	Provider               string
	WorkspaceID            string
	ProviderCustomerID     string
	ProviderSubscriptionID string
	PlanCode               string
	PriceID                string
	Status                 string
	CurrentPeriodEnd       *time.Time
	RawPayload             string
}

// ProviderSubscription represents the authoritative subscription state fetched
// directly from the billing provider API.
type ProviderSubscription struct {
	ID               string
	CustomerID       string
	WorkspaceID      string
	PlanCode         string
	PriceID          string
	Status           string
	CurrentPeriodEnd *time.Time
}

// BillingProvider abstracts checkout, portal, webhook verification, and
// authoritative subscription lookup for Stripe and local dev providers.
type BillingProvider interface {
	Name() string
	CreateCheckoutSession(ctx context.Context, req CheckoutRequest) (CheckoutSession, error)
	CreatePortalSession(ctx context.Context, req PortalRequest) (PortalSession, error)
	VerifyWebhook(rawBody []byte, sigHeader string, now time.Time) (WebhookEvent, error)
	FetchSubscription(ctx context.Context, subID string) (ProviderSubscription, error)
}

// DevBillingProvider is a zero-config local/test BillingProvider supporting
// instant plan switches and Stripe-compatible HMAC-SHA256 signed webhooks.
// It is explicitly refused in production (DEBUG=false) unless overridden in tests.
type DevBillingProvider struct {
	secret    string
	tolerance time.Duration
	now       func() time.Time

	mu   sync.RWMutex
	subs map[string]ProviderSubscription
}

var _ BillingProvider = (*DevBillingProvider)(nil)

// NewDevBillingProvider constructs a DevBillingProvider using secret (falling back
// to a fixed local dev secret when empty).
func NewDevBillingProvider(secret string) *DevBillingProvider {
	if strings.TrimSpace(secret) == "" {
		secret = defaultDevWebhookSecret
	}
	return &DevBillingProvider{
		secret:    secret,
		tolerance: DefaultWebhookTolerance,
		now:       utcNow,
		subs:      map[string]ProviderSubscription{},
	}
}

// Name returns ProviderDev ("dev").
func (d *DevBillingProvider) Name() string { return ProviderDev }

// Secret returns the dev HMAC signing secret (for local test helpers).
func (d *DevBillingProvider) Secret() string { return d.secret }

// SignWebhook computes a Stripe-compatible "t=<unix>,v1=<hex>" signature header
// over rawBody at timestamp ts using the dev secret.
func (d *DevBillingProvider) SignWebhook(rawBody []byte, ts time.Time) string {
	return SignWebhookPayload(d.secret, rawBody, ts)
}

// SetSubscription stores an authoritative subscription record in the dev provider's
// in-memory store for subsequent FetchSubscription calls.
func (d *DevBillingProvider) SetSubscription(sub ProviderSubscription) {
	id := strings.TrimSpace(sub.ID)
	if id == "" {
		return
	}
	sub.ID = id
	sub.Status = NormalizeStatus(sub.Status)
	d.mu.Lock()
	d.subs[id] = sub
	d.mu.Unlock()
}

// CreateCheckoutSession switches the workspace's subscription immediately in dev
// mode and returns a local redirect back to req.SuccessURL.
func (d *DevBillingProvider) CreateCheckoutSession(_ context.Context, req CheckoutRequest) (CheckoutSession, error) {
	wsID := strings.TrimSpace(req.WorkspaceID)
	if wsID == "" {
		return CheckoutSession{}, ErrMissingTenant
	}
	planCode := strings.ToLower(strings.TrimSpace(req.PlanCode))
	if planCode == "" {
		planCode = PlanFree
	}
	custID := strings.TrimSpace(req.CustomerID)
	if custID == "" {
		custID = "cus_dev_" + wsID
	}
	subID := "sub_dev_" + wsID
	periodEnd := d.now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Microsecond)
	d.SetSubscription(ProviderSubscription{
		ID:               subID,
		CustomerID:       custID,
		WorkspaceID:      wsID,
		PlanCode:         planCode,
		PriceID:          req.PriceID,
		Status:           StatusActive,
		CurrentPeriodEnd: &periodEnd,
	})
	redirectURL := strings.TrimSpace(req.SuccessURL)
	if redirectURL == "" {
		redirectURL = "/w/" + req.WorkspaceSlug + "/billing?checkout=success"
	}
	return CheckoutSession{
		ID:                 "cs_dev_" + utility.UUID(),
		URL:                redirectURL,
		Provider:           ProviderDev,
		AppliedImmediately: true,
	}, nil
}

// CreatePortalSession returns a local redirect back to req.ReturnURL in dev mode.
func (d *DevBillingProvider) CreatePortalSession(_ context.Context, req PortalRequest) (PortalSession, error) {
	redirectURL := strings.TrimSpace(req.ReturnURL)
	if redirectURL == "" {
		redirectURL = "/w/" + req.WorkspaceSlug + "/billing"
	}
	return PortalSession{
		ID:       "bps_dev_" + utility.UUID(),
		URL:      redirectURL,
		Provider: ProviderDev,
	}, nil
}

// VerifyWebhook validates the HMAC-SHA256 signature and timestamp tolerance over
// rawBody and parses the webhook event payload.
func (d *DevBillingProvider) VerifyWebhook(rawBody []byte, sigHeader string, now time.Time) (WebhookEvent, error) {
	if err := VerifyWebhookSignature(d.secret, rawBody, sigHeader, now, d.tolerance); err != nil {
		return WebhookEvent{}, err
	}
	return parseWebhookEventJSON(rawBody, ProviderDev)
}

// FetchSubscription returns the stored dev subscription for subID, or
// ErrSubscriptionNotFound if none has been seeded or created yet.
func (d *DevBillingProvider) FetchSubscription(_ context.Context, subID string) (ProviderSubscription, error) {
	id := strings.TrimSpace(subID)
	if id == "" {
		return ProviderSubscription{}, ErrSubscriptionNotFound
	}
	d.mu.RLock()
	sub, ok := d.subs[id]
	d.mu.RUnlock()
	if !ok {
		return ProviderSubscription{}, ErrSubscriptionNotFound
	}
	return sub, nil
}

// SignWebhookPayload formats a Stripe-compatible "t=<unix>,v1=<hex>" signature
// header using HMAC-SHA256(secret, "<t>." + string(rawBody)).
func SignWebhookPayload(secret string, rawBody []byte, ts time.Time) string {
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	tsStr := strconv.FormatInt(ts.UTC().Unix(), 10)
	mac := computeWebhookMAC(secret, tsStr, rawBody)
	return "t=" + tsStr + ",v1=" + hex.EncodeToString(mac)
}

// VerifyWebhookSignature validates a Stripe-Signature header ("t=<unix>,v1=<hex>")
// against secret and rawBody within tolerance of now.
func VerifyWebhookSignature(secret string, rawBody []byte, sigHeader string, now time.Time, tolerance time.Duration) error {
	if strings.TrimSpace(secret) == "" || len(rawBody) == 0 {
		return ErrInvalidWebhookSignature
	}
	if tolerance <= 0 {
		tolerance = DefaultWebhookTolerance
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	tsStr, v1Sigs, ok := parseSignatureHeader(sigHeader)
	if !ok {
		return ErrInvalidWebhookSignature
	}
	tsUnix, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || tsUnix <= 0 {
		return ErrInvalidWebhookSignature
	}
	signedAt := time.Unix(tsUnix, 0).UTC()
	skew := now.UTC().Sub(signedAt)
	if skew > tolerance || skew < -tolerance {
		return fmt.Errorf("%w: timestamp outside allowed tolerance", ErrInvalidWebhookSignature)
	}

	expectedMAC := computeWebhookMAC(secret, tsStr, rawBody)
	matched := false
	for _, sigHex := range v1Sigs {
		sigBytes, decErr := hex.DecodeString(sigHex)
		if decErr == nil && hmac.Equal(sigBytes, expectedMAC) {
			matched = true
		}
	}
	if !matched {
		return ErrInvalidWebhookSignature
	}
	return nil
}

func computeWebhookMAC(secret, timestampStr string, rawBody []byte) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(timestampStr))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(rawBody)
	return mac.Sum(nil)
}

func parseSignatureHeader(header string) (timestamp string, v1Sigs []string, ok bool) {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return "", nil, false
	}
	for part := range strings.SplitSeq(trimmed, ",") {
		k, v, hasEq := strings.Cut(strings.TrimSpace(part), "=")
		if !hasEq {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "t":
			if timestamp != "" && timestamp != v {
				return "", nil, false
			}
			timestamp = v
		case "v1":
			if v != "" {
				v1Sigs = append(v1Sigs, v)
			}
		}
	}
	return timestamp, v1Sigs, timestamp != "" && len(v1Sigs) > 0
}

type webhookEnvelope struct {
	ID                     string `json:"id"`
	Type                   string `json:"type"`
	WorkspaceID            string `json:"workspace_id"`
	CustomerID             string `json:"customer_id"`
	ProviderCustomerID     string `json:"provider_customer_id"`
	SubscriptionID         string `json:"subscription_id"`
	ProviderSubscriptionID string `json:"provider_subscription_id"`
	PlanCode               string `json:"plan_code"`
	PriceID                string `json:"price_id"`
	Status                 string `json:"status"`
	CurrentPeriodEnd       int64  `json:"current_period_end"`
	Data                   struct {
		Object json.RawMessage `json:"object"`
	} `json:"data"`
}

type stripeWebhookObject struct {
	ID                  string            `json:"id"`
	Object              string            `json:"object"`
	ClientReferenceID   string            `json:"client_reference_id"`
	Customer            flexibleStringID  `json:"customer"`
	Subscription        flexibleStringID  `json:"subscription"`
	Status              string            `json:"status"`
	PaymentStatus       string            `json:"payment_status"`
	CurrentPeriodEnd    int64             `json:"current_period_end"`
	Metadata            map[string]string `json:"metadata"`
	SubscriptionDetails *struct {
		Subscription flexibleStringID  `json:"subscription"`
		Metadata     map[string]string `json:"metadata"`
	} `json:"subscription_details"`
	Parent *struct {
		SubscriptionDetails *struct {
			Subscription flexibleStringID  `json:"subscription"`
			Metadata     map[string]string `json:"metadata"`
		} `json:"subscription_details"`
	} `json:"parent"`
	Items *struct {
		Data []struct {
			CurrentPeriodEnd int64 `json:"current_period_end"`
			Price            *struct {
				ID       string            `json:"id"`
				Metadata map[string]string `json:"metadata"`
			} `json:"price"`
		} `json:"data"`
	} `json:"items"`
}

// flexibleStringID decodes either a JSON string ("cus_123") or an expanded
// Stripe object ({"id": "cus_123"}).
type flexibleStringID string

func (f *flexibleStringID) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*f = ""
		return nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		*f = flexibleStringID(s)
		return nil
	}
	var obj struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(data, &obj); err != nil {
		return err
	}
	*f = flexibleStringID(obj.ID)
	return nil
}

func parseWebhookEventJSON(rawBody []byte, providerName string) (WebhookEvent, error) {
	var env webhookEnvelope
	if err := json.Unmarshal(rawBody, &env); err != nil {
		return WebhookEvent{}, fmt.Errorf("%w: invalid JSON payload", ErrInvalidWebhookSignature)
	}
	eventID := strings.TrimSpace(env.ID)
	eventType := strings.TrimSpace(env.Type)
	if eventID == "" || eventType == "" {
		return WebhookEvent{}, fmt.Errorf("%w: missing event id or type", ErrInvalidWebhookSignature)
	}

	ev := WebhookEvent{
		EventID:                eventID,
		EventType:              eventType,
		Provider:               providerName,
		WorkspaceID:            strings.TrimSpace(env.WorkspaceID),
		ProviderCustomerID:     firstNonEmpty(env.ProviderCustomerID, env.CustomerID),
		ProviderSubscriptionID: firstNonEmpty(env.ProviderSubscriptionID, env.SubscriptionID),
		PlanCode:               strings.ToLower(strings.TrimSpace(env.PlanCode)),
		PriceID:                strings.TrimSpace(env.PriceID),
		Status:                 strings.ToLower(strings.TrimSpace(env.Status)),
		RawPayload:             string(rawBody),
	}
	if env.CurrentPeriodEnd > 0 {
		t := time.Unix(env.CurrentPeriodEnd, 0).UTC()
		ev.CurrentPeriodEnd = &t
	}

	if len(env.Data.Object) > 0 && string(env.Data.Object) != "null" {
		var obj stripeWebhookObject
		if err := json.Unmarshal(env.Data.Object, &obj); err != nil {
			return WebhookEvent{}, fmt.Errorf("%w: invalid webhook object", ErrInvalidWebhookSignature)
		}
		applyStripeObjectToWebhookEvent(&ev, eventType, &obj)
	}

	return ev, nil
}

func applyStripeObjectToWebhookEvent(ev *WebhookEvent, eventType string, obj *stripeWebhookObject) {
	if obj == nil {
		return
	}
	if ev.WorkspaceID == "" {
		ev.WorkspaceID = firstNonEmpty(obj.Metadata["workspace_id"], obj.ClientReferenceID)
	}
	if ev.WorkspaceID == "" && obj.SubscriptionDetails != nil {
		ev.WorkspaceID = strings.TrimSpace(obj.SubscriptionDetails.Metadata["workspace_id"])
	}
	if ev.WorkspaceID == "" && obj.Parent != nil && obj.Parent.SubscriptionDetails != nil {
		ev.WorkspaceID = strings.TrimSpace(obj.Parent.SubscriptionDetails.Metadata["workspace_id"])
	}
	if ev.ProviderCustomerID == "" {
		ev.ProviderCustomerID = strings.TrimSpace(string(obj.Customer))
	}

	isSubscriptionObj := obj.Object == "subscription" || strings.HasPrefix(eventType, "customer.subscription.")
	if ev.ProviderSubscriptionID == "" {
		if isSubscriptionObj && strings.TrimSpace(obj.ID) != "" {
			ev.ProviderSubscriptionID = strings.TrimSpace(obj.ID)
		} else {
			ev.ProviderSubscriptionID = strings.TrimSpace(string(obj.Subscription))
		}
	}
	if ev.ProviderSubscriptionID == "" && obj.Parent != nil && obj.Parent.SubscriptionDetails != nil {
		ev.ProviderSubscriptionID = strings.TrimSpace(string(obj.Parent.SubscriptionDetails.Subscription))
	}
	if ev.ProviderSubscriptionID == "" && obj.SubscriptionDetails != nil {
		ev.ProviderSubscriptionID = strings.TrimSpace(string(obj.SubscriptionDetails.Subscription))
	}

	if ev.PlanCode == "" {
		ev.PlanCode = strings.ToLower(strings.TrimSpace(obj.Metadata["plan_code"]))
	}
	if obj.Items != nil && len(obj.Items.Data) > 0 {
		item := obj.Items.Data[0]
		if item.Price != nil {
			if ev.PriceID == "" {
				ev.PriceID = strings.TrimSpace(item.Price.ID)
			}
			if ev.PlanCode == "" {
				ev.PlanCode = strings.ToLower(strings.TrimSpace(item.Price.Metadata["plan_code"]))
			}
		}
		if ev.CurrentPeriodEnd == nil && item.CurrentPeriodEnd > 0 {
			t := time.Unix(item.CurrentPeriodEnd, 0).UTC()
			ev.CurrentPeriodEnd = &t
		}
	}
	if ev.CurrentPeriodEnd == nil && obj.CurrentPeriodEnd > 0 {
		t := time.Unix(obj.CurrentPeriodEnd, 0).UTC()
		ev.CurrentPeriodEnd = &t
	}
	if ev.Status == "" {
		switch {
		case isSubscriptionObj && obj.Status != "":
			ev.Status = NormalizeStatus(obj.Status)
		case eventType == "checkout.session.completed" && (obj.PaymentStatus == "paid" || obj.Status == "complete"):
			ev.Status = StatusActive
		case eventType == "invoice.payment_failed":
			ev.Status = StatusPastDue
		case eventType == "invoice.paid" || eventType == "invoice.payment_succeeded":
			ev.Status = StatusActive
		}
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

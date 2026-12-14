package billing

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultStripeAPIBaseURL  = "https://api.stripe.com"
	defaultStripeHTTPTimeout = 15 * time.Second
	defaultMaxStripeRespSize = 1 << 20 // 1 MiB
)

// StripeConfig configures the pure-Go stdlib StripeProvider.
type StripeConfig struct {
	SecretKey        string
	WebhookSecret    string
	APIBaseURL       string
	HTTPClient       *http.Client
	WebhookTolerance time.Duration
	PriceIDs         map[string]string
	MaxResponseBytes int64
}

// StripeProvider implements BillingProvider using Go stdlib net/http,
// encoding/json, and crypto/hmac (zero third-party Stripe SDK dependency).
type StripeProvider struct {
	secretKey        string
	webhookSecret    string
	baseURL          *url.URL
	httpClient       *http.Client
	tolerance        time.Duration
	maxResponseBytes int64
	priceByPlan      map[string]string
	planByPrice      map[string]string
}

var _ BillingProvider = (*StripeProvider)(nil)

// NewStripeProvider validates cfg and constructs a pure-Go StripeProvider.
func NewStripeProvider(cfg StripeConfig) (*StripeProvider, error) {
	secretKey := strings.TrimSpace(cfg.SecretKey)
	webhookSecret := strings.TrimSpace(cfg.WebhookSecret)
	if secretKey == "" {
		return nil, fmt.Errorf("%w: STRIPE_SECRET_KEY is required", ErrProviderUnavailable)
	}
	if webhookSecret == "" {
		return nil, fmt.Errorf("%w: STRIPE_WEBHOOK_SECRET is required", ErrProviderUnavailable)
	}

	rawBase := strings.TrimSpace(cfg.APIBaseURL)
	if rawBase == "" {
		rawBase = defaultStripeAPIBaseURL
	}
	rawBase = strings.TrimRight(rawBase, "/")
	parsedBase, err := url.Parse(rawBase)
	if err != nil || parsedBase.Host == "" || (parsedBase.Scheme != "https" && parsedBase.Scheme != "http") {
		return nil, fmt.Errorf("%w: invalid Stripe API base URL %q", ErrProviderUnavailable, rawBase)
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultStripeHTTPTimeout}
	}
	tolerance := cfg.WebhookTolerance
	if tolerance <= 0 {
		tolerance = DefaultWebhookTolerance
	}
	maxResp := cfg.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = defaultMaxStripeRespSize
	}

	priceByPlan := make(map[string]string, len(cfg.PriceIDs))
	planByPrice := make(map[string]string, len(cfg.PriceIDs))
	for plan, price := range cfg.PriceIDs {
		p := strings.ToLower(strings.TrimSpace(plan))
		pr := strings.TrimSpace(price)
		if p != "" && pr != "" {
			priceByPlan[p] = pr
			planByPrice[pr] = p
		}
	}

	return &StripeProvider{
		secretKey:        secretKey,
		webhookSecret:    webhookSecret,
		baseURL:          parsedBase,
		httpClient:       client,
		tolerance:        tolerance,
		maxResponseBytes: maxResp,
		priceByPlan:      priceByPlan,
		planByPrice:      planByPrice,
	}, nil
}

// Name returns ProviderStripe ("stripe").
func (s *StripeProvider) Name() string { return ProviderStripe }

// CreateCheckoutSession calls POST <BaseURL>/v1/checkout/sessions using
// form-encoded parameters and an Idempotency-Key header.
func (s *StripeProvider) CreateCheckoutSession(ctx context.Context, req CheckoutRequest) (CheckoutSession, error) {
	if strings.TrimSpace(req.WorkspaceID) == "" {
		return CheckoutSession{}, ErrMissingTenant
	}
	planCode := strings.ToLower(strings.TrimSpace(req.PlanCode))
	priceID := strings.TrimSpace(req.PriceID)
	if priceID == "" {
		priceID = s.priceByPlan[planCode]
	}
	if priceID == "" {
		priceID = planCode
	}
	if priceID == "" {
		return CheckoutSession{}, ErrInvalidPlan
	}

	form := url.Values{}
	form.Set("mode", "subscription")
	form.Set("success_url", req.SuccessURL)
	form.Set("cancel_url", req.CancelURL)
	form.Set("client_reference_id", req.WorkspaceID)
	form.Set("line_items[0][price]", priceID)
	form.Set("line_items[0][quantity]", "1")
	form.Set("metadata[workspace_id]", req.WorkspaceID)
	form.Set("metadata[plan_code]", planCode)
	form.Set("subscription_data[metadata][workspace_id]", req.WorkspaceID)
	form.Set("subscription_data[metadata][plan_code]", planCode)
	if strings.TrimSpace(req.CustomerID) != "" {
		form.Set("customer", strings.TrimSpace(req.CustomerID))
	}

	var out struct {
		ID  string `json:"id"`
		URL string `json:"url"`
	}
	if err := s.doFormRequest(ctx, http.MethodPost, "/v1/checkout/sessions", form, req.IdempotencyKey, &out); err != nil {
		return CheckoutSession{}, err
	}
	return CheckoutSession{
		ID:       out.ID,
		URL:      out.URL,
		Provider: ProviderStripe,
	}, nil
}

// CreatePortalSession calls POST <BaseURL>/v1/billing_portal/sessions.
func (s *StripeProvider) CreatePortalSession(ctx context.Context, req PortalRequest) (PortalSession, error) {
	customerID := strings.TrimSpace(req.CustomerID)
	if customerID == "" {
		return PortalSession{}, fmt.Errorf("%w: customer ID is required for Stripe portal session", ErrStripeAPI)
	}
	form := url.Values{}
	form.Set("customer", customerID)
	if strings.TrimSpace(req.ReturnURL) != "" {
		form.Set("return_url", strings.TrimSpace(req.ReturnURL))
	}

	var out struct {
		ID  string `json:"id"`
		URL string `json:"url"`
	}
	if err := s.doFormRequest(ctx, http.MethodPost, "/v1/billing_portal/sessions", form, "", &out); err != nil {
		return PortalSession{}, err
	}
	return PortalSession{
		ID:       out.ID,
		URL:      out.URL,
		Provider: ProviderStripe,
	}, nil
}

// FetchSubscription calls GET <BaseURL>/v1/subscriptions/{id} to retrieve
// authoritative subscription state from Stripe.
func (s *StripeProvider) FetchSubscription(ctx context.Context, subID string) (ProviderSubscription, error) {
	id := strings.TrimSpace(subID)
	if id == "" || strings.ContainsAny(id, "/\\?#") {
		return ProviderSubscription{}, ErrSubscriptionNotFound
	}
	var obj stripeWebhookObject
	if err := s.doFormRequest(ctx, http.MethodGet, "/v1/subscriptions/"+url.PathEscape(id), nil, "", &obj); err != nil {
		return ProviderSubscription{}, err
	}

	sub := ProviderSubscription{
		ID:          firstNonEmpty(obj.ID, id),
		CustomerID:  strings.TrimSpace(string(obj.Customer)),
		WorkspaceID: strings.TrimSpace(obj.Metadata["workspace_id"]),
		PlanCode:    strings.ToLower(strings.TrimSpace(obj.Metadata["plan_code"])),
		Status:      NormalizeStatus(obj.Status),
	}
	if obj.CurrentPeriodEnd > 0 {
		t := time.Unix(obj.CurrentPeriodEnd, 0).UTC()
		sub.CurrentPeriodEnd = &t
	}
	if obj.Items != nil && len(obj.Items.Data) > 0 {
		item := obj.Items.Data[0]
		if item.Price != nil {
			sub.PriceID = strings.TrimSpace(item.Price.ID)
			if sub.PlanCode == "" {
				sub.PlanCode = strings.ToLower(strings.TrimSpace(item.Price.Metadata["plan_code"]))
			}
			if sub.PlanCode == "" && sub.PriceID != "" {
				sub.PlanCode = s.planByPrice[sub.PriceID]
			}
		}
		if sub.CurrentPeriodEnd == nil && item.CurrentPeriodEnd > 0 {
			t := time.Unix(item.CurrentPeriodEnd, 0).UTC()
			sub.CurrentPeriodEnd = &t
		}
	}
	return sub, nil
}

// VerifyWebhook verifies the Stripe-Signature header over the exact raw request
// bytes within the configured clock tolerance and parses the event payload.
func (s *StripeProvider) VerifyWebhook(rawBody []byte, sigHeader string, now time.Time) (WebhookEvent, error) {
	if err := VerifyWebhookSignature(s.webhookSecret, rawBody, sigHeader, now, s.tolerance); err != nil {
		return WebhookEvent{}, err
	}
	ev, err := parseWebhookEventJSON(rawBody, ProviderStripe)
	if err != nil {
		return WebhookEvent{}, err
	}
	if ev.PlanCode == "" && ev.PriceID != "" {
		ev.PlanCode = s.planByPrice[ev.PriceID]
	}
	return ev, nil
}

func (s *StripeProvider) endpointURL(path string) string {
	u := *s.baseURL
	u.Path = strings.TrimRight(s.baseURL.Path, "/") + path
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func (s *StripeProvider) doFormRequest(
	ctx context.Context,
	method, path string,
	form url.Values,
	idempotencyKey string,
	dest any,
) error {
	var bodyReader io.Reader
	if form != nil {
		bodyReader = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, s.endpointURL(path), bodyReader)
	if err != nil {
		return fmt.Errorf("%w: build request: %w", ErrStripeAPI, err)
	}
	req.Header.Set("Authorization", "Bearer "+s.secretKey)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if strings.TrimSpace(idempotencyKey) != "" {
		req.Header.Set("Idempotency-Key", strings.TrimSpace(idempotencyKey))
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrStripeAPI, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, s.maxResponseBytes+1))
	if readErr != nil {
		return fmt.Errorf("%w: read response: %w", ErrStripeAPI, readErr)
	}
	if int64(len(raw)) > s.maxResponseBytes {
		return fmt.Errorf("%w: response exceeded %d bytes", ErrStripeAPI, s.maxResponseBytes)
	}

	if resp.StatusCode >= http.StatusBadRequest {
		var errPayload struct {
			Error struct {
				Message string `json:"message"`
				Type    string `json:"type"`
				Code    string `json:"code"`
			} `json:"error"`
		}
		if json.Unmarshal(raw, &errPayload) == nil && errPayload.Error.Message != "" {
			if resp.StatusCode == http.StatusNotFound {
				return fmt.Errorf("%w: %s", ErrSubscriptionNotFound, errPayload.Error.Message)
			}
			return fmt.Errorf("%w: status %d: %s", ErrStripeAPI, resp.StatusCode, errPayload.Error.Message)
		}
		if resp.StatusCode == http.StatusNotFound {
			return ErrSubscriptionNotFound
		}
		return fmt.Errorf("%w: status %d", ErrStripeAPI, resp.StatusCode)
	}

	if dest != nil {
		if err := json.Unmarshal(raw, dest); err != nil {
			return fmt.Errorf("%w: decode response: %w", ErrStripeAPI, err)
		}
	}
	return nil
}

// Package billing implements workspace subscription plans, seat-cap hooks,
// pure-Go Stripe Checkout/Portal/Webhook support, and a dev-only local billing
// provider as an extractable GoCake plugin with zero dependencies on internal/
// or sibling plugins.
package billing

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/jobs"
)

const (
	// PluginName is the canonical GoCake plugin name for plugins/billing.
	PluginName = "Billing"

	// RoleOwner is the workspace owner role required for billing mutations.
	RoleOwner = "owner"

	// WebhookPath is the default exact path for incoming billing provider webhooks.
	WebhookPath = "/webhooks/billing"

	// WebhookProcessJobKind is the background job kind that reconciles and
	// applies verified billing webhook events asynchronously.
	WebhookProcessJobKind = "billing.process_webhook"

	// WebhookMaxAttempts configures the background job retry budget for
	// transient billing provider API failures before marking the job dead.
	WebhookMaxAttempts = 10

	// PlanFree is the default free workspace plan code.
	PlanFree = "free"
	// PlanPro is the standard paid workspace plan code.
	PlanPro = "pro"
	// PlanTeam is the high-seat team workspace plan code.
	PlanTeam = "team"

	// StatusActive indicates an active subscription in good standing.
	StatusActive = "active"
	// StatusTrialing indicates an active trial subscription in good standing.
	StatusTrialing = "trialing"
	// StatusPastDue indicates an unpaid/past-due subscription (reverts to free seats).
	StatusPastDue = "past_due"
	// StatusCanceled indicates a canceled subscription (reverts to free seats).
	StatusCanceled = "canceled"

	// ProviderDev identifies the zero-config local development billing provider.
	ProviderDev = "dev"
	// ProviderStripe identifies the pure-Go Stripe API billing provider.
	ProviderStripe = "stripe"

	// DefaultFreeSeats is the default seat cap for the free plan.
	DefaultFreeSeats = 3
	// DefaultProSeats is the default seat cap for the pro plan.
	DefaultProSeats = 25
	// DefaultTeamSeats is the default seat cap for the team plan.
	DefaultTeamSeats = 100

	// MaxWebhookBodyBytes caps raw incoming webhook request bodies at 1 MiB.
	MaxWebhookBodyBytes int64 = 1 << 20
)

var (
	// ErrInvalidPlan is returned when a requested plan code is unknown or unsupported.
	ErrInvalidPlan = errors.New("billing: invalid plan code")
	// ErrSubscriptionNotFound is returned when a provider or database subscription lookup finds no record.
	ErrSubscriptionNotFound = errors.New("billing: subscription not found")
	// ErrBillingEventNotFound is returned when a queued webhook event record is missing.
	ErrBillingEventNotFound = errors.New("billing: webhook event not found")
	// ErrInvalidWebhookSignature is returned when a webhook fails signature or timestamp verification.
	ErrInvalidWebhookSignature = errors.New("billing: invalid webhook signature")
	// ErrWebhookPayloadTooLarge is returned when an incoming webhook exceeds MaxWebhookBodyBytes.
	ErrWebhookPayloadTooLarge = errors.New("billing: webhook payload exceeds size limit")
	// ErrForbidden is returned when a non-owner attempts an owner-only billing mutation.
	ErrForbidden = errors.New("billing: only workspace owners can manage billing")
	// ErrUnauthenticated is returned when an operation requires a signed-in user.
	ErrUnauthenticated = errors.New("billing: authentication required")
	// ErrMissingTenant is returned when no active workspace context is present.
	ErrMissingTenant = errors.New("billing: workspace context is required")
	// ErrDevBillingInProduction is returned when DevBillingProvider is enabled while DEBUG=false.
	ErrDevBillingInProduction = errors.New("billing: DevBillingProvider cannot be used when DEBUG=false; configure STRIPE_SECRET_KEY and STRIPE_WEBHOOK_SECRET")
	// ErrInvalidCheckoutURL is returned when a provider returns an unsafe or non-HTTPS redirect URL.
	ErrInvalidCheckoutURL = errors.New("billing: invalid provider redirect URL")
	// ErrProviderUnavailable is returned when the configured billing provider is nil or misconfigured.
	ErrProviderUnavailable = errors.New("billing: billing provider is not configured")
	// ErrMissingBaseURL is returned when Stripe checkout or portal redirects are
	// requested without a configured application BaseURL.
	ErrMissingBaseURL = errors.New("billing: BaseURL must be configured")
	// ErrStripeAPI is returned when the Stripe HTTP API rejects a request.
	ErrStripeAPI = errors.New("billing: stripe API error")
)

// TenantFunc resolves the active workspace ID, slug, and member role from ctx.
type TenantFunc = func(ctx context.Context) (wsID, slug, role string, ok bool)

// TenantFromRequestFunc resolves the active workspace ID, slug, and member role from req.
type TenantFromRequestFunc = func(req *cakehttp.ServerRequest) (wsID, slug, role string, ok bool)

// CurrentUserIDFunc resolves the authenticated user ID from ctx.
type CurrentUserIDFunc = func(ctx context.Context) (string, bool)

// CurrentUserIDFromRequestFunc resolves the authenticated user ID from req.
type CurrentUserIDFromRequestFunc = func(req *cakehttp.ServerRequest) (string, bool)

// SeatUsageFunc returns the current number of occupied seats for wsID.
type SeatUsageFunc = func(ctx context.Context, wsID string) (int, error)

// AuditFunc records security- and billing-relevant events. Nil means no-op.
type AuditFunc = func(ctx context.Context, wsID, actorID, verb, object string, meta map[string]any) error

// PlanDefinition describes a single workspace billing plan.
type PlanDefinition struct {
	Code          string
	Name          string
	Description   string
	MonthlyPrice  string
	SeatLimit     int
	StripePriceID string
}

// PlanCatalog defines available workspace plans and maps plan codes and Stripe
// price IDs to seat limits.
type PlanCatalog struct {
	plans []PlanDefinition
}

// NewPlanCatalog validates and constructs a PlanCatalog from defs.
// If no free plan is provided, a default 3-seat free plan is prepended.
func NewPlanCatalog(defs ...PlanDefinition) (PlanCatalog, error) {
	if len(defs) == 0 {
		return DefaultPlanCatalog(), nil
	}
	seen := make(map[string]bool, len(defs))
	out := make([]PlanDefinition, 0, len(defs)+1)
	hasFree := false
	for _, d := range defs {
		code := strings.ToLower(strings.TrimSpace(d.Code))
		if code == "" {
			return PlanCatalog{}, fmt.Errorf("%w: empty plan code", ErrInvalidPlan)
		}
		if seen[code] {
			return PlanCatalog{}, fmt.Errorf("%w: duplicate plan code %q", ErrInvalidPlan, code)
		}
		if d.SeatLimit < 0 {
			return PlanCatalog{}, fmt.Errorf("%w: negative seat limit for %q", ErrInvalidPlan, code)
		}
		d.Code = code
		if strings.TrimSpace(d.Name) == "" {
			d.Name = strings.ToUpper(code[:1]) + code[1:]
		}
		d.StripePriceID = strings.TrimSpace(d.StripePriceID)
		seen[code] = true
		if code == PlanFree {
			hasFree = true
		}
		out = append(out, d)
	}
	if !hasFree {
		out = append([]PlanDefinition{{
			Code:         PlanFree,
			Name:         "Free",
			Description:  "Starter plan for small teams evaluating the workspace.",
			MonthlyPrice: "$0/mo",
			SeatLimit:    DefaultFreeSeats,
		}}, out...)
	}
	return PlanCatalog{plans: out}, nil
}

// DefaultPlanCatalog returns the standard SaaS plans: free (3 seats), pro (25 seats),
// and team (100 seats).
func DefaultPlanCatalog() PlanCatalog {
	return PlanCatalog{
		plans: []PlanDefinition{
			{
				Code:         PlanFree,
				Name:         "Free",
				Description:  "Starter tier for individuals and small evaluation teams.",
				MonthlyPrice: "$0/mo",
				SeatLimit:    DefaultFreeSeats,
			},
			{
				Code:         PlanPro,
				Name:         "Pro",
				Description:  "Growing workspaces with up to 25 members and pending invites.",
				MonthlyPrice: "$29/mo",
				SeatLimit:    DefaultProSeats,
			},
			{
				Code:         PlanTeam,
				Name:         "Team",
				Description:  "Scaling organizations with up to 100 workspace seats.",
				MonthlyPrice: "$99/mo",
				SeatLimit:    DefaultTeamSeats,
			},
		},
	}
}

// Plans returns a copy of all configured plans in catalog order.
func (c PlanCatalog) Plans() []PlanDefinition {
	if len(c.plans) == 0 {
		return DefaultPlanCatalog().plans
	}
	return slices.Clone(c.plans)
}

// Get returns the PlanDefinition for code (case-insensitive).
func (c PlanCatalog) Get(code string) (PlanDefinition, bool) {
	normalized := strings.ToLower(strings.TrimSpace(code))
	for _, p := range c.Plans() {
		if p.Code == normalized {
			return p, true
		}
	}
	return PlanDefinition{}, false
}

// SeatLimit returns the seat cap for code, defaulting safely to the free plan
// cap if code is missing or unrecognized.
func (c PlanCatalog) SeatLimit(code string) int {
	if p, ok := c.Get(code); ok {
		return p.SeatLimit
	}
	if free, ok := c.Get(PlanFree); ok {
		return free.SeatLimit
	}
	return DefaultFreeSeats
}

// PlanByPriceID resolves a Stripe price ID back to a PlanDefinition.
func (c PlanCatalog) PlanByPriceID(priceID string) (PlanDefinition, bool) {
	trimmed := strings.TrimSpace(priceID)
	if trimmed == "" {
		return PlanDefinition{}, false
	}
	for _, p := range c.Plans() {
		if p.StripePriceID != "" && p.StripePriceID == trimmed {
			return p, true
		}
	}
	return PlanDefinition{}, false
}

// Config configures the billing Plugin constructed by New.
type Config struct {
	ConnectionName           string
	Tenant                   TenantFunc
	TenantFromRequest        TenantFromRequestFunc
	CurrentUserID            CurrentUserIDFunc
	CurrentUserIDFromRequest CurrentUserIDFromRequestFunc
	WithUserID               func(ctx context.Context, userID string) context.Context
	SeatUsage                SeatUsageFunc
	Audit                    AuditFunc
	Catalog                  *PlanCatalog
	Provider                 BillingProvider
	JobQueue                 *jobs.Queue
	JobQueueFunc             func() *jobs.Queue
	BaseURL                  string
	WebhookPath              string
	DevWebhookSecret         string
	StripeSecretKey          string
	StripeWebhookSecret      string
	StripeAPIBaseURL         string
	StripePriceIDs           map[string]string
	StripeHTTPClient         *http.Client
	Logger                   *slog.Logger
	Now                      func() time.Time
}

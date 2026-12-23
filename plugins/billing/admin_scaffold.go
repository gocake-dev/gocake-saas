package billing

import (
	"context"
	"strings"

	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/event"
	"github.com/gocake-dev/gocake/routing"
	"github.com/gocake-dev/gocake/scaffold"
)

// AdminSubscriptionsController wraps *scaffold.Scaffold[Subscription] in
// read-only (index/view) mode for super-admin inspection.
type AdminSubscriptionsController struct {
	controller.BaseController
	*scaffold.Scaffold[Subscription]
	plugin    *Plugin
	authorize func(ctx context.Context) error
}

// BeforeFilter enforces super-admin authorization and blocks write actions
// before any record lookup executes.
func (c *AdminSubscriptionsController) BeforeFilter(ctx context.Context) error {
	if p, ok := routing.RequestParams(c.Request()); ok && !isReadOnlyAdminAction(p.Action) {
		return cakehttp.NewForbiddenError("Subscriptions are read-only in admin.")
	}
	return c.enforceAuthorize(ctx, c)
}

// BeforeRender propagates csrfToken and cspNonce for scaffold HTML templates.
func (c *AdminSubscriptionsController) BeforeRender(_ context.Context, _ *event.Event) error {
	req := c.Request()
	if req == nil {
		return nil
	}
	if !c.ViewBuilder().HasVar(cakehttp.CsrfAttribute) {
		if tok, ok := req.Attribute(cakehttp.CsrfAttribute); ok && tok != nil {
			c.Set(cakehttp.CsrfAttribute, tok)
		}
	}
	if !c.ViewBuilder().HasVar("cspNonce") {
		if nonce, ok := req.Attribute("cspScriptNonce"); ok && nonce != nil {
			c.Set("cspNonce", nonce)
		}
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	return nil
}

func (c *AdminSubscriptionsController) enforceAuthorize(ctx context.Context, ctrl controller.Controller) error {
	if c.authorize == nil {
		return cakehttp.NewForbiddenError("Super-admin authorization callback is required.")
	}
	var req *cakehttp.ServerRequest
	if rc, ok := ctrl.(interface {
		Request() *cakehttp.ServerRequest
	}); ok {
		req = rc.Request()
	}
	if c.plugin.cfg.WithUserID != nil && req != nil {
		if uid, ok := c.plugin.currentUserID(ctx, req); ok {
			ctx = c.plugin.cfg.WithUserID(ctx, uid)
		}
	}
	return c.authorize(ctx)
}

// NewAdminSubscriptionsController constructs a declarative, read-only
// *scaffold.Scaffold[Subscription] admin controller protected by authorize.
func (p *Plugin) NewAdminSubscriptionsController(authorize func(ctx context.Context) error) controller.Controller {
	s := scaffold.New(p.Subscriptions())
	s.Writes = 0
	s.IndexFields = []string{"id", "workspace_id", "provider", "plan_code", "status", "current_period_end", "created_at"}
	s.ViewFields = []string{"id", "workspace_id", "provider", "provider_customer_id", "provider_subscription_id", "plan_code", "status", "current_period_end", "created_at", "updated_at"}

	ctrl := &AdminSubscriptionsController{
		Scaffold:  s,
		plugin:    p,
		authorize: authorize,
	}
	s.Authorize = func(ctx context.Context, c controller.Controller, action string, _ *Subscription) error {
		if !isReadOnlyAdminAction(action) {
			return cakehttp.NewForbiddenError("Subscriptions are read-only in admin.")
		}
		return ctrl.enforceAuthorize(ctx, c)
	}
	return ctrl
}

func isReadOnlyAdminAction(action string) bool {
	return strings.EqualFold(action, "index") || strings.EqualFold(action, "view")
}

package tenancy

import (
	"context"
	"net/http"
	"strings"

	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/event"
	"github.com/gocake-dev/gocake/routing"
	"github.com/gocake-dev/gocake/scaffold"
)

// AdminWorkspacesController wraps *scaffold.Scaffold[Workspace] for super-admin
// cross-tenant workspace management protected by an injected Authorize callback.
type AdminWorkspacesController struct {
	controller.BaseController
	*scaffold.Scaffold[Workspace]
	plugin    *Plugin
	authorize func(ctx context.Context) error
}

// BeforeFilter enforces super-admin authorization and disallowed scaffold
// actions before loading records.
func (c *AdminWorkspacesController) BeforeFilter(ctx context.Context) error {
	if err := c.enforceAuthorize(ctx, c); err != nil {
		return err
	}
	if p, ok := routing.RequestParams(c.Request()); ok && p != nil {
		return adminWorkspaceActionError(p.Action)
	}
	return nil
}

// BeforeRender propagates csrfToken and cspNonce for scaffold HTML templates.
func (c *AdminWorkspacesController) BeforeRender(_ context.Context, _ *event.Event) error {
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

func (c *AdminWorkspacesController) enforceAuthorize(ctx context.Context, ctrl controller.Controller) error {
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

// NewAdminWorkspacesController constructs a declarative
// *scaffold.Scaffold[Workspace] admin controller with clean name/slug fields
// and fail-closed authorization.
func (p *Plugin) NewAdminWorkspacesController(authorize func(ctx context.Context) error) controller.Controller {
	s := scaffold.New(p.Workspaces())
	s.Writes = scaffold.AllowEdit
	s.IndexFields = []string{"id", "name", "slug", "created_at"}
	s.ViewFields = []string{"id", "name", "slug", "created_at", "updated_at"}
	s.FormFields = []string{"name", "slug"}
	s.EditFields = []string{"name", "slug"}

	ctrl := &AdminWorkspacesController{
		Scaffold:  s,
		plugin:    p,
		authorize: authorize,
	}
	s.Authorize = func(ctx context.Context, c controller.Controller, action string, _ *Workspace) error {
		if err := ctrl.enforceAuthorize(ctx, c); err != nil {
			return err
		}
		return adminWorkspaceActionError(action)
	}
	s.BeforeMarshal = func(_ context.Context, _ controller.Controller, _ string, data map[string]any) error {
		delete(data, "id")
		if name, ok := data["name"].(string); ok {
			data["name"] = strings.TrimSpace(name)
		}
		if slug, ok := data["slug"].(string); ok {
			data["slug"] = NormalizeSlug(slug)
		}
		return nil
	}
	return ctrl
}

func adminWorkspaceActionError(action string) error {
	var msg string
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "add":
		msg = "creating workspaces via admin scaffold is disabled"
	case "delete":
		msg = "deleting workspaces via admin scaffold is disabled"
	default:
		return nil
	}
	err := cakehttp.NewForbiddenError(msg)
	err.Headers = http.Header{"Cache-Control": {"no-store"}}
	return err
}

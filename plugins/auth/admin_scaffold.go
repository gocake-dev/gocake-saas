package auth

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

// AdminUsersController wraps *scaffold.Scaffold[User] with an explicit field
// allowlist (read-only metadata + name-only edits) and super-admin defense in depth.
type AdminUsersController struct {
	controller.BaseController
	*scaffold.Scaffold[User]
	authorize func(ctx context.Context) error
}

// BeforeFilter enforces super-admin authorization and disallowed scaffold actions
// before any record query executes.
func (c *AdminUsersController) BeforeFilter(ctx context.Context) error {
	if err := c.enforceAuthorize(ctx, c); err != nil {
		return err
	}
	if p, ok := routing.RequestParams(c.Request()); ok && p != nil {
		return adminUserActionError(p.Action)
	}
	return nil
}

// BeforeRender propagates csrfToken and cspNonce for scaffold HTML templates.
func (c *AdminUsersController) BeforeRender(_ context.Context, _ *event.Event) error {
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

func (c *AdminUsersController) enforceAuthorize(ctx context.Context, ctrl controller.Controller) error {
	if c.authorize == nil {
		return cakehttp.NewForbiddenError("Super-admin authorization callback is required.")
	}
	if _, ok := CurrentUserID(ctx); !ok {
		if rc, ok := ctrl.(interface {
			Request() *cakehttp.ServerRequest
		}); ok {
			if uid, found := CurrentUserIDFromRequest(rc.Request()); found {
				ctx = WithUserID(ctx, uid)
			}
		}
	}
	return c.authorize(ctx)
}

// NewAdminUsersController constructs a declarative *scaffold.Scaffold[User]
// admin controller protected by authorize (never exposing password_hash or
// allowing web form modification of is_super_admin/password_hash/email_verified_at).
func (p *Plugin) NewAdminUsersController(authorize func(ctx context.Context) error) controller.Controller {
	s := scaffold.New(p.usersTable)
	s.Writes = scaffold.AllowEdit
	s.IndexFields = []string{"id", "email", "name", "email_verified_at", "is_super_admin", "created_at"}
	s.ViewFields = []string{"id", "email", "name", "email_verified_at", "is_super_admin", "created_at", "updated_at"}
	s.EditFields = []string{"name"}
	s.FormFields = []string{"name"}
	s.ExcludeFields = []string{"password_hash"}

	ctrl := &AdminUsersController{
		Scaffold:  s,
		authorize: authorize,
	}
	s.Authorize = func(ctx context.Context, c controller.Controller, action string, _ *User) error {
		if err := ctrl.enforceAuthorize(ctx, c); err != nil {
			return err
		}
		return adminUserActionError(action)
	}
	s.BeforeMarshal = func(_ context.Context, _ controller.Controller, _ string, data map[string]any) error {
		for _, blocked := range []string{"id", "email", "password_hash", "is_super_admin", "email_verified_at"} {
			delete(data, blocked)
		}
		if name, ok := data["name"].(string); ok {
			data["name"] = strings.TrimSpace(name)
		}
		return nil
	}
	return ctrl
}

func adminUserActionError(action string) error {
	var msg string
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "add":
		msg = "Creating users through the admin scaffold is disabled."
	case "delete":
		msg = "deleting users via admin scaffold is disabled"
	default:
		return nil
	}
	err := cakehttp.NewForbiddenError(msg)
	err.Headers = http.Header{"Cache-Control": {"no-store"}}
	return err
}

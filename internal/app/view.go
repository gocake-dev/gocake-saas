package app

import (
	"context"
	"fmt"
	"html/template"
	"strings"
	"sync"

	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/event"
	"github.com/gocake-dev/gocake/view"

	"github.com/gocake-dev/gocake-saas/plugins/admin"
	"github.com/gocake-dev/gocake-saas/plugins/auth"
	"github.com/gocake-dev/gocake-saas/plugins/tenancy"
)

const saasTemplateSetName = "saas"

var registerSaasSetOnce sync.Once

func registerSaasTemplateSet() {
	registerSaasSetOnce.Do(func() {
		view.RegisterTemplateSet(saasTemplateSetName, view.TemplateSet{
			// Empty confirmJs prevents inline onclick handlers under strict CSP.
			Form: map[string]string{"confirmJs": ""},
			Html: map[string]string{"confirmJs": ""},
		})
	})
}

// appHTMLView populates layout-level request variables (csrfToken, cspNonce,
// activeWorkspaceSlug, and content) on every rendered HTML view without touching
// JSON/XML views.
type appHTMLView struct{}

var (
	_ view.Class           = appHTMLView{}
	_ view.ViewInitializer = appHTMLView{}
)

func (appHTMLView) ContentType() string { return "" }

func (appHTMLView) Initialize(v *view.View) {
	if req := v.Request(); req != nil {
		if tok, ok := req.Attribute(cakehttp.CsrfAttribute); ok {
			v.Set("csrfToken", tok)
		}
		if nonce, ok := req.Attribute("cspScriptNonce"); ok {
			v.Set("cspNonce", nonce)
		}
		if ws, _, ok := tenancy.CurrentFromRequest(req); ok && ws != nil {
			v.Set("activeWorkspaceSlug", ws.Slug)
			v.Set("activeWorkspaceName", ws.Name)
		}
	}
	v.EventManager().On("View.beforeLayout", event.Func(func(_ context.Context, _ *event.Event) error {
		v.Set("content", template.HTML(v.Fetch("content"))) //nolint:gosec // ViewBlock "content" holds already-escaped html/template output
		return nil
	}))
}

func (appHTMLView) Render(ctx context.Context, v *view.View) (string, error) {
	return v.RenderTemplate(ctx)
}

// navHelper provides request-scoped layout metadata (CSRF, CSP nonce, workspace
// context, super-admin link visibility, and impersonation banner state) across
// both appHTMLView and framework view.HTMLView scaffold pages.
type navHelper struct {
	app  *Application
	view *view.View
}

func (a *Application) newNavHelper(v *view.View) *navHelper {
	return &navHelper{app: a, view: v}
}

func (h *navHelper) CSRFToken() string {
	if h.view != nil {
		if req := h.view.Request(); req != nil {
			if tok, ok := req.Attribute(cakehttp.CsrfAttribute); ok && tok != nil {
				return fmt.Sprint(tok)
			}
		}
		if tok := h.view.Get(cakehttp.CsrfAttribute); tok != nil {
			return fmt.Sprint(tok)
		}
	}
	return ""
}

func (h *navHelper) CSPNonce() string {
	if h.view != nil {
		if req := h.view.Request(); req != nil {
			if nonce, ok := req.Attribute("cspScriptNonce"); ok && nonce != nil {
				return fmt.Sprint(nonce)
			}
		}
		if nonce := h.view.Get("cspNonce"); nonce != nil {
			return fmt.Sprint(nonce)
		}
	}
	return ""
}

func (h *navHelper) ActiveWorkspaceSlug() string {
	if h.view == nil {
		return ""
	}
	if req := h.view.Request(); req != nil {
		if ws, _, ok := tenancy.CurrentFromRequest(req); ok && ws != nil {
			return ws.Slug
		}
	}
	if s := h.view.Get("activeWorkspaceSlug"); s != nil {
		return fmt.Sprint(s)
	}
	return ""
}

func (h *navHelper) IsImpersonating() bool {
	if h.view == nil || h.app == nil {
		return false
	}
	req := h.view.Request()
	if req == nil {
		return false
	}
	impID, ok := h.app.adminImpersonatorID(req)
	if !ok {
		return false
	}
	if h.app.authPlugin == nil {
		return true
	}
	isSuper, err := h.app.authPlugin.IsSuperAdmin(req.Context(), impID)
	return err == nil && isSuper
}

func (h *navHelper) IsSuperAdmin() bool {
	if h.view == nil || h.app == nil || h.app.authPlugin == nil {
		return false
	}
	req := h.view.Request()
	if req == nil {
		return false
	}
	if h.IsImpersonating() {
		return false
	}
	uid, ok := auth.CurrentUserIDFromRequest(req)
	if !ok {
		return false
	}
	isSuper, err := h.app.authPlugin.IsSuperAdmin(req.Context(), uid)
	return err == nil && isSuper
}

func (h *navHelper) IsAdminRoute() bool {
	if h.view == nil {
		return false
	}
	req := h.view.Request()
	if req == nil {
		return false
	}
	p := strings.ToLower(strings.TrimSpace(req.Path()))
	return p == "/admin" || strings.HasPrefix(p, "/admin/")
}

func (h *navHelper) AdminResources() []admin.Resource {
	if h.app == nil || h.app.adminPlugin == nil {
		return nil
	}
	return h.app.adminPlugin.Resources()
}

package app

import (
	"context"
	"html/template"

	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/event"
	"github.com/gocake-dev/gocake/view"

	"github.com/gocake-dev/gocake-saas/plugins/tenancy"
)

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

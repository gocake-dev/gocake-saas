package activity

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/gocake-dev/gocake/authentication"
	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/event"
	"github.com/gocake-dev/gocake/realtime"
	"github.com/gocake-dev/gocake/routing"
)

// EventRow is the view-friendly representation of an ActivityEvent row.
type EventRow struct {
	ID           int64
	ActorID      string
	Verb         string
	Object       string
	MetaSummary  string
	CreatedLabel string
}

// ActivityController serves the workspace audit log HTML view and hardened SSE stream.
type ActivityController struct {
	controller.BaseController
	plugin *Plugin
}

// BeforeRender propagates csrfToken and cspNonce to templates even outside
// internal/app's custom view class.
func (c *ActivityController) BeforeRender(_ context.Context, _ *event.Event) error {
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
	return nil
}

// Index handles GET /w/{slug}/activity, rendering recent workspace events and
// the CSP-strict live SSE feed container.
func (c *ActivityController) Index(ctx context.Context) error {
	if err := c.Request().AllowMethod(http.MethodGet); err != nil {
		return err
	}
	userID, wsID, slug, role, err := c.requireWorkspaceMember(ctx, false)
	if err != nil {
		return err
	}
	_ = userID

	events, err := c.plugin.store.ListRecent(ctx, wsID, c.plugin.listLimit())
	if err != nil {
		return err
	}
	rows := make([]EventRow, 0, len(events))
	for _, ev := range events {
		rows = append(rows, toEventRow(ev))
	}

	c.Response().Header().Set("Cache-Control", "no-store")
	c.Set("workspaceID", wsID)
	c.Set("workspaceSlug", slug)
	c.Set("workspaceRole", role)
	c.Set("events", rows)
	c.Set("streamURL", "/w/"+slug+"/activity/stream")
	c.Set("workspaceURL", "/w/"+slug)
	c.Set("membersURL", "/w/"+slug+"/members")
	return nil
}

// Stream handles GET /w/{slug}/activity/stream with server-derived workspace topics,
// defense-in-depth membership verification, workspace-scoped Last-Event-ID replay,
// Cache-Control: no-cache, no-store, and a bounded StreamMaxLifetime.
func (c *ActivityController) Stream(ctx context.Context) error {
	if err := c.Request().AllowMethod(http.MethodGet); err != nil {
		return err
	}
	_, wsID, _, _, err := c.requireWorkspaceMember(ctx, true)
	if err != nil {
		return err
	}

	hub := c.plugin.resolveHub()
	if hub == nil {
		return cakehttp.NewHTTPError(http.StatusServiceUnavailable, "Realtime activity stream is unavailable.")
	}

	topic := WorkspaceTopic(wsID)
	sseOpts := realtime.SSEOptions{
		Heartbeat: c.plugin.cfg.StreamHeartbeat,
		Replay: func(replayCtx context.Context, lastEventID string) ([]realtime.Event, error) {
			return c.plugin.replayEvents(replayCtx, wsID, lastEventID)
		},
	}

	c.DisableAutoRender()
	if err := hub.ServeSSE(c.Request(), c.Response(), topic, sseOpts); err != nil {
		return err
	}
	c.Response().Header().Set("Cache-Control", "no-cache, no-store")

	if maxLifetime := c.plugin.streamMaxLifetime(); maxLifetime > 0 {
		if orig := c.Response().StreamHandler(); orig != nil {
			c.Response().SetStreamHandler(func(streamCtx context.Context, w http.ResponseWriter) error {
				cappedCtx, cancel := context.WithTimeout(streamCtx, maxLifetime)
				defer cancel()
				return orig(cappedCtx, w)
			})
		}
	}
	return nil
}

func (c *ActivityController) requireWorkspaceMember(ctx context.Context, requireChecker bool) (userID, wsID, slug, role string, err error) {
	req := c.Request()
	uid, ok := c.plugin.currentUserID(ctx, req)
	if !ok {
		return "", "", "", "", authentication.ErrUnauthenticated
	}
	wsID, slug, role, ok = c.plugin.currentTenant(ctx, req)
	trimmedWS := strings.TrimSpace(wsID)
	if !ok || trimmedWS == "" || trimmedWS == SystemWorkspaceID {
		return "", "", "", "", notFoundError()
	}
	if slug == "" {
		if params, hasParams := routing.RequestParams(req); hasParams && params != nil {
			slug = SanitizeField(params.Named["slug"])
		}
	}
	if c.plugin.cfg.IsMember == nil {
		if requireChecker {
			return "", "", "", "", ErrMissingMemberCheck
		}
	} else {
		isMem, memErr := c.plugin.cfg.IsMember(ctx, wsID, uid)
		if memErr != nil {
			return "", "", "", "", memErr
		}
		if !isMem {
			return "", "", "", "", notFoundError()
		}
	}
	return uid, wsID, slug, role, nil
}

func toEventRow(ev ActivityEvent) EventRow {
	actor := SanitizeField(ev.ActorID)
	if actor == "" {
		actor = "system"
	}
	return EventRow{
		ID:           ev.ID,
		ActorID:      actor,
		Verb:         SanitizeField(ev.Verb),
		Object:       SanitizeField(ev.Object),
		MetaSummary:  FormatMetaSummary(ev.MetaJSON),
		CreatedLabel: ev.CreatedAt.UTC().Format("2006-01-02 15:04:05") + " UTC",
	}
}

func notFoundError() error {
	return cakehttp.NewNotFoundError("Workspace not found.")
}

func parseLastEventID(raw string) (int64, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, false
	}
	id, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || id < 0 {
		return 0, false
	}
	return id, true
}

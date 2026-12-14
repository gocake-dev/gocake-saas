package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/event"
)

// JobViewRow formats a JobRow for HTML template rendering.
type JobViewRow struct {
	ID           int64
	Queue        string
	Kind         string
	State        string
	AttemptsText string
	LastError    string
	CreatedLabel string
	RunAtLabel   string
	CanRetry     bool
}

// AdminController handles the super-admin overview dashboard, gocake_jobs queue
// inspector & retry endpoint, and audited impersonation flows.
type AdminController struct {
	controller.BaseController
	plugin *Plugin
}

// BeforeRender propagates csrfToken and cspNonce to Admin templates even when
// mounted outside internal/app's custom view helpers.
func (c *AdminController) BeforeRender(_ context.Context, _ *event.Event) error {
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

// Index handles GET /admin, showing mounted scaffold resources, live
// gocake_jobs summary counts, and the user impersonation form.
func (c *AdminController) Index(ctx context.Context) error {
	if err := c.Request().AllowMethod(http.MethodGet); err != nil {
		return err
	}
	if _, err := c.requireSuperAdmin(ctx); err != nil {
		return err
	}
	summary, err := c.plugin.JobSummary(ctx)
	if err != nil {
		return err
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	c.Set("resources", c.plugin.Resources())
	c.Set("jobSummary", summary)
	return nil
}

// Jobs handles GET /admin/jobs, listing recent/failed/dead background jobs with
// optional state filtering and HTMX partial refresh support.
func (c *AdminController) Jobs(ctx context.Context) error {
	if err := c.Request().AllowMethod(http.MethodGet); err != nil {
		return err
	}
	if _, err := c.requireSuperAdmin(ctx); err != nil {
		return err
	}
	stateFilter := NormalizeJobStateFilter(c.Request().Query().Get("state"))
	summary, err := c.plugin.JobSummary(ctx)
	if err != nil {
		return err
	}
	jobs, err := c.plugin.ListJobs(ctx, stateFilter, defaultJobsListLimit)
	if err != nil {
		return err
	}
	viewRows := make([]JobViewRow, 0, len(jobs))
	for _, j := range jobs {
		viewRows = append(viewRows, JobViewRow{
			ID:           j.ID,
			Queue:        j.Queue,
			Kind:         j.Kind,
			State:        j.State,
			AttemptsText: strconv.Itoa(j.Attempt) + " / " + strconv.Itoa(j.MaxAttempts),
			LastError:    j.LastError,
			CreatedLabel: formatTimestamp(j.Created),
			RunAtLabel:   formatTimestamp(j.RunAt),
			CanRetry:     j.CanRetry,
		})
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	c.Set("resources", c.plugin.Resources())
	c.Set("jobSummary", summary)
	c.Set("jobs", viewRows)
	c.Set("stateFilter", stateFilter)
	return nil
}

// RetryJob handles POST /admin/jobs/{id}/retry, resetting a dead or retryable
// job back to pending and recording an audit event.
func (c *AdminController) RetryJob(ctx context.Context, idParam string) error {
	if err := c.Request().AllowMethod(http.MethodPost); err != nil {
		return err
	}
	actorID, err := c.requireSuperAdmin(ctx)
	if err != nil {
		return err
	}
	id, parseErr := strconv.ParseInt(strings.TrimSpace(idParam), 10, 64)
	if parseErr != nil || id <= 0 {
		return notFoundError("Job not found.", ErrJobNotFound)
	}
	if err := c.plugin.RetryJob(ctx, actorID, id); err != nil {
		switch {
		case errors.Is(err, ErrJobNotFound):
			return notFoundError("Job not found.", ErrJobNotFound)
		case errors.Is(err, ErrJobNotRetryable):
			return conflictError("Only dead or retryable jobs can be retried.", ErrJobNotRetryable)
		case errors.Is(err, ErrJobConflict):
			return conflictError("Cannot retry job: an active job with the same unique_key already exists.", ErrJobConflict)
		default:
			return err
		}
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	c.Flash().Success("Job #" + strconv.FormatInt(id, 10) + " requeued as pending.")
	return c.Redirect("/admin/jobs")
}

// Impersonate handles POST /admin/impersonate, switching a super-admin's
// session into a regular user's identity while recording an audit event and
// refusing self-impersonation or impersonation of any super-admin.
func (c *AdminController) Impersonate(ctx context.Context) error {
	if err := c.Request().AllowMethod(http.MethodPost); err != nil {
		return err
	}
	actorID, err := c.requireSuperAdmin(ctx)
	if err != nil {
		return err
	}
	if _, already := c.plugin.impersonatorID(c.Request()); already {
		return forbiddenError("Stop impersonating before starting another impersonation session.", ErrAlreadyImpersonating)
	}

	targetUserID := strings.TrimSpace(mapString(c.Request().ParsedBody(), "user_id"))
	if targetUserID == "" {
		err := cakehttp.NewHTTPError(http.StatusUnprocessableEntity, "Target user_id is required.")
		err.Headers = http.Header{"Cache-Control": {"no-store"}}
		return err
	}
	if targetUserID == actorID {
		return forbiddenError("You cannot impersonate your own account.", ErrSelfImpersonation)
	}
	if c.plugin.cfg.IsSuperAdmin == nil || c.plugin.cfg.Impersonate == nil {
		return cakehttp.NewHTTPError(http.StatusServiceUnavailable, "Impersonation is not configured.")
	}

	targetIsSuper, err := c.plugin.cfg.IsSuperAdmin(ctx, targetUserID)
	if err != nil {
		if errors.Is(err, ErrUserNotFound) {
			return notFoundError("Target user not found.", ErrUserNotFound)
		}
		return err
	}
	if targetIsSuper {
		return forbiddenError("Cannot impersonate a super-admin.", ErrCannotImpersonateSuperAdmin)
	}

	if err := c.plugin.cfg.Impersonate(c.Request(), targetUserID); err != nil {
		if errors.Is(err, ErrUserNotFound) {
			return notFoundError("Target user not found.", ErrUserNotFound)
		}
		if errors.Is(err, ErrForbidden) || errors.Is(err, ErrCannotImpersonateSuperAdmin) || errors.Is(err, ErrSelfImpersonation) || errors.Is(err, ErrAlreadyImpersonating) {
			return forbiddenError(err.Error(), err)
		}
		return err
	}

	c.plugin.emitAudit(WithUserID(ctx, actorID), actorID, "admin.impersonate_started", "user:"+targetUserID, map[string]any{
		"impersonator_id": actorID,
		"target_user_id":  targetUserID,
	})
	c.Response().Header().Set("Cache-Control", "no-store")
	c.Flash().Info("Impersonating user " + targetUserID + ".")
	return c.Redirect("/dashboard")
}

// StopImpersonating handles POST /admin/stop-impersonating, verifying that the
// recorded impersonator still holds super-admin privileges before restoring
// their session identity and rotating the session ID.
func (c *AdminController) StopImpersonating(ctx context.Context) error {
	if err := c.Request().AllowMethod(http.MethodPost); err != nil {
		return err
	}
	impersonatedID, _ := c.plugin.currentUserID(ctx, c.Request())
	impersonatorID, impersonating := c.plugin.impersonatorID(c.Request())
	if !impersonating {
		if _, err := c.requireSuperAdmin(ctx); err != nil {
			return err
		}
		err := cakehttp.NewHTTPError(http.StatusBadRequest, "Session is not currently impersonating.")
		err.Headers = http.Header{"Cache-Control": {"no-store"}}
		return fmt.Errorf("%w: %w", err, ErrNotImpersonating)
	}

	isSuper, err := c.plugin.checkSuperAdmin(ctx, impersonatorID)
	if err != nil || !isSuper {
		return forbiddenError("Super-admin privileges are required.", ErrForbidden)
	}
	if c.plugin.cfg.StopImpersonating == nil {
		return cakehttp.NewHTTPError(http.StatusServiceUnavailable, "Impersonation is not configured.")
	}
	if err := c.plugin.cfg.StopImpersonating(c.Request()); err != nil {
		return err
	}

	c.plugin.emitAudit(WithUserID(ctx, impersonatorID), impersonatorID, "admin.impersonate_stopped", "user:"+impersonatedID, map[string]any{
		"impersonator_id": impersonatorID,
		"target_user_id":  impersonatedID,
	})
	c.Response().Header().Set("Cache-Control", "no-store")
	c.Flash().Success("Returned to your super-admin session.")
	return c.Redirect("/admin")
}

func (c *AdminController) requireSuperAdmin(ctx context.Context) (string, error) {
	uid, ok := c.plugin.currentUserID(ctx, c.Request())
	if !ok {
		return "", unauthenticatedError()
	}
	if _, impersonating := c.plugin.impersonatorID(c.Request()); impersonating {
		return "", forbiddenError("Stop impersonating before accessing admin.", ErrForbidden)
	}
	isSuper, err := c.plugin.checkSuperAdmin(ctx, uid)
	if err != nil || !isSuper {
		return "", forbiddenError("Super-admin privileges are required.", ErrForbidden)
	}
	return uid, nil
}

func formatTimestamp(ts time.Time) string {
	if ts.IsZero() {
		return "-"
	}
	return ts.UTC().Format("2006-01-02 15:04:05 UTC")
}

func mapString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

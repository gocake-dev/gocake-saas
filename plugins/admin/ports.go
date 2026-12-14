// Package admin implements an extractable super-admin dashboard, resource
// scaffold shell, background job queue inspector, CLI super-admin provisioning
// commands, and audited impersonation with zero imports of internal/ or
// sibling plugins.
package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gocake-dev/gocake/authentication"
	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/controller"
)

const (
	// PluginName is the canonical GoCake plugin name for plugins/admin.
	PluginName = "Admin"

	// DefaultJobsTable is the default GoCake background jobs table inspected by
	// the admin queue dashboard.
	DefaultJobsTable = "gocake_jobs"
)

var (
	// ErrForbidden is returned when a non-super-admin or disallowed caller
	// attempts an admin action.
	ErrForbidden = errors.New("admin: super-admin privileges required")
	// ErrUnauthenticated is returned when an unauthenticated caller attempts an
	// admin action directly without middleware redirect handling.
	ErrUnauthenticated = errors.New("admin: authentication required")
	// ErrUserNotFound is returned when a targeted user does not exist.
	ErrUserNotFound = errors.New("admin: user not found")
	// ErrSelfImpersonation is returned when a super-admin attempts to impersonate
	// their own account.
	ErrSelfImpersonation = errors.New("admin: cannot impersonate yourself")
	// ErrCannotImpersonateSuperAdmin is returned when a super-admin attempts to
	// impersonate another super-admin.
	ErrCannotImpersonateSuperAdmin = errors.New("admin: cannot impersonate a super-admin")
	// ErrAlreadyImpersonating is returned when attempting nested impersonation.
	ErrAlreadyImpersonating = errors.New("admin: already impersonating another user")
	// ErrNotImpersonating is returned when stopping impersonation on a normal session.
	ErrNotImpersonating = errors.New("admin: session is not impersonating")
	// ErrJobNotFound is returned when no matching background job exists.
	ErrJobNotFound = errors.New("admin: job not found")
	// ErrJobNotRetryable is returned when attempting to retry a job that is not
	// dead or retryable.
	ErrJobNotRetryable = errors.New("admin: only dead or retryable jobs can be retried")
	// ErrJobConflict is returned when retrying a dead job conflicts with an
	// already-active job holding the same unique_key.
	ErrJobConflict = errors.New("admin: an active job with the same unique_key already exists")
	// ErrInvalidSlug is returned when mounting a resource with an invalid slug.
	ErrInvalidSlug = errors.New("admin: invalid resource slug")
)

// AuditFunc records security-relevant admin events. When nil, auditing is a no-op.
type AuditFunc = func(ctx context.Context, wsID, actorID, verb, object string, meta map[string]any) error

// Resource describes an admin scaffold resource mounted via (*Plugin).Mount.
type Resource struct {
	Slug           string
	Label          string
	ControllerName string
	BaseURL        string
}

type mountedResource struct {
	resource        Resource
	controllerTitle string
	factory         func() controller.Controller
}

// JobSummary holds aggregated counts from the gocake_jobs queue table.
type JobSummary struct {
	Pending   int
	Running   int
	Retryable int
	Completed int
	Dead      int
	Total     int
}

// JobRow represents a single background job row displayed in the admin inspector.
type JobRow struct {
	ID          int64
	Queue       string
	Kind        string
	State       string
	Attempt     int
	MaxAttempts int
	LastError   string
	RunAt       time.Time
	Created     time.Time
	CanRetry    bool
}

// Config configures the admin Plugin constructed by New.
type Config struct {
	ConnectionName           string
	JobsTable                string
	CurrentUserID            func(ctx context.Context) (string, bool)
	CurrentUserIDFromRequest func(req *cakehttp.ServerRequest) (string, bool)
	IsSuperAdmin             func(ctx context.Context, userID string) (bool, error)
	SetSuperAdminByEmail     func(ctx context.Context, email string, grant bool) error
	Impersonate              func(req *cakehttp.ServerRequest, targetUserID string) error
	StopImpersonating        func(req *cakehttp.ServerRequest) error
	ImpersonatorID           func(req *cakehttp.ServerRequest) (string, bool)
	DestroySession           func(req *cakehttp.ServerRequest) error
	Audit                    AuditFunc
	Logger                   *slog.Logger
	Now                      func() time.Time
}

type adminUserContextKey struct{}

type impersonatorContextKey struct{}

const impersonatorRequestAttr = "admin.impersonator_id"

// WithUserID stores userID in ctx so downstream admin checks (including
// scaffold Authorize callbacks) can resolve the acting user.
func WithUserID(ctx context.Context, userID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, adminUserContextKey{}, strings.TrimSpace(userID))
}

// WithImpersonatorID stores the real super-admin impersonator's user ID in ctx
// while servicing an impersonated session request.
func WithImpersonatorID(ctx context.Context, impersonatorID string) context.Context {
	trimmed := strings.TrimSpace(impersonatorID)
	if trimmed == "" {
		return ctx
	}
	return context.WithValue(ctx, impersonatorContextKey{}, trimmed)
}

// ImpersonatorIDFromContext retrieves the real super-admin impersonator's user
// ID from ctx when the request is executing under active admin impersonation.
func ImpersonatorIDFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	return normalizeUserID(ctx.Value(impersonatorContextKey{}))
}

// WithImpersonatorRequest attaches impersonatorID onto req as a request attribute.
func WithImpersonatorRequest(req *cakehttp.ServerRequest, impersonatorID string) *cakehttp.ServerRequest {
	if req == nil {
		return nil
	}
	trimmed := strings.TrimSpace(impersonatorID)
	if trimmed == "" {
		return req.WithoutAttribute(impersonatorRequestAttr)
	}
	return req.WithAttribute(impersonatorRequestAttr, trimmed)
}

// ImpersonatorIDFromRequest reads the active impersonator user ID from req
// attributes attached by PrefixMiddleware or WithImpersonatorRequest.
func ImpersonatorIDFromRequest(req *cakehttp.ServerRequest) (string, bool) {
	if req == nil {
		return "", false
	}
	if raw, ok := req.Attribute(impersonatorRequestAttr); ok {
		if id, valid := normalizeUserID(raw); valid {
			return id, true
		}
	}
	return "", false
}

func userIDFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	return normalizeUserID(ctx.Value(adminUserContextKey{}))
}

func normalizeUserID(raw any) (string, bool) {
	if raw == nil {
		return "", false
	}
	var s string
	switch v := raw.(type) {
	case string:
		s = strings.TrimSpace(v)
	default:
		s = strings.TrimSpace(fmt.Sprint(v))
	}
	if s == "" || s == "<nil>" {
		return "", false
	}
	return s, true
}

func unauthenticatedError() error {
	return fmt.Errorf("%w: %w", authentication.ErrUnauthenticated, ErrUnauthenticated)
}

func forbiddenError(message string, sentinel error) error {
	err := cakehttp.NewForbiddenError(message)
	err.Headers = http.Header{"Cache-Control": {"no-store"}}
	if sentinel == nil {
		return err
	}
	return fmt.Errorf("%w: %w", err, sentinel)
}

func notFoundError(message string, sentinel error) error {
	err := cakehttp.NewNotFoundError(message)
	err.Headers = http.Header{"Cache-Control": {"no-store"}}
	if sentinel == nil {
		return err
	}
	return fmt.Errorf("%w: %w", err, sentinel)
}

func conflictError(message string, sentinel error) error {
	err := cakehttp.NewHTTPError(http.StatusConflict, message)
	err.Headers = http.Header{"Cache-Control": {"no-store"}}
	if sentinel == nil {
		return err
	}
	return fmt.Errorf("%w: %w", err, sentinel)
}

func wrapNoStoreError(err error) error {
	if err == nil {
		return nil
	}
	if existing, ok := errors.AsType[*cakehttp.HTTPError](err); ok && existing != nil {
		if existing.Headers == nil {
			existing.Headers = http.Header{}
		}
		existing.Headers.Set("Cache-Control", "no-store")
		return err
	}
	status := cakehttp.ErrorStatus(err)
	if status >= 400 && status < 600 {
		httpErr := cakehttp.NewHTTPError(status, err.Error())
		httpErr.Headers = http.Header{"Cache-Control": {"no-store"}}
		return fmt.Errorf("%w: %w", httpErr, err)
	}
	return err
}

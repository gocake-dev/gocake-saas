// Package auth implements core password authentication, email verification,
// password reset flows, and user-bound database sessions as an extractable
// GoCake plugin with zero dependencies on internal/ or sibling plugins.
package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/gocake-dev/gocake/authentication"
	"github.com/gocake-dev/gocake/cakehttp"
)

var (
	// ErrUserNotFound is returned when a user lookup finds no matching record.
	ErrUserNotFound = errors.New("auth: user not found")

	// ErrEmailNotVerified is returned when an operation requires a verified email
	// address and the target user has not verified their email.
	ErrEmailNotVerified = errors.New("auth: user email is not verified")
)

// AuditFunc records security-relevant authentication events. When nil,
// auditing is a no-op.
type AuditFunc = func(ctx context.Context, wsID, actorID, verb, object string, meta map[string]any) error

// UserLookup exposes narrow read-only user identity queries for internal/app
// adapters bridging auth to future plugins (tenancy, billing, activity, admin).
type UserLookup interface {
	EmailByID(ctx context.Context, userID string) (string, error)
	IDByVerifiedEmail(ctx context.Context, email string) (string, error)
	IsSuperAdmin(ctx context.Context, userID string) (bool, error)
}

type userIDContextKey struct{}

// WithUserID returns a child context carrying userID (trimmed; empty clears it).
func WithUserID(ctx context.Context, userID string) context.Context {
	return context.WithValue(ctx, userIDContextKey{}, strings.TrimSpace(userID))
}

// CurrentUserID returns the authenticated user ID stored in ctx.
func CurrentUserID(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	return normalizeUserID(ctx.Value(userIDContextKey{}))
}

// CurrentUserIDFromRequest extracts the authenticated user ID from req's
// authentication identity attribute or fallback request context.
func CurrentUserIDFromRequest(req *cakehttp.ServerRequest) (string, bool) {
	if req == nil {
		return "", false
	}
	if attr, ok := req.Attribute("identity"); ok && attr != nil {
		switch v := attr.(type) {
		case authentication.Identity:
			if id, ok := normalizeUserID(v.Identifier()); ok {
				return id, true
			}
		case *User:
			if v != nil {
				if id, ok := normalizeUserID(v.ID); ok {
					return id, true
				}
			}
		case User:
			if id, ok := normalizeUserID(v.ID); ok {
				return id, true
			}
		}
	}
	if reqCtx := req.Context(); reqCtx != nil {
		return normalizeUserID(reqCtx.Value(userIDContextKey{}))
	}
	return "", false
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

// NormalizeEmail returns email trimmed and lowercased for canonical lookup and storage.
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

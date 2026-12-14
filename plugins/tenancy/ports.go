// Package tenancy implements multi-tenant workspaces, role-based access control,
// tenant resolution middleware, tenant-scoped scaffolds, and async workspace
// invitations as an extractable GoCake plugin with zero dependencies on
// internal/ or sibling plugins.
package tenancy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/gocake-dev/gocake/authentication"
	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/jobs"
	"github.com/gocake-dev/gocake/mailer"
)

const (
	// PluginName is the canonical GoCake plugin name for plugins/tenancy.
	PluginName = "Tenancy"

	// RoleOwner grants full workspace management permissions.
	RoleOwner = "owner"
	// RoleAdmin grants member invitation and member removal permissions.
	RoleAdmin = "admin"
	// RoleMember grants standard workspace membership permissions.
	RoleMember = "member"

	// UnlimitedSeats disables workspace seat caps when returned by SeatLimitFunc.
	UnlimitedSeats = -1
	// UnlimitedInvites disables MaxPendingInvites or MaxInvitesPerHour when configured.
	UnlimitedInvites = -1
	// DefaultMaxPendingInvites is the default cap on active pending invitations per workspace.
	DefaultMaxPendingInvites = 25
	// DefaultMaxInvitesPerHour is the default sliding-window invite creation cap per workspace and inviter.
	DefaultMaxInvitesPerHour = 20

	workspaceRequestAttr   = "tenancy.workspace"
	membershipRequestAttr  = "tenancy.membership"
	scopedNotFoundSinkAttr = "tenancy.scoped_not_found_sink"
)

var (
	// ErrWorkspaceNotFound is returned when a workspace does not exist or is
	// hidden from a non-member to prevent workspace enumeration.
	ErrWorkspaceNotFound = errors.New("tenancy: workspace not found")
	// ErrSlugTaken is returned when creating a workspace with an existing slug.
	ErrSlugTaken = errors.New("tenancy: workspace slug is already taken")
	// ErrInvalidSlug is returned when a workspace slug violates slug syntax rules.
	ErrInvalidSlug = errors.New("tenancy: slug must be 1-63 lowercase letters, digits, or hyphens")
	// ErrInvalidWorkspaceName is returned when a workspace name is empty or too long.
	ErrInvalidWorkspaceName = errors.New("tenancy: workspace name is required")
	// ErrMembershipNotFound is returned when no membership exists for the user/workspace.
	ErrMembershipNotFound = errors.New("tenancy: membership not found")
	// ErrAlreadyMember is returned when inviting or adding an existing workspace member.
	ErrAlreadyMember = errors.New("tenancy: user is already a member of this workspace")
	// ErrLastOwner is returned when attempting to demote or remove a workspace's sole owner.
	ErrLastOwner = errors.New("tenancy: cannot remove or demote the last owner of a workspace")
	// ErrSeatLimitReached is returned when active members plus pending invites hit the seat cap.
	ErrSeatLimitReached = errors.New("tenancy: workspace seat limit reached")
	// ErrInvalidOrExpiredInvite is returned when an invite token is missing, unknown, expired, or consumed.
	ErrInvalidOrExpiredInvite = errors.New("tenancy: invite link is invalid or has expired")
	// ErrInviteNotFound is returned when a targeted workspace invite does not exist or is no longer pending.
	ErrInviteNotFound = errors.New("tenancy: invite not found")
	// ErrInviteRevoked is returned when an invite has been revoked or its inviter lost invite authority.
	ErrInviteRevoked = errors.New("tenancy: invite has been revoked")
	// ErrInviteAlreadyPending is returned when an active pending invite already exists for (workspace, email).
	ErrInviteAlreadyPending = errors.New("tenancy: an invite is already pending for this email address")
	// ErrPendingInviteLimit is returned when a workspace reaches MaxPendingInvites active pending invitations.
	ErrPendingInviteLimit = errors.New("tenancy: workspace pending invite limit reached")
	// ErrInviteRateLimited is returned when workspace or inviter hourly invite creation exceeds MaxInvitesPerHour.
	ErrInviteRateLimited = errors.New("tenancy: invite rate limit exceeded")
	// ErrInviteEmailMismatch is returned when an invite token belongs to a different email address.
	ErrInviteEmailMismatch = errors.New("tenancy: invite does not match the signed-in email address")
	// ErrEmailNotVerified is returned when an account with an unverified email attempts to accept or send an invite.
	ErrEmailNotVerified = errors.New("tenancy: verify your email address before accepting an invite")
	// ErrForbidden is returned when a member lacks RBAC permission for an action.
	ErrForbidden = errors.New("tenancy: forbidden")
	// ErrMissingTenant is returned by fail-closed tenant helpers when no workspace context is present.
	ErrMissingTenant = errors.New("tenancy: tenant context is required")
	// ErrInvalidRole is returned when an unknown workspace role is specified.
	ErrInvalidRole = errors.New("tenancy: role must be owner, admin, or member")
	// ErrInvalidEmail is returned when an invite recipient email address is invalid.
	ErrInvalidEmail = errors.New("tenancy: enter a valid email address")
	// ErrUnauthenticated is returned when an operation requires a signed-in user.
	ErrUnauthenticated = errors.New("tenancy: authentication required")
	// ErrMissingUserDirectory is returned when a user-bound operation runs without Config.Users.
	ErrMissingUserDirectory = errors.New("tenancy: user directory is not configured")
	// ErrMissingMailer is returned when invite email delivery has no transport or job queue.
	ErrMissingMailer = errors.New("tenancy: mailer transport is not configured")
	// ErrMissingBaseURL is returned when invite link generation is invoked without
	// a configured application BaseURL.
	ErrMissingBaseURL = errors.New("tenancy: BaseURL must be configured")
)

// UserDirectory exposes narrow read-only user identity lookups injected from
// internal/app so plugins/tenancy never imports plugins/auth.
type UserDirectory interface {
	EmailByID(ctx context.Context, userID string) (string, error)
	IDByVerifiedEmail(ctx context.Context, email string) (string, error)
}

// AuditFunc records security-relevant tenancy events. Nil means no-op.
type AuditFunc = func(ctx context.Context, wsID, actorID, verb, object string, meta map[string]any) error

// SeatLimitFunc returns the maximum number of seats (active memberships plus
// pending invites) permitted for wsID. Nil or a negative value (such as
// UnlimitedSeats) means unlimited; values >= 0 enforce a hard cap.
type SeatLimitFunc = func(ctx context.Context, wsID string) (int, error)

// Config configures the tenancy Plugin constructed by New.
type Config struct {
	ConnectionName           string
	CurrentUserID            func(ctx context.Context) (string, bool)
	CurrentUserIDFromRequest func(req *cakehttp.ServerRequest) (string, bool)
	WithUserID               func(ctx context.Context, userID string) context.Context
	Users                    UserDirectory
	Audit                    AuditFunc
	SeatLimit                SeatLimitFunc
	BaseURL                  string
	FromEmail                string
	FromName                 string
	Transport                mailer.Transport
	TransportFunc            func() mailer.Transport
	JobQueue                 *jobs.Queue
	JobQueueFunc             func() *jobs.Queue
	Logger                   *slog.Logger
	InviteTTL                time.Duration
	MaxPendingInvites        int
	MaxInvitesPerHour        int
	Now                      func() time.Time
	UseJobs                  *bool
}

type scopedNotFoundSink struct {
	message string
}

type tenantContext struct {
	workspace  *Workspace
	membership *Membership
}

type tenantContextKey struct{}

// WithTenant returns a child context carrying ws and mem. Passing a nil
// workspace clears any inherited tenant from ctx.
func WithTenant(ctx context.Context, ws *Workspace, mem *Membership) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if ws == nil || strings.TrimSpace(ws.ID) == "" {
		return context.WithValue(ctx, tenantContextKey{}, tenantContext{})
	}
	wsCopy := *ws
	var memCopy *Membership
	if mem != nil {
		m := *mem
		memCopy = &m
	}
	return context.WithValue(ctx, tenantContextKey{}, tenantContext{
		workspace:  &wsCopy,
		membership: memCopy,
	})
}

// Current returns the active workspace ID and membership role from ctx.
func Current(ctx context.Context) (wsID, role string, ok bool) {
	ws, mem, found := CurrentWorkspace(ctx)
	if !found {
		return "", "", false
	}
	if mem != nil {
		role = mem.Role
	}
	return ws.ID, role, true
}

// CurrentWorkspace returns copies of the active *Workspace and *Membership from ctx.
func CurrentWorkspace(ctx context.Context) (*Workspace, *Membership, bool) {
	if ctx == nil {
		return nil, nil, false
	}
	tc, ok := ctx.Value(tenantContextKey{}).(tenantContext)
	if !ok || tc.workspace == nil || strings.TrimSpace(tc.workspace.ID) == "" {
		return nil, nil, false
	}
	ws := *tc.workspace
	var mem *Membership
	if tc.membership != nil {
		m := *tc.membership
		mem = &m
	}
	return &ws, mem, true
}

// WithTenantRequest returns a shallow copy of req carrying ws and mem attributes.
func WithTenantRequest(req *cakehttp.ServerRequest, ws *Workspace, mem *Membership) *cakehttp.ServerRequest {
	if req == nil {
		return nil
	}
	if ws == nil || strings.TrimSpace(ws.ID) == "" {
		return req.WithoutAttribute(workspaceRequestAttr).WithoutAttribute(membershipRequestAttr)
	}
	wsCopy := *ws
	req = req.WithAttribute(workspaceRequestAttr, &wsCopy)
	if mem != nil {
		memCopy := *mem
		req = req.WithAttribute(membershipRequestAttr, &memCopy)
	} else {
		req = req.WithoutAttribute(membershipRequestAttr)
	}
	return req
}

// CurrentFromRequest extracts the active *Workspace and *Membership from req
// attributes or its fallback context.
func CurrentFromRequest(req *cakehttp.ServerRequest) (*Workspace, *Membership, bool) {
	if req == nil {
		return nil, nil, false
	}
	if rawWS, ok := req.Attribute(workspaceRequestAttr); ok && rawWS != nil {
		if ws, ok := rawWS.(*Workspace); ok && ws != nil && strings.TrimSpace(ws.ID) != "" {
			wsCopy := *ws
			var memCopy *Membership
			if rawMem, hasMem := req.Attribute(membershipRequestAttr); hasMem && rawMem != nil {
				if mem, ok := rawMem.(*Membership); ok && mem != nil {
					m := *mem
					memCopy = &m
				}
			}
			return &wsCopy, memCopy, true
		}
	}
	if reqCtx := req.Context(); reqCtx != nil {
		return CurrentWorkspace(reqCtx)
	}
	return nil, nil, false
}

func resolveTenantContext(ctx context.Context, req *cakehttp.ServerRequest) (context.Context, *Workspace, *Membership, bool) {
	if ws, mem, ok := CurrentWorkspace(ctx); ok {
		return ctx, ws, mem, true
	}
	if ws, mem, ok := CurrentFromRequest(req); ok {
		return WithTenant(ctx, ws, mem), ws, mem, true
	}
	return ctx, nil, nil, false
}

func resolveUserIDFromRequest(ctx context.Context, cfg Config, req *cakehttp.ServerRequest) (string, bool) {
	if req == nil {
		return "", false
	}
	if cfg.CurrentUserIDFromRequest != nil {
		if id, ok := normalizeID(cfg.CurrentUserIDFromRequest(req)); ok {
			return id, true
		}
	}
	if ctx != nil && cfg.CurrentUserID != nil {
		if id, ok := normalizeID(cfg.CurrentUserID(ctx)); ok {
			return id, true
		}
	}
	if attr, ok := req.Attribute("identity"); ok && attr != nil {
		if ident, ok := attr.(authentication.Identity); ok {
			if id, ok := normalizeID(fmt.Sprint(ident.Identifier()), true); ok {
				return id, true
			}
		}
	}
	return "", false
}

func normalizeID(id string, ok bool) (string, bool) {
	if !ok {
		return "", false
	}
	trimmed := strings.TrimSpace(id)
	if trimmed == "" || trimmed == "<nil>" {
		return "", false
	}
	return trimmed, true
}

func notFoundError(message string, sentinel error) error {
	if sentinel == nil {
		return cakehttp.NewNotFoundError(message)
	}
	return fmt.Errorf("%w: %w", cakehttp.NewNotFoundError(message), sentinel)
}

func forbiddenError(message string, sentinel error) error {
	if sentinel == nil {
		return cakehttp.NewForbiddenError(message)
	}
	return fmt.Errorf("%w: %w", cakehttp.NewForbiddenError(message), sentinel)
}

func missingTenantError() error {
	return forbiddenError("Workspace context is required.", ErrMissingTenant)
}

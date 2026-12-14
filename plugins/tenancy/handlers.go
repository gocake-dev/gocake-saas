package tenancy

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/gocake-dev/gocake/authentication"
	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/event"
	"github.com/gocake-dev/gocake/routing"
)

// TenancyController serves workspace switching, creation, membership RBAC, and
// two-step invitation acceptance views.
type TenancyController struct {
	controller.BaseController
	plugin *Plugin
}

// BeforeRender ensures csrfToken is available in Tenancy templates even when
// mounted outside internal/app's custom view class.
func (c *TenancyController) BeforeRender(_ context.Context, _ *event.Event) error {
	if req := c.Request(); req != nil && !c.ViewBuilder().HasVar(cakehttp.CsrfAttribute) {
		if tok, ok := req.Attribute(cakehttp.CsrfAttribute); ok && tok != nil {
			c.Set(cakehttp.CsrfAttribute, tok)
		}
	}
	return nil
}

// Workspaces handles GET /workspaces and POST /workspaces.
func (c *TenancyController) Workspaces(ctx context.Context) error {
	userID, ok := c.plugin.currentUserID(ctx, c.Request())
	if !ok {
		return authentication.ErrUnauthenticated
	}
	c.Set("errors", map[string]string{})
	if !c.Request().IsMethod(http.MethodPost) {
		c.Set("name", "")
		c.Set("slug", "")
		return c.loadWorkspacesList(ctx, userID)
	}

	body := c.Request().ParsedBody()
	name := strings.TrimSpace(mapString(body, "name"))
	rawSlug := strings.TrimSpace(mapString(body, "slug"))
	slug := rawSlug
	if slug == "" && name != "" {
		slug = Slugify(name)
	}
	c.Set("name", name)
	c.Set("slug", rawSlug)

	ws, _, err := c.plugin.store.CreateWorkspace(ctx, userID, name, slug)
	if err != nil {
		if fieldErrs := workspaceFormErrors(err); len(fieldErrs) > 0 {
			c.Set("errors", fieldErrs)
			c.Flash().Error("Please fix the errors below.")
			c.Response().SetStatus(http.StatusUnprocessableEntity)
			return c.loadWorkspacesList(ctx, userID)
		}
		return err
	}

	c.plugin.emitAudit(WithTenant(ctx, ws, nil), ws.ID, userID, "tenancy.workspace_created", "workspace:"+ws.ID, map[string]any{"slug": ws.Slug})
	c.Flash().Success("Workspace created.")
	return c.Redirect("/w/" + ws.Slug)
}

// Show handles GET /w/{slug}.
func (c *TenancyController) Show(ctx context.Context) error {
	tenantCtx, ws, mem, userID, err := c.requireTenant(ctx)
	if err != nil {
		return err
	}
	return c.setWorkspaceVars(tenantCtx, ws, mem, userID)
}

// Members handles GET /w/{slug}/members.
func (c *TenancyController) Members(ctx context.Context) error {
	tenantCtx, ws, mem, userID, err := c.requireTenant(ctx)
	if err != nil {
		return err
	}
	return c.populateMembersView(tenantCtx, ws, mem, userID, "", RoleMember)
}

// Invite handles POST /w/{slug}/invites.
func (c *TenancyController) Invite(ctx context.Context) error {
	if err := c.Request().AllowMethod(http.MethodPost); err != nil {
		return err
	}
	tenantCtx, ws, mem, userID, err := c.requireTenant(ctx)
	if err != nil {
		return err
	}

	body := c.Request().ParsedBody()
	email := NormalizeEmail(mapString(body, "email"))
	role := strings.TrimSpace(mapString(body, "role"))
	if role == "" {
		role = RoleMember
	}
	if err := ValidateRole(role); err != nil {
		return c.renderMembersError(tenantCtx, ws, mem, userID, http.StatusUnprocessableEntity, err.Error(), email, role)
	}
	if err := AuthorizeInvite(mem.Role, role); err != nil {
		return err
	}
	if _, verifyErr := c.plugin.store.ensureVerifiedUser(tenantCtx, userID); verifyErr != nil {
		if errors.Is(verifyErr, ErrEmailNotVerified) {
			return forbiddenError("Verify your email address before sending workspace invitations.", ErrEmailNotVerified)
		}
		return verifyErr
	}
	if err := ValidateEmail(email); err != nil {
		return c.renderMembersError(tenantCtx, ws, mem, userID, http.StatusUnprocessableEntity, err.Error(), email, role)
	}

	_, inv, err := c.plugin.createInviteAndDispatch(tenantCtx, c.Request(), ws, userID, email, role)
	if err != nil {
		switch {
		case errors.Is(err, ErrEmailNotVerified):
			return forbiddenError("Verify your email address before sending workspace invitations.", ErrEmailNotVerified)
		case errors.Is(err, ErrForbidden), errors.Is(err, ErrMembershipNotFound):
			return forbiddenError("You do not have permission to invite members with that role.", ErrForbidden)
		case errors.Is(err, ErrAlreadyMember):
			return c.renderMembersError(tenantCtx, ws, mem, userID, http.StatusUnprocessableEntity, "That user is already a member of this workspace.", email, role)
		case errors.Is(err, ErrInviteAlreadyPending):
			return c.renderMembersError(tenantCtx, ws, mem, userID, http.StatusConflict, "An invitation is already pending for that email address.", email, role)
		case errors.Is(err, ErrSeatLimitReached):
			return c.renderMembersError(tenantCtx, ws, mem, userID, http.StatusUnprocessableEntity, "Workspace seat limit reached.", email, role)
		case errors.Is(err, ErrPendingInviteLimit):
			return c.renderMembersError(tenantCtx, ws, mem, userID, http.StatusUnprocessableEntity, "Workspace pending invitation limit reached. Revoke an existing invitation before sending another.", email, role)
		case errors.Is(err, ErrInviteRateLimited):
			return c.renderMembersError(tenantCtx, ws, mem, userID, http.StatusTooManyRequests, "Too many invitations sent recently. Please try again later.", email, role)
		case errors.Is(err, ErrInvalidEmail), errors.Is(err, ErrInvalidRole):
			return c.renderMembersError(tenantCtx, ws, mem, userID, http.StatusUnprocessableEntity, err.Error(), email, role)
		default:
			return err
		}
	}

	c.plugin.emitAudit(tenantCtx, ws.ID, userID, "tenancy.invite_created", "invite:"+inv.ID, map[string]any{"email": inv.Email, "role": inv.Role})
	c.Flash().Success("Invitation sent to " + inv.Email + ".")
	return c.Redirect("/w/" + ws.Slug + "/members")
}

// RevokeInvite handles POST /w/{slug}/invites/{inviteID}/revoke.
func (c *TenancyController) RevokeInvite(ctx context.Context) error {
	if err := c.Request().AllowMethod(http.MethodPost); err != nil {
		return err
	}
	tenantCtx, ws, mem, userID, err := c.requireTenant(ctx)
	if err != nil {
		return err
	}
	if !CanInvite(mem.Role, RoleMember) {
		return forbiddenError("You do not have permission to revoke workspace invitations.", ErrForbidden)
	}

	inviteID := c.routeParam("inviteID")
	if err := c.plugin.store.RevokeInvite(tenantCtx, ws.ID, userID, inviteID); err != nil {
		switch {
		case errors.Is(err, ErrInviteNotFound):
			return notFoundError("Invitation not found.", ErrInviteNotFound)
		case errors.Is(err, ErrForbidden), errors.Is(err, ErrMembershipNotFound):
			return forbiddenError("You do not have permission to revoke this invitation.", ErrForbidden)
		default:
			return err
		}
	}

	c.plugin.emitAudit(tenantCtx, ws.ID, userID, "tenancy.invite_revoked", "invite:"+inviteID, map[string]any{"invite_id": inviteID})
	c.Flash().Success("Invitation revoked.")
	return c.Redirect("/w/" + ws.Slug + "/members")
}

// AcceptInvite handles GET /invites/accept (confirmation form only) and POST /invites/accept.
func (c *TenancyController) AcceptInvite(ctx context.Context) error {
	c.Response().Header().Set("Cache-Control", "no-store")
	token := strings.TrimSpace(c.Request().Query().Get("token"))
	_, signedIn := c.plugin.currentUserID(ctx, c.Request())
	c.Set("signedIn", signedIn)
	c.Set("loginURL", "/auth/login?redirect="+url.QueryEscape("/invites/accept?token="+token))

	if !c.Request().IsMethod(http.MethodPost) {
		c.Set("token", token)
		return nil
	}

	userID, ok := c.plugin.currentUserID(ctx, c.Request())
	if !ok {
		return authentication.ErrUnauthenticated
	}
	if bodyTok := strings.TrimSpace(mapString(c.Request().ParsedBody(), "token")); bodyTok != "" {
		token = bodyTok
	}
	c.Set("token", token)
	if token == "" {
		c.Flash().Error("Invitation token is required.")
		c.Response().SetStatus(http.StatusUnprocessableEntity)
		return nil
	}

	ws, mem, inv, err := c.plugin.store.AcceptInvite(ctx, userID, token)
	if err != nil {
		switch {
		case errors.Is(err, ErrInviteRevoked):
			c.Flash().Error("This invitation has been revoked.")
			c.Response().SetStatus(http.StatusBadRequest)
			return nil
		case errors.Is(err, ErrInvalidOrExpiredInvite):
			c.Flash().Error("Invitation link is invalid or has expired.")
			c.Response().SetStatus(http.StatusBadRequest)
			return nil
		case errors.Is(err, ErrEmailNotVerified):
			return forbiddenError("Verify your account email address before accepting this invitation.", ErrEmailNotVerified)
		case errors.Is(err, ErrInviteEmailMismatch):
			return forbiddenError("This invitation was sent to a different email address.", ErrInviteEmailMismatch)
		case errors.Is(err, ErrSeatLimitReached):
			c.Flash().Error("This workspace has reached its seat limit.")
			c.Response().SetStatus(http.StatusUnprocessableEntity)
			return nil
		case errors.Is(err, ErrAlreadyMember):
			c.Flash().Info("You are already a member of this workspace.")
			c.Response().SetStatus(http.StatusUnprocessableEntity)
			return nil
		default:
			return err
		}
	}

	c.plugin.emitAudit(WithTenant(ctx, ws, mem), ws.ID, userID, "tenancy.invite_accepted", "membership:"+mem.ID, map[string]any{"invite_id": inv.ID, "role": mem.Role})
	c.Flash().Success("Joined workspace " + ws.Name + ".")
	return c.Redirect("/w/" + ws.Slug)
}

// UpdateRole handles POST /w/{slug}/members/{memberID}/role.
func (c *TenancyController) UpdateRole(ctx context.Context) error {
	if err := c.Request().AllowMethod(http.MethodPost); err != nil {
		return err
	}
	tenantCtx, ws, mem, userID, err := c.requireTenant(ctx)
	if err != nil {
		return err
	}

	target, err := c.requireWorkspaceMember(tenantCtx, ws.ID, c.routeParam("memberID"))
	if err != nil {
		return err
	}
	newRole := strings.TrimSpace(mapString(c.Request().ParsedBody(), "role"))
	if err := ValidateRole(newRole); err != nil {
		return c.renderMembersError(tenantCtx, ws, mem, userID, http.StatusUnprocessableEntity, err.Error(), "", RoleMember)
	}
	if err := AuthorizeChangeRole(mem.Role, target.Role, newRole); err != nil {
		return err
	}

	updated, err := c.plugin.store.UpdateMemberRole(tenantCtx, ws.ID, userID, target.UserID, newRole)
	if err != nil {
		if errors.Is(err, ErrForbidden) {
			return forbiddenError("You do not have permission to change workspace member roles.", ErrForbidden)
		}
		if errors.Is(err, ErrLastOwner) {
			return c.renderMembersError(tenantCtx, ws, mem, userID, http.StatusUnprocessableEntity, "Cannot demote the last owner of a workspace.", "", RoleMember)
		}
		if errors.Is(err, ErrMembershipNotFound) {
			return notFoundError("Member not found.", ErrMembershipNotFound)
		}
		return err
	}

	c.plugin.emitAudit(tenantCtx, ws.ID, userID, "tenancy.member_role_updated", "membership:"+updated.ID, map[string]any{"target_user_id": updated.UserID, "role": updated.Role})
	c.Flash().Success("Member role updated.")
	return c.Redirect("/w/" + ws.Slug + "/members")
}

// RemoveMember handles POST /w/{slug}/members/{memberID}/remove.
func (c *TenancyController) RemoveMember(ctx context.Context) error {
	if err := c.Request().AllowMethod(http.MethodPost); err != nil {
		return err
	}
	tenantCtx, ws, mem, userID, err := c.requireTenant(ctx)
	if err != nil {
		return err
	}

	target, err := c.requireWorkspaceMember(tenantCtx, ws.ID, c.routeParam("memberID"))
	if err != nil {
		return err
	}
	if err := AuthorizeRemoveMember(mem.Role, mem.UserID, target); err != nil {
		return err
	}

	if err := c.plugin.store.RemoveMember(tenantCtx, ws.ID, userID, target.UserID); err != nil {
		if errors.Is(err, ErrForbidden) {
			return forbiddenError("You do not have permission to remove this workspace member.", ErrForbidden)
		}
		if errors.Is(err, ErrLastOwner) {
			return c.renderMembersError(tenantCtx, ws, mem, userID, http.StatusUnprocessableEntity, "Cannot remove the last owner of a workspace.", "", RoleMember)
		}
		if errors.Is(err, ErrMembershipNotFound) {
			return notFoundError("Member not found.", ErrMembershipNotFound)
		}
		return err
	}

	c.plugin.emitAudit(tenantCtx, ws.ID, userID, "tenancy.member_removed", "membership:"+target.ID, map[string]any{"target_user_id": target.UserID})
	if target.UserID == mem.UserID {
		c.Flash().Info("You left workspace " + ws.Name + ".")
		return c.Redirect("/workspaces")
	}
	c.Flash().Success("Member removed from workspace.")
	return c.Redirect("/w/" + ws.Slug + "/members")
}

func (c *TenancyController) requireTenant(ctx context.Context) (context.Context, *Workspace, *Membership, string, error) {
	req := c.Request()
	userID, ok := c.plugin.currentUserID(ctx, req)
	if !ok {
		return nil, nil, nil, "", authentication.ErrUnauthenticated
	}
	if ctx == nil {
		if req != nil && req.Context() != nil {
			ctx = req.Context()
		} else {
			ctx = context.Background()
		}
	}
	enriched, ws, mem, hasTenant := resolveTenantContext(ctx, req)
	if !hasTenant || ws == nil || mem == nil {
		return nil, nil, nil, "", notFoundError("Workspace not found.", ErrWorkspaceNotFound)
	}
	return enriched, ws, mem, userID, nil
}

func (c *TenancyController) requireWorkspaceMember(ctx context.Context, wsID, memberID string) (*Membership, error) {
	target, err := c.plugin.store.FindMembershipByIDOrUser(ctx, wsID, memberID)
	if err != nil {
		return nil, err
	}
	if target == nil {
		return nil, notFoundError("Member not found.", ErrMembershipNotFound)
	}
	return target, nil
}

func (c *TenancyController) routeParam(name string) string {
	if params, ok := routing.RequestParams(c.Request()); ok && params != nil {
		return strings.TrimSpace(params.Named[name])
	}
	return ""
}

func (c *TenancyController) loadWorkspacesList(ctx context.Context, userID string) error {
	list, err := c.plugin.store.ListWorkspacesForUser(ctx, userID)
	if err != nil {
		return err
	}
	c.Set("workspaces", list)
	return nil
}

func (c *TenancyController) setWorkspaceVars(ctx context.Context, ws *Workspace, mem *Membership, userID string) error {
	list, err := c.plugin.store.ListWorkspacesForUser(ctx, userID)
	if err != nil {
		return err
	}
	c.Set("workspace", ws)
	c.Set("membership", mem)
	c.Set("workspaces", list)
	c.Set("canManage", CanManageWorkspace(mem.Role))
	c.Set("canInvite", CanInvite(mem.Role, RoleMember))
	c.Set("canChangeRoles", mem.Role == RoleOwner)
	return nil
}

func (c *TenancyController) populateMembersView(ctx context.Context, ws *Workspace, mem *Membership, userID, inviteEmail, inviteRole string) error {
	if err := c.setWorkspaceVars(ctx, ws, mem, userID); err != nil {
		return err
	}
	mems, err := c.plugin.store.ListMemberships(ctx, ws.ID)
	if err != nil {
		return err
	}
	users := c.plugin.userDirectory()
	rows := make([]MemberView, 0, len(mems))
	for _, m := range mems {
		email := m.UserID
		if users != nil {
			if resolved, lookupErr := users.EmailByID(ctx, m.UserID); lookupErr == nil && strings.TrimSpace(resolved) != "" {
				email = resolved
			}
		}
		rows = append(rows, MemberView{Membership: m, Email: email})
	}
	var invites []WorkspaceInvite
	if CanInvite(mem.Role, RoleMember) {
		invites, err = c.plugin.store.ListPendingInvites(ctx, ws.ID)
		if err != nil {
			return err
		}
	}
	assignableRoles := []string{}
	switch mem.Role {
	case RoleOwner:
		assignableRoles = []string{RoleMember, RoleAdmin, RoleOwner}
	case RoleAdmin:
		assignableRoles = []string{RoleMember}
	}
	c.Set("members", rows)
	c.Set("invites", invites)
	c.Set("assignableRoles", assignableRoles)
	c.Set("allRoles", []string{RoleOwner, RoleAdmin, RoleMember})
	c.Set("inviteEmail", inviteEmail)
	c.Set("inviteRole", inviteRole)
	return nil
}

func (c *TenancyController) renderMembersError(ctx context.Context, ws *Workspace, mem *Membership, userID string, status int, msg, inviteEmail, inviteRole string) error {
	c.Flash().Error(msg)
	c.Response().SetStatus(status)
	if err := c.populateMembersView(ctx, ws, mem, userID, inviteEmail, inviteRole); err != nil {
		return err
	}
	return c.Render(ctx, "/Tenancy/members")
}

func workspaceFormErrors(err error) map[string]string {
	errs := map[string]string{}
	switch {
	case errors.Is(err, ErrInvalidWorkspaceName):
		errs["name"] = "Enter a workspace name (1-255 characters)."
	case errors.Is(err, ErrInvalidSlug):
		errs["slug"] = "Slug must use lowercase letters, digits, or hyphens (e.g. acme-corp)."
	case errors.Is(err, ErrSlugTaken):
		errs["slug"] = "That workspace URL slug is already taken."
	}
	return errs
}

func mapString(data map[string]any, key string) string {
	if data == nil {
		return ""
	}
	v, ok := data[key].(string)
	if !ok {
		return ""
	}
	return v
}

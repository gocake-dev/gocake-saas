package tenancy

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/gocake-dev/gocake/authentication"
	"github.com/gocake-dev/gocake/authorization"
	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/database/schema"
	"github.com/gocake-dev/gocake/orm"
	"github.com/gocake-dev/gocake/routing"
	"github.com/gocake-dev/gocake/scaffold"
	"github.com/gocake-dev/gocake/utility"
	"github.com/gocake-dev/gocake/view"
)

// WorkspacePolicy implements GoCake's authorization.Policy for multi-tenant
// workspace RBAC actions across owner, admin, and member roles.
type WorkspacePolicy struct{}

var _ authorization.Policy = WorkspacePolicy{}

// DefaultPolicy is the shared stateless WorkspacePolicy instance.
var DefaultPolicy = WorkspacePolicy{}

// Can evaluates RBAC permissions for action using the active tenant Membership
// in ctx or an explicitly provided *Membership resource.
func (p WorkspacePolicy) Can(ctx context.Context, _ authentication.Identity, action string, resource any, args ...any) (authorization.Result, error) {
	_, actorMem, ok := CurrentWorkspace(ctx)
	if !ok || actorMem == nil {
		if m, isMem := resource.(*Membership); isMem && m != nil && len(args) > 0 {
			if roleArg, isRole := args[0].(string); isRole {
				actorMem = &Membership{WorkspaceID: m.WorkspaceID, Role: roleArg}
			}
		}
	}
	if actorMem == nil || !IsValidRole(actorMem.Role) {
		return authorization.NewResult(false, "workspace membership is required"), nil
	}

	switch action {
	case "workspace.read", "read", "resource.index", "resource.view", "resource.add", "resource.edit", "resource.delete":
		return authorization.NewResult(true), nil
	case "workspace.settings.view":
		if actorMem.Role == RoleOwner || actorMem.Role == RoleAdmin {
			return authorization.NewResult(true), nil
		}
		return authorization.NewResult(false, "only owners and admins can view workspace settings"), nil
	case "workspace.manage", "workspace.settings", "workspace.delete", "billing", "billing.manage":
		if actorMem.Role == RoleOwner {
			return authorization.NewResult(true), nil
		}
		return authorization.NewResult(false, "only workspace owners can perform this action"), nil
	case "invite.create":
		targetRole := RoleMember
		if len(args) > 0 {
			if s, ok := args[0].(string); ok && strings.TrimSpace(s) != "" {
				targetRole = strings.TrimSpace(s)
			}
		}
		if CanInvite(actorMem.Role, targetRole) {
			return authorization.NewResult(true), nil
		}
		return authorization.NewResult(false, "insufficient workspace role to invite with target role"), nil
	case "member.role":
		target, _ := resource.(*Membership)
		targetRole := ""
		if target != nil {
			targetRole = target.Role
		}
		newRole := ""
		if len(args) > 0 {
			newRole, _ = args[0].(string)
		}
		if CanChangeRole(actorMem.Role, targetRole, newRole) {
			return authorization.NewResult(true), nil
		}
		return authorization.NewResult(false, "insufficient workspace role to change member role"), nil
	case "member.remove":
		target, _ := resource.(*Membership)
		if CanRemoveMember(actorMem.Role, actorMem.UserID, target) {
			return authorization.NewResult(true), nil
		}
		return authorization.NewResult(false, "insufficient workspace role to remove member"), nil
	default:
		return authorization.NewResult(false, fmt.Sprintf("unknown tenancy action %q", action)), nil
	}
}

// IsValidRole reports whether role is one of RoleOwner, RoleAdmin, or RoleMember.
func IsValidRole(role string) bool {
	return ValidateRole(role) == nil
}

// CanInvite reports whether actorRole may issue an invitation granting targetRole.
func CanInvite(actorRole, targetRole string) bool {
	if !IsValidRole(actorRole) || !IsValidRole(targetRole) {
		return false
	}
	switch actorRole {
	case RoleOwner:
		return true
	case RoleAdmin:
		return targetRole == RoleMember
	default:
		return false
	}
}

// CanChangeRole reports whether actorRole may change a member from targetRole to newRole.
func CanChangeRole(actorRole, targetRole, newRole string) bool {
	if !IsValidRole(actorRole) || !IsValidRole(newRole) {
		return false
	}
	if targetRole != "" && !IsValidRole(targetRole) {
		return false
	}
	return actorRole == RoleOwner
}

// CanRemoveMember reports whether actorRole/actorUserID may remove target from the workspace.
func CanRemoveMember(actorRole, actorUserID string, target *Membership) bool {
	if !IsValidRole(actorRole) || target == nil {
		return false
	}
	if strings.TrimSpace(actorUserID) != "" && target.UserID == actorUserID {
		return true
	}
	switch actorRole {
	case RoleOwner:
		return true
	case RoleAdmin:
		return target.Role == RoleMember
	default:
		return false
	}
}

// CanManageWorkspace reports whether actorRole may rename, delete, or configure billing.
func CanManageWorkspace(actorRole string) bool {
	return actorRole == RoleOwner
}

// CanViewSettings reports whether actorRole may access workspace administrative settings.
func CanViewSettings(actorRole string) bool {
	return actorRole == RoleOwner || actorRole == RoleAdmin
}

// AuthorizeInvite enforces CanInvite or returns a 403 error wrapping ErrForbidden.
func AuthorizeInvite(actorRole, targetRole string) error {
	if !CanInvite(actorRole, targetRole) {
		return forbiddenError("You do not have permission to invite members with that role.", ErrForbidden)
	}
	return nil
}

// AuthorizeChangeRole enforces CanChangeRole or returns a 403 error wrapping ErrForbidden.
func AuthorizeChangeRole(actorRole, targetRole, newRole string) error {
	if !CanChangeRole(actorRole, targetRole, newRole) {
		return forbiddenError("You do not have permission to change workspace member roles.", ErrForbidden)
	}
	return nil
}

// AuthorizeRemoveMember enforces CanRemoveMember or returns a 403 error wrapping ErrForbidden.
func AuthorizeRemoveMember(actorRole, actorUserID string, target *Membership) error {
	if !CanRemoveMember(actorRole, actorUserID, target) {
		return forbiddenError("You do not have permission to remove this workspace member.", ErrForbidden)
	}
	return nil
}

// Scoped constructs a fail-closed multi-tenant *scaffold.Scaffold[E] bound to
// tenantColumn (for example "workspace_id"). It permanently wires non-nil
// ScopeQuery, Authorize, BeforeMarshal, and AssociationOptions hooks so every
// index, view, add, edit, delete, and related foreign-key selection enforces
// tenant isolation.
func Scoped[E any](table *orm.Table[E], tenantColumn string, authorize func(ctx context.Context, action string, entity *E) error) *scaffold.Scaffold[E] {
	if table == nil {
		panic("tenancy: Scoped requires a non-nil *orm.Table[E]")
	}
	tenantColumn = strings.TrimSpace(tenantColumn)
	if tenantColumn == "" {
		panic("tenancy: Scoped requires a non-empty tenantColumn")
	}
	if !orm.HasColumn(new(E), tenantColumn) {
		panic(fmt.Sprintf("tenancy: entity %T does not define column %q", *new(E), tenantColumn))
	}

	s := scaffold.New(table)
	s.ExcludeFields = []string{tenantColumn}

	modelClass := utility.Singularize(table.Alias())
	modelKey := utility.Humanize(utility.Underscore(modelClass), "_")
	modelName := utility.Humanize(modelClass, "_")

	s.ScopeQuery = func(ctx context.Context, ctrl controller.Controller, q *orm.Query[E]) (*orm.Query[E], error) {
		_, ws, _, ok := resolveTenantFromController(ctx, ctrl)
		if !ok {
			return nil, missingTenantError()
		}
		return q.Where(map[string]any{table.AliasField(tenantColumn): ws.ID}), nil
	}

	s.BeforeMarshal = func(ctx context.Context, ctrl controller.Controller, _ string, data map[string]any) error {
		_, ws, _, ok := resolveTenantFromController(ctx, ctrl)
		if !ok {
			return missingTenantError()
		}
		data[tenantColumn] = ws.ID
		return nil
	}

	s.Authorize = func(ctx context.Context, ctrl controller.Controller, action string, entity *E) error {
		enrichedCtx, ws, mem, ok := resolveTenantFromController(ctx, ctrl)
		if !ok {
			return missingTenantError()
		}
		switch action {
		case "view", "edit", "delete":
			label := modelKey
			if action == "delete" {
				label = modelName
			}
			if entity == nil {
				return scopedRecordNotFoundError(ctrl, s.JSON, label)
			}
			val, hasCol := orm.ColumnValue(entity, tenantColumn)
			if !hasCol || !sameTenantValue(val, ws.ID) {
				return scopedRecordNotFoundError(ctrl, s.JSON, label)
			}
		case "add":
			if entity != nil {
				val, hasCol := orm.ColumnValue(entity, tenantColumn)
				if isWriteHTTPMethod(ctrl) {
					if !hasCol || !sameTenantValue(val, ws.ID) {
						return forbiddenError("Cross-tenant write is not allowed.", ErrForbidden)
					}
				} else if hasCol && !isZeroScalar(val) && !sameTenantValue(val, ws.ID) {
					return forbiddenError("Cross-tenant write is not allowed.", ErrForbidden)
				}
			}
		}

		if authorize != nil {
			return authorize(enrichedCtx, action, entity)
		}
		if mem == nil || !IsValidRole(mem.Role) {
			return forbiddenError("Workspace membership is required.", ErrForbidden)
		}
		return nil
	}

	s.AssociationOptions = func(ctx context.Context, ctrl controller.Controller, assoc string) ([]view.Option, error) {
		enrichedCtx, ws, _, ok := resolveTenantFromController(ctx, ctrl)
		if !ok {
			return nil, missingTenantError()
		}
		a, err := table.GetAssociation(assoc)
		if err != nil {
			return nil, err
		}
		if a == nil {
			return []view.Option{}, nil
		}
		target := a.TargetTable()
		if target == nil {
			return []view.Option{}, nil
		}
		cols, err := target.Columns(enrichedCtx)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(cols, func(c schema.Column) bool { return c.Name == tenantColumn }) {
			return []view.Option{}, nil
		}
		pks := target.PrimaryKey()
		if len(pks) != 1 {
			return nil, fmt.Errorf("tenancy: target %s has unsupported primary key", target.Alias())
		}
		dispCols, err := target.DisplayField(enrichedCtx)
		if err != nil {
			return nil, err
		}
		if len(dispCols) == 0 {
			return []view.Option{}, nil
		}
		rows, err := target.FindAny("").
			Where(map[string]any{target.AliasField(tenantColumn): ws.ID}).
			All(enrichedCtx)
		if err != nil {
			return nil, err
		}
		opts := make([]view.Option, 0, len(rows))
		for _, row := range rows {
			pkVal, pkOK := orm.ColumnValue(row, pks[0])
			if !pkOK {
				continue
			}
			dispVal, _ := orm.ColumnValue(row, dispCols[0])
			opts = append(opts, view.Option{
				Value: fmt.Sprint(pkVal),
				Text:  fmt.Sprint(dispVal),
			})
		}
		return opts, nil
	}

	return s
}

type requestController interface {
	Request() *cakehttp.ServerRequest
}

func resolveTenantFromController(ctx context.Context, ctrl controller.Controller) (context.Context, *Workspace, *Membership, bool) {
	var req *cakehttp.ServerRequest
	if ctrl != nil {
		if rc, ok := ctrl.(requestController); ok {
			req = rc.Request()
		}
	}
	return resolveTenantContext(ctx, req)
}

func scopedRecordNotFoundError(ctrl controller.Controller, forceJSON bool, modelLabel string) error {
	notFoundErr := cakehttp.NewNotFoundError("Invalid " + modelLabel)
	if rc, ok := ctrl.(requestController); ok {
		if req := rc.Request(); req != nil && scaffoldWantsJSON(forceJSON, req) {
			if raw, hasSink := req.Attribute(scopedNotFoundSinkAttr); hasSink {
				if sink, ok := raw.(*scopedNotFoundSink); ok && sink != nil {
					sink.message = notFoundErr.Message
				}
			}
		}
	}
	return notFoundErr
}

func scaffoldWantsJSON(forceJSON bool, req *cakehttp.ServerRequest) bool {
	if forceJSON {
		return true
	}
	if req == nil {
		return false
	}
	if p, ok := routing.RequestParams(req); ok && strings.EqualFold(p.Ext, "json") {
		return true
	}
	if ext, ok := req.Param("_ext").(string); ok && strings.EqualFold(ext, "json") {
		return true
	}
	return cakehttp.PreferredType(req, "application/json", "text/html") == "application/json"
}

func isWriteHTTPMethod(ctrl controller.Controller) bool {
	if ctrl == nil {
		return false
	}
	rc, ok := ctrl.(requestController)
	if !ok || rc.Request() == nil {
		return false
	}
	return rc.Request().IsMethod(http.MethodPost, http.MethodPut, http.MethodPatch)
}

func sameTenantValue(val any, wsID string) bool {
	s, ok := derefScalarString(val)
	return ok && s == wsID
}

func isZeroScalar(val any) bool {
	s, ok := derefScalarString(val)
	if !ok {
		return true
	}
	return strings.TrimSpace(s) == "" || s == "0"
}

func derefScalarString(val any) (string, bool) {
	if val == nil {
		return "", false
	}
	rv := reflect.ValueOf(val)
	for rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return "", false
		}
		rv = rv.Elem()
	}
	return fmt.Sprint(rv.Interface()), true
}

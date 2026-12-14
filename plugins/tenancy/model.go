package tenancy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gocake-dev/gocake/database"
	"github.com/gocake-dev/gocake/datasource"
	"github.com/gocake-dev/gocake/event"
	"github.com/gocake-dev/gocake/orm"
	"github.com/gocake-dev/gocake/utility"
)

const (
	// DefaultInviteTTL is the default validity window for workspace invitations.
	DefaultInviteTTL = 7 * 24 * time.Hour

	inviteTokenRawBytes = 32
	maxSlugLength       = 63
)

// Workspace represents a tenant organization in the workspaces table.
type Workspace struct {
	orm.Entity
	ID        string    `json:"id" orm:"id"`
	Slug      string    `json:"slug" orm:"slug"`
	Name      string    `json:"name" orm:"name"`
	CreatedAt time.Time `json:"created_at" orm:"created_at"`
	UpdatedAt time.Time `json:"updated_at" orm:"updated_at"`
}

// Accessible restricts mass assignment on Workspace to name and slug.
func (Workspace) Accessible() map[string]bool {
	return map[string]bool{
		"*":          false,
		"name":       true,
		"slug":       true,
		"id":         false,
		"created_at": false,
		"updated_at": false,
	}
}

// Membership links a user ID to a Workspace with a server-managed RBAC role.
type Membership struct {
	orm.Entity
	ID          string    `json:"id" orm:"id"`
	WorkspaceID string    `json:"workspace_id" orm:"workspace_id"`
	UserID      string    `json:"user_id" orm:"user_id"`
	Role        string    `json:"role" orm:"role"`
	CreatedAt   time.Time `json:"created_at" orm:"created_at"`
	UpdatedAt   time.Time `json:"updated_at" orm:"updated_at"`
}

// Accessible blocks all request-level mass assignment on Membership.
func (Membership) Accessible() map[string]bool {
	return map[string]bool{
		"*": false,
	}
}

// WorkspaceInvite represents a pending or accepted hashed workspace invitation
// with the target role stored server-side.
type WorkspaceInvite struct {
	orm.Entity
	ID          string     `json:"id" orm:"id"`
	WorkspaceID string     `json:"workspace_id" orm:"workspace_id"`
	Email       string     `json:"email" orm:"email"`
	Role        string     `json:"role" orm:"role"`
	TokenHash   string     `json:"-" orm:"token_hash"`
	InvitedBy   string     `json:"invited_by" orm:"invited_by"`
	ExpiresAt   time.Time  `json:"expires_at" orm:"expires_at"`
	AcceptedAt  *time.Time `json:"accepted_at" orm:"accepted_at"`
	RevokedAt   *time.Time `json:"revoked_at" orm:"revoked_at"`
	CreatedAt   time.Time  `json:"created_at" orm:"created_at"`
}

// Accessible blocks all request-level mass assignment on WorkspaceInvite.
func (WorkspaceInvite) Accessible() map[string]bool {
	return map[string]bool{
		"*": false,
	}
}

// UserWorkspace pairs a Workspace with the viewer's Membership role.
type UserWorkspace struct {
	Workspace Workspace
	Role      string
}

// MemberView pairs a Membership with its resolved display email address.
type MemberView struct {
	Membership Membership
	Email      string
}

// NewWorkspacesTable constructs the typed *orm.Table[Workspace].
func NewWorkspacesTable(connectionName string, nowFn ...func() time.Time) *orm.Table[Workspace] {
	connName := normalizeConnectionName(connectionName)
	now := normalizedClock(nowFn...)
	tbl := orm.NewTable[Workspace](orm.TableConfig{
		Alias:        "Workspaces",
		Table:        "workspaces",
		Connection:   connName,
		PrimaryKey:   []string{"id"},
		DisplayField: []string{"name"},
	})
	tbl.AddBehavior("Timestamp", &orm.TimestampBehavior{
		Events: map[string][]orm.TimestampField{
			orm.EventBeforeSave: {
				{Column: "created_at", When: orm.New},
				{Column: "updated_at", When: orm.Always},
			},
		},
		Now: now,
	})
	tbl.EventManager().On(orm.EventBeforeSave, event.Func(func(_ context.Context, ev *event.Event) error {
		ws, ok := ev.Data("entity").(*Workspace)
		if !ok || ws == nil {
			return nil
		}
		if normalized := NormalizeSlug(ws.Slug); normalized != ws.Slug {
			if err := orm.SetColumnValue(ws, "slug", normalized); err != nil {
				return err
			}
		}
		isNew, _ := ev.Data("isNew").(bool)
		if isNew && strings.TrimSpace(ws.ID) == "" {
			ws.ID = utility.UUID()
		}
		return nil
	}))
	return tbl
}

// NewMembershipsTable constructs the typed *orm.Table[Membership].
func NewMembershipsTable(connectionName string, nowFn ...func() time.Time) *orm.Table[Membership] {
	connName := normalizeConnectionName(connectionName)
	now := normalizedClock(nowFn...)
	tbl := orm.NewTable[Membership](orm.TableConfig{
		Alias:        "Memberships",
		Table:        "memberships",
		Connection:   connName,
		PrimaryKey:   []string{"id"},
		DisplayField: []string{"role"},
	})
	tbl.AddBehavior("Timestamp", &orm.TimestampBehavior{
		Events: map[string][]orm.TimestampField{
			orm.EventBeforeSave: {
				{Column: "created_at", When: orm.New},
				{Column: "updated_at", When: orm.Always},
			},
		},
		Now: now,
	})
	tbl.EventManager().On(orm.EventBeforeSave, event.Func(func(_ context.Context, ev *event.Event) error {
		mem, ok := ev.Data("entity").(*Membership)
		if !ok || mem == nil {
			return nil
		}
		isNew, _ := ev.Data("isNew").(bool)
		if isNew && strings.TrimSpace(mem.ID) == "" {
			mem.ID = utility.UUID()
		}
		return nil
	}))
	return tbl
}

// NewWorkspaceInvitesTable constructs the typed *orm.Table[WorkspaceInvite].
func NewWorkspaceInvitesTable(connectionName string, nowFn ...func() time.Time) *orm.Table[WorkspaceInvite] {
	connName := normalizeConnectionName(connectionName)
	now := normalizedClock(nowFn...)
	tbl := orm.NewTable[WorkspaceInvite](orm.TableConfig{
		Alias:        "WorkspaceInvites",
		Table:        "workspace_invites",
		Connection:   connName,
		PrimaryKey:   []string{"id"},
		DisplayField: []string{"email"},
	})
	tbl.AddBehavior("Timestamp", &orm.TimestampBehavior{
		Events: map[string][]orm.TimestampField{
			orm.EventBeforeSave: {
				{Column: "created_at", When: orm.New},
			},
		},
		Now: now,
	})
	tbl.EventManager().On(orm.EventBeforeSave, event.Func(func(_ context.Context, ev *event.Event) error {
		inv, ok := ev.Data("entity").(*WorkspaceInvite)
		if !ok || inv == nil {
			return nil
		}
		if normalized := NormalizeEmail(inv.Email); normalized != inv.Email {
			if err := orm.SetColumnValue(inv, "email", normalized); err != nil {
				return err
			}
		}
		isNew, _ := ev.Data("isNew").(bool)
		if isNew && strings.TrimSpace(inv.ID) == "" {
			inv.ID = utility.UUID()
		}
		return nil
	}))
	return tbl
}

// StoreOption configures a Store instance.
type StoreOption func(*Store)

// WithStoreClock overrides time.Now on Store for deterministic expiry tests.
func WithStoreClock(fn func() time.Time) StoreOption {
	return func(s *Store) {
		if fn != nil {
			s.now = normalizedClock(fn)
		}
	}
}

// WithStoreUsers injects the UserDirectory used by AcceptInvite and invite checks.
func WithStoreUsers(users UserDirectory) StoreOption {
	return func(s *Store) {
		s.users = users
	}
}

// WithStoreSeatLimit injects the optional workspace seat limit callback.
func WithStoreSeatLimit(fn SeatLimitFunc) StoreOption {
	return func(s *Store) {
		s.seatLimit = fn
	}
}

// WithStoreMaxPendingInvites sets the maximum active pending invites per workspace.
// Zero keeps DefaultMaxPendingInvites; a negative value disables the cap.
func WithStoreMaxPendingInvites(limit int) StoreOption {
	return func(s *Store) {
		if limit != 0 {
			s.maxPendingInvites = limit
		}
	}
}

// WithStoreMaxInvitesPerHour sets the sliding-window hourly invite cap per
// workspace and per inviter. Zero keeps DefaultMaxInvitesPerHour; a negative
// value disables the cap.
func WithStoreMaxInvitesPerHour(limit int) StoreOption {
	return func(s *Store) {
		if limit != 0 {
			s.maxInvitesPerHour = limit
		}
	}
}

// Store provides transactional multi-tenant workspace, membership, and invite persistence.
type Store struct {
	connProvider      func() (*database.Connection, error)
	workspaces        *orm.Table[Workspace]
	memberships       *orm.Table[Membership]
	invites           *orm.Table[WorkspaceInvite]
	users             UserDirectory
	seatLimit         SeatLimitFunc
	maxPendingInvites int
	maxInvitesPerHour int
	now               func() time.Time
}

// NewStore constructs a Store bound dynamically to connectionName in datasource.
func NewStore(connectionName string, opts ...StoreOption) *Store {
	connName := normalizeConnectionName(connectionName)
	return newStore(connName, func() (*database.Connection, error) {
		raw, err := datasource.Get(connName)
		if err != nil {
			return nil, err
		}
		conn, ok := raw.(*database.Connection)
		if !ok || conn == nil {
			return nil, fmt.Errorf("tenancy: datasource %q is not a *database.Connection", connName)
		}
		return conn, nil
	}, opts...)
}

// NewStoreWithConn constructs a Store bound to conn.
func NewStoreWithConn(conn *database.Connection, opts ...StoreOption) *Store {
	connName := "default"
	if conn != nil && strings.TrimSpace(conn.ConfigName()) != "" {
		connName = conn.ConfigName()
	}
	return newStore(connName, func() (*database.Connection, error) {
		if conn == nil {
			return nil, errors.New("tenancy: nil database connection")
		}
		return conn, nil
	}, opts...)
}

func newStore(connectionName string, provider func() (*database.Connection, error), opts ...StoreOption) *Store {
	s := &Store{
		connProvider:      provider,
		maxPendingInvites: DefaultMaxPendingInvites,
		maxInvitesPerHour: DefaultMaxInvitesPerHour,
		now:               utcNow,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	s.workspaces = NewWorkspacesTable(connectionName, s.now)
	s.memberships = NewMembershipsTable(connectionName, s.now)
	s.invites = NewWorkspaceInvitesTable(connectionName, s.now)
	return s
}

// Workspaces returns the underlying *orm.Table[Workspace].
func (s *Store) Workspaces() *orm.Table[Workspace] { return s.workspaces }

// Memberships returns the underlying *orm.Table[Membership].
func (s *Store) Memberships() *orm.Table[Membership] { return s.memberships }

// WorkspaceInvites returns the underlying *orm.Table[WorkspaceInvite].
func (s *Store) WorkspaceInvites() *orm.Table[WorkspaceInvite] { return s.invites }

// SetUsers sets the UserDirectory used by Store.
func (s *Store) SetUsers(users UserDirectory) { s.users = users }

// SetSeatLimit sets the optional seat limit hook used by Store.
func (s *Store) SetSeatLimit(fn SeatLimitFunc) { s.seatLimit = fn }

// CreateWorkspace creates a workspace and adds creatorUserID as its initial owner
// inside a single database transaction.
func (s *Store) CreateWorkspace(ctx context.Context, creatorUserID, name, slug string) (*Workspace, *Membership, error) {
	uid := strings.TrimSpace(creatorUserID)
	if uid == "" {
		return nil, nil, ErrUnauthenticated
	}
	trimmedName := strings.TrimSpace(name)
	if err := ValidateWorkspaceName(trimmedName); err != nil {
		return nil, nil, err
	}
	normalizedSlug := NormalizeSlug(slug)
	if err := ValidateSlug(normalizedSlug); err != nil {
		return nil, nil, err
	}

	conn, err := s.connProvider()
	if err != nil {
		return nil, nil, err
	}

	var (
		ws  *Workspace
		mem *Membership
	)
	err = retrySQLiteBusy(ctx, conn, func() error {
		return s.withTx(ctx, conn, func(txCtx context.Context) error {
			existing, findErr := s.workspaces.Find().
				Where(map[string]any{s.workspaces.AliasField("slug"): normalizedSlug}).
				First(txCtx)
			if findErr != nil {
				return findErr
			}
			if existing != nil {
				return ErrSlugTaken
			}

			now := s.now()
			candidateWS := &Workspace{
				ID:        utility.UUID(),
				Slug:      normalizedSlug,
				Name:      trimmedName,
				CreatedAt: now,
				UpdatedAt: now,
			}
			savedWS, saveErr := s.workspaces.Save(txCtx, candidateWS)
			if saveErr != nil {
				if database.IsUniqueViolation(saveErr) {
					return ErrSlugTaken
				}
				return saveErr
			}
			if !savedWS {
				return errors.New("tenancy: failed to save workspace")
			}

			candidateMem := &Membership{
				ID:          utility.UUID(),
				WorkspaceID: candidateWS.ID,
				UserID:      uid,
				Role:        RoleOwner,
				CreatedAt:   now,
				UpdatedAt:   now,
			}
			savedMem, memErr := s.memberships.Save(txCtx, candidateMem)
			if memErr != nil {
				return memErr
			}
			if !savedMem {
				return errors.New("tenancy: failed to save owner membership")
			}

			ws = candidateWS
			mem = candidateMem
			return nil
		})
	})
	if err != nil {
		return nil, nil, err
	}
	return ws, mem, nil
}

// CreateInvite creates a workspace invite inside a transaction and returns the
// plaintext token once alongside the saved invite entity.
func (s *Store) CreateInvite(ctx context.Context, wsID, inviterID, email, role string, ttl time.Duration) (string, *WorkspaceInvite, error) {
	return s.CreateInviteWithTxHook(ctx, wsID, inviterID, email, role, ttl, nil)
}

// CreateInviteWithTxHook creates a workspace invite inside a transaction, enforces
// SeatLimit against active members plus pending invites, and invokes afterInsert
// in the same database transaction so async email jobs commit or roll back atomically.
func (s *Store) CreateInviteWithTxHook(
	ctx context.Context,
	wsID, inviterID, email, role string,
	ttl time.Duration,
	afterInsert func(txCtx context.Context, rawToken string, inv *WorkspaceInvite) error,
) (string, *WorkspaceInvite, error) {
	wsID = strings.TrimSpace(wsID)
	inviterID = strings.TrimSpace(inviterID)
	if wsID == "" {
		return "", nil, ErrWorkspaceNotFound
	}
	if uid := strings.TrimSpace(inviterID); uid == "" {
		return "", nil, ErrUnauthenticated
	}
	if _, verifyErr := s.ensureVerifiedUser(ctx, inviterID); verifyErr != nil {
		return "", nil, verifyErr
	}
	normalizedEmail := NormalizeEmail(email)
	if err := ValidateEmail(normalizedEmail); err != nil {
		return "", nil, err
	}
	role = strings.TrimSpace(role)
	if err := ValidateRole(role); err != nil {
		return "", nil, err
	}
	if ttl <= 0 {
		ttl = DefaultInviteTTL
	}

	rawToken, tokenHash, err := generateInviteToken()
	if err != nil {
		return "", nil, err
	}

	conn, err := s.connProvider()
	if err != nil {
		return "", nil, err
	}

	var savedInvite *WorkspaceInvite
	err = retrySQLiteBusy(ctx, conn, func() error {
		return s.withTx(ctx, conn, func(txCtx context.Context) error {
			ws, lockErr := s.lockWorkspaceTx(txCtx, conn, wsID)
			if lockErr != nil {
				return lockErr
			}
			if ws == nil {
				return ErrWorkspaceNotFound
			}

			inviterMem, invMemErr := s.findMembershipTx(txCtx, wsID, inviterID)
			if invMemErr != nil {
				return invMemErr
			}
			if inviterMem == nil || !CanInvite(inviterMem.Role, role) {
				return ErrForbidden
			}

			if s.users != nil {
				existingUID, lookupErr := s.users.IDByVerifiedEmail(txCtx, normalizedEmail)
				if lookupErr == nil && strings.TrimSpace(existingUID) != "" {
					existingMem, memErr := s.findMembershipTx(txCtx, wsID, existingUID)
					if memErr != nil {
						return memErr
					}
					if existingMem != nil {
						return ErrAlreadyMember
					}
				}
			}

			now := s.now()
			dupCount, dupErr := s.countActivePendingInviteForEmailTx(txCtx, conn, wsID, normalizedEmail, now)
			if dupErr != nil {
				return dupErr
			}
			if dupCount > 0 {
				return ErrInviteAlreadyPending
			}

			if s.seatLimit != nil {
				limit, limitErr := s.seatLimit(txCtx, wsID)
				if limitErr != nil {
					return limitErr
				}
				if limit >= 0 {
					occupied, countErr := s.countOccupiedSeatsTx(txCtx, conn, wsID, now)
					if countErr != nil {
						return countErr
					}
					if occupied >= limit {
						return ErrSeatLimitReached
					}
				}
			}

			if s.maxPendingInvites > 0 {
				pending, pendErr := s.countActivePendingInvitesTx(txCtx, conn, wsID, now)
				if pendErr != nil {
					return pendErr
				}
				if pending >= s.maxPendingInvites {
					return ErrPendingInviteLimit
				}
			}

			if s.maxInvitesPerHour > 0 {
				recent, rateErr := s.countRecentInvitesTx(txCtx, conn, wsID, inviterID, now.Add(-time.Hour))
				if rateErr != nil {
					return rateErr
				}
				if recent >= s.maxInvitesPerHour {
					return ErrInviteRateLimited
				}
			}

			inv := &WorkspaceInvite{
				ID:          utility.UUID(),
				WorkspaceID: wsID,
				Email:       normalizedEmail,
				Role:        role,
				TokenHash:   tokenHash,
				InvitedBy:   inviterID,
				ExpiresAt:   now.Add(ttl).UTC().Truncate(time.Microsecond),
				AcceptedAt:  nil,
				RevokedAt:   nil,
				CreatedAt:   now,
			}
			ok, saveErr := s.invites.Save(txCtx, inv)
			if saveErr != nil {
				return saveErr
			}
			if !ok {
				return errors.New("tenancy: failed to save workspace invite")
			}
			if afterInsert != nil {
				if hookErr := afterInsert(txCtx, rawToken, inv); hookErr != nil {
					return hookErr
				}
			}
			savedInvite = inv
			return nil
		})
	})
	if err != nil {
		return "", nil, err
	}
	return rawToken, savedInvite, nil
}

// RevokeInvite revokes an unaccepted invitation scoped to wsID on behalf of
// actorUserID inside a workspace-locked transaction, re-verifying CanInvite.
func (s *Store) RevokeInvite(ctx context.Context, wsID, actorUserID, inviteID string) error {
	wsID = strings.TrimSpace(wsID)
	actorUserID = strings.TrimSpace(actorUserID)
	inviteID = strings.TrimSpace(inviteID)
	if wsID == "" {
		return ErrWorkspaceNotFound
	}
	if actorUserID == "" {
		return ErrUnauthenticated
	}
	if inviteID == "" {
		return ErrInviteNotFound
	}

	conn, err := s.connProvider()
	if err != nil {
		return err
	}

	return retrySQLiteBusy(ctx, conn, func() error {
		return s.withTx(ctx, conn, func(txCtx context.Context) error {
			ws, lockErr := s.lockWorkspaceTx(txCtx, conn, wsID)
			if lockErr != nil {
				return lockErr
			}
			if ws == nil {
				return ErrWorkspaceNotFound
			}

			actor, actorErr := s.findMembershipTx(txCtx, wsID, actorUserID)
			if actorErr != nil {
				return actorErr
			}
			if actor == nil {
				return ErrForbidden
			}

			inv, invErr := s.invites.Find().
				Where(map[string]any{
					s.invites.AliasField("workspace_id"):        wsID,
					s.invites.AliasField("id"):                  inviteID,
					s.invites.AliasField("accepted_at") + " IS": nil,
					s.invites.AliasField("revoked_at") + " IS":  nil,
				}).
				First(txCtx)
			if invErr != nil {
				return invErr
			}
			if inv == nil {
				return ErrInviteNotFound
			}
			if !CanInvite(actor.Role, inv.Role) {
				return ErrForbidden
			}

			now := s.now()
			qi := conn.QuoteIdentifier
			nowTyped := database.Typed(now, "datetimefractional")
			revokeSQL := fmt.Sprintf(
				"UPDATE %s SET %s = ? WHERE %s = ? AND %s = ? AND %s IS NULL AND %s IS NULL",
				qi("workspace_invites"), qi("revoked_at"), qi("id"), qi("workspace_id"), qi("accepted_at"), qi("revoked_at"),
			)
			res, execErr := conn.Execute(txCtx, revokeSQL, nowTyped, inv.ID, wsID)
			if execErr != nil {
				return execErr
			}
			affected, affErr := res.RowsAffected()
			if affErr != nil {
				return affErr
			}
			if affected != 1 {
				return ErrInviteNotFound
			}
			return nil
		})
	})
}

func (s *Store) ensureVerifiedUser(ctx context.Context, userID string) (string, error) {
	uid := strings.TrimSpace(userID)
	if uid == "" {
		return "", ErrUnauthenticated
	}
	if s.users == nil {
		return "", ErrMissingUserDirectory
	}
	userEmail, err := s.users.EmailByID(ctx, uid)
	if err != nil {
		return "", err
	}
	normalizedUserEmail := NormalizeEmail(userEmail)
	if normalizedUserEmail == "" {
		return "", ErrUnauthenticated
	}
	verifiedID, err := s.users.IDByVerifiedEmail(ctx, normalizedUserEmail)
	if err != nil {
		if isUnverifiedEmailErr(err) {
			return "", ErrEmailNotVerified
		}
		return "", err
	}
	if strings.TrimSpace(verifiedID) != uid {
		return "", ErrEmailNotVerified
	}
	return normalizedUserEmail, nil
}

// AcceptInvite validates userID's verified email against rawToken's invite, marks the
// invite accepted atomically inside a transaction, enforces SeatLimit, and grants
// a Membership carrying the server-stored invite.Role.
func (s *Store) AcceptInvite(ctx context.Context, userID, rawToken string) (*Workspace, *Membership, *WorkspaceInvite, error) {
	uid := strings.TrimSpace(userID)
	normalizedUserEmail, err := s.ensureVerifiedUser(ctx, uid)
	if err != nil {
		return nil, nil, nil, err
	}

	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, nil, nil, ErrInvalidOrExpiredInvite
	}
	tokenHash := HashInviteToken(rawToken)

	conn, err := s.connProvider()
	if err != nil {
		return nil, nil, nil, err
	}

	var (
		outWS  *Workspace
		outMem *Membership
		outInv *WorkspaceInvite
	)
	err = retrySQLiteBusy(ctx, conn, func() error {
		return s.withTx(ctx, conn, func(txCtx context.Context) error {
			inv, findErr := s.invites.Find().
				Where(map[string]any{s.invites.AliasField("token_hash"): tokenHash}).
				First(txCtx)
			if findErr != nil {
				return findErr
			}
			if inv == nil {
				return ErrInvalidOrExpiredInvite
			}

			ws, lockErr := s.lockWorkspaceTx(txCtx, conn, inv.WorkspaceID)
			if lockErr != nil {
				return lockErr
			}
			if ws == nil {
				return ErrInvalidOrExpiredInvite
			}

			now := s.now()
			if inv.RevokedAt != nil {
				return ErrInviteRevoked
			}
			if inv.AcceptedAt != nil || !inv.ExpiresAt.UTC().After(now) {
				return ErrInvalidOrExpiredInvite
			}
			if NormalizeEmail(inv.Email) != normalizedUserEmail {
				return ErrInviteEmailMismatch
			}
			if roleErr := ValidateRole(inv.Role); roleErr != nil {
				return roleErr
			}

			inviterMem, invMemErr := s.findMembershipTx(txCtx, ws.ID, inv.InvitedBy)
			if invMemErr != nil {
				return invMemErr
			}
			if inviterMem == nil || !CanInvite(inviterMem.Role, inv.Role) {
				return ErrInviteRevoked
			}

			existing, memErr := s.findMembershipTx(txCtx, ws.ID, uid)
			if memErr != nil {
				return memErr
			}
			if existing != nil {
				return ErrAlreadyMember
			}

			qi := conn.QuoteIdentifier
			nowTyped := database.Typed(now, "datetimefractional")
			claimSQL := fmt.Sprintf(
				"UPDATE %s SET %s = ? WHERE %s = ? AND %s IS NULL AND %s IS NULL AND %s > ?",
				qi("workspace_invites"), qi("accepted_at"), qi("id"), qi("accepted_at"), qi("revoked_at"), qi("expires_at"),
			)
			res, execErr := conn.Execute(txCtx, claimSQL, nowTyped, inv.ID, nowTyped)
			if execErr != nil {
				return execErr
			}
			affected, affErr := res.RowsAffected()
			if affErr != nil {
				return affErr
			}
			if affected != 1 {
				return ErrInvalidOrExpiredInvite
			}

			if s.seatLimit != nil {
				limit, limitErr := s.seatLimit(txCtx, ws.ID)
				if limitErr != nil {
					return limitErr
				}
				if limit >= 0 {
					occupied, countErr := s.countOccupiedSeatsTx(txCtx, conn, ws.ID, now)
					if countErr != nil {
						return countErr
					}
					if occupied >= limit {
						return ErrSeatLimitReached
					}
				}
			}

			mem := &Membership{
				ID:          utility.UUID(),
				WorkspaceID: ws.ID,
				UserID:      uid,
				Role:        inv.Role,
				CreatedAt:   now,
				UpdatedAt:   now,
			}
			ok, saveErr := s.memberships.Save(txCtx, mem)
			if saveErr != nil {
				if database.IsUniqueViolation(saveErr) {
					return ErrAlreadyMember
				}
				return saveErr
			}
			if !ok {
				return errors.New("tenancy: failed to save workspace membership")
			}

			acceptedAt := now
			invCopy := *inv
			invCopy.AcceptedAt = &acceptedAt
			outWS = ws
			outMem = mem
			outInv = &invCopy
			return nil
		})
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return outWS, outMem, outInv, nil
}

// UpdateMemberRole updates targetUserID's role in wsID on behalf of actorUserID
// inside a workspace-locked transaction, re-verifying CanChangeRole and refusing
// to demote the workspace's last owner (ErrLastOwner).
func (s *Store) UpdateMemberRole(ctx context.Context, wsID, actorUserID, targetUserID, newRole string) (*Membership, error) {
	wsID = strings.TrimSpace(wsID)
	actorUserID = strings.TrimSpace(actorUserID)
	targetUserID = strings.TrimSpace(targetUserID)
	newRole = strings.TrimSpace(newRole)
	if wsID == "" {
		return nil, ErrWorkspaceNotFound
	}
	if actorUserID == "" {
		return nil, ErrUnauthenticated
	}
	if targetUserID == "" {
		return nil, ErrMembershipNotFound
	}
	if err := ValidateRole(newRole); err != nil {
		return nil, err
	}

	conn, err := s.connProvider()
	if err != nil {
		return nil, err
	}

	var updated *Membership
	err = retrySQLiteBusy(ctx, conn, func() error {
		return s.withTx(ctx, conn, func(txCtx context.Context) error {
			ws, lockErr := s.lockWorkspaceTx(txCtx, conn, wsID)
			if lockErr != nil {
				return lockErr
			}
			if ws == nil {
				return ErrWorkspaceNotFound
			}

			actor, actorErr := s.findMembershipTx(txCtx, wsID, actorUserID)
			if actorErr != nil {
				return actorErr
			}
			if actor == nil || !CanChangeRole(actor.Role, "", newRole) {
				return ErrForbidden
			}

			mem, findErr := s.findMembershipTx(txCtx, wsID, targetUserID)
			if findErr != nil {
				return findErr
			}
			if mem == nil {
				return ErrMembershipNotFound
			}
			if !CanChangeRole(actor.Role, mem.Role, newRole) {
				return ErrForbidden
			}

			if mem.Role == RoleOwner && newRole != RoleOwner {
				owners, countErr := s.countOwnersTx(txCtx, conn, wsID)
				if countErr != nil {
					return countErr
				}
				if owners <= 1 {
					return ErrLastOwner
				}
			}

			if mem.Role == newRole {
				updated = mem
				return nil
			}
			if err := orm.SetColumnValue(mem, "role", newRole); err != nil {
				return err
			}
			ok, saveErr := s.memberships.Save(txCtx, mem)
			if saveErr != nil {
				return saveErr
			}
			if !ok {
				return errors.New("tenancy: failed to update membership role")
			}
			updated = mem
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// RemoveMember deletes targetUserID's membership in wsID on behalf of actorUserID
// inside a workspace-locked transaction, re-verifying CanRemoveMember and refusing
// to remove the workspace's last owner (ErrLastOwner).
func (s *Store) RemoveMember(ctx context.Context, wsID, actorUserID, targetUserID string) error {
	wsID = strings.TrimSpace(wsID)
	actorUserID = strings.TrimSpace(actorUserID)
	targetUserID = strings.TrimSpace(targetUserID)
	if wsID == "" {
		return ErrWorkspaceNotFound
	}
	if actorUserID == "" {
		return ErrUnauthenticated
	}
	if targetUserID == "" {
		return ErrMembershipNotFound
	}

	conn, err := s.connProvider()
	if err != nil {
		return err
	}

	return retrySQLiteBusy(ctx, conn, func() error {
		return s.withTx(ctx, conn, func(txCtx context.Context) error {
			ws, lockErr := s.lockWorkspaceTx(txCtx, conn, wsID)
			if lockErr != nil {
				return lockErr
			}
			if ws == nil {
				return ErrWorkspaceNotFound
			}

			actor, actorErr := s.findMembershipTx(txCtx, wsID, actorUserID)
			if actorErr != nil {
				return actorErr
			}
			if actor == nil {
				return ErrForbidden
			}
			if actor.Role == RoleMember && targetUserID != actor.UserID {
				return ErrForbidden
			}

			mem, findErr := s.findMembershipTx(txCtx, wsID, targetUserID)
			if findErr != nil {
				return findErr
			}
			if mem == nil {
				return ErrMembershipNotFound
			}
			if !CanRemoveMember(actor.Role, actor.UserID, mem) {
				return ErrForbidden
			}

			if mem.Role == RoleOwner {
				owners, countErr := s.countOwnersTx(txCtx, conn, wsID)
				if countErr != nil {
					return countErr
				}
				if owners <= 1 {
					return ErrLastOwner
				}
			}

			deleted, delErr := s.memberships.Delete(txCtx, mem)
			if delErr != nil {
				return delErr
			}
			if !deleted {
				return ErrMembershipNotFound
			}
			return nil
		})
	})
}

// FindWorkspaceBySlug looks up a Workspace by its normalized slug.
func (s *Store) FindWorkspaceBySlug(ctx context.Context, slug string) (*Workspace, error) {
	normalized := NormalizeSlug(slug)
	if normalized == "" {
		return nil, nil
	}
	return s.workspaces.Find().
		Where(map[string]any{s.workspaces.AliasField("slug"): normalized}).
		First(ctx)
}

// FindWorkspaceByID looks up a Workspace by ID.
func (s *Store) FindWorkspaceByID(ctx context.Context, wsID string) (*Workspace, error) {
	id := strings.TrimSpace(wsID)
	if id == "" {
		return nil, nil
	}
	return s.workspaces.Find().
		Where(map[string]any{s.workspaces.AliasField("id"): id}).
		First(ctx)
}

// FindMembership looks up the Membership for (wsID, userID).
func (s *Store) FindMembership(ctx context.Context, wsID, userID string) (*Membership, error) {
	wsID = strings.TrimSpace(wsID)
	userID = strings.TrimSpace(userID)
	if wsID == "" || userID == "" {
		return nil, nil
	}
	return s.memberships.Find().
		Where(map[string]any{
			s.memberships.AliasField("workspace_id"): wsID,
			s.memberships.AliasField("user_id"):      userID,
		}).
		First(ctx)
}

// FindMembershipByIDOrUser resolves a member record scoped strictly to wsID by
// membership primary ID first, then falling back to user_id within wsID.
func (s *Store) FindMembershipByIDOrUser(ctx context.Context, wsID, memberOrUserID string) (*Membership, error) {
	wsID = strings.TrimSpace(wsID)
	key := strings.TrimSpace(memberOrUserID)
	if wsID == "" || key == "" {
		return nil, nil
	}
	mem, err := s.memberships.Find().
		Where(map[string]any{
			s.memberships.AliasField("workspace_id"): wsID,
			s.memberships.AliasField("id"):           key,
		}).
		First(ctx)
	if err != nil || mem != nil {
		return mem, err
	}
	return s.memberships.Find().
		Where(map[string]any{
			s.memberships.AliasField("workspace_id"): wsID,
			s.memberships.AliasField("user_id"):      key,
		}).
		First(ctx)
}

// ListWorkspacesForUser lists all workspaces the user belongs to, sorted by name.
func (s *Store) ListWorkspacesForUser(ctx context.Context, userID string) ([]UserWorkspace, error) {
	uid := strings.TrimSpace(userID)
	if uid == "" {
		return nil, nil
	}
	mems, err := s.memberships.Find().
		Where(map[string]any{s.memberships.AliasField("user_id"): uid}).
		All(ctx)
	if err != nil || len(mems) == 0 {
		return nil, err
	}
	roleByWS := make(map[string]string, len(mems))
	wsIDs := make([]string, 0, len(mems))
	for _, m := range mems {
		roleByWS[m.WorkspaceID] = m.Role
		wsIDs = append(wsIDs, m.WorkspaceID)
	}
	workspaces, err := s.workspaces.Find().
		Where(map[string]any{s.workspaces.AliasField("id") + " IN": wsIDs}).
		OrderByAsc(s.workspaces.AliasField("name")).
		All(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]UserWorkspace, 0, len(workspaces))
	for _, ws := range workspaces {
		out = append(out, UserWorkspace{
			Workspace: ws,
			Role:      roleByWS[ws.ID],
		})
	}
	return out, nil
}

// ListMemberships lists all memberships belonging to wsID ordered by creation time.
func (s *Store) ListMemberships(ctx context.Context, wsID string) ([]Membership, error) {
	wsID = strings.TrimSpace(wsID)
	if wsID == "" {
		return nil, nil
	}
	return s.memberships.Find().
		Where(map[string]any{s.memberships.AliasField("workspace_id"): wsID}).
		OrderByAsc(s.memberships.AliasField("created_at")).
		All(ctx)
}

// ListPendingInvites lists unaccepted, unrevoked, non-expired invites for wsID.
func (s *Store) ListPendingInvites(ctx context.Context, wsID string) ([]WorkspaceInvite, error) {
	wsID = strings.TrimSpace(wsID)
	if wsID == "" {
		return nil, nil
	}
	now := s.now()
	return s.invites.Find().
		Where(map[string]any{
			s.invites.AliasField("workspace_id"):        wsID,
			s.invites.AliasField("accepted_at") + " IS": nil,
			s.invites.AliasField("revoked_at") + " IS":  nil,
			s.invites.AliasField("expires_at >"):        now,
		}).
		OrderByAsc(s.invites.AliasField("created_at")).
		All(ctx)
}

// FindInviteByToken looks up an invite by rawToken without modifying it.
func (s *Store) FindInviteByToken(ctx context.Context, rawToken string) (*WorkspaceInvite, error) {
	tok := strings.TrimSpace(rawToken)
	if tok == "" {
		return nil, nil
	}
	return s.invites.Find().
		Where(map[string]any{s.invites.AliasField("token_hash"): HashInviteToken(tok)}).
		First(ctx)
}

func (s *Store) withTx(ctx context.Context, conn *database.Connection, fn func(txCtx context.Context) error) error {
	if conn.InTransaction(ctx) {
		return fn(ctx)
	}
	return conn.Transactional(ctx, fn)
}

func (s *Store) lockWorkspaceTx(txCtx context.Context, conn *database.Connection, wsID string) (*Workspace, error) {
	q := s.workspaces.Find().Where(map[string]any{s.workspaces.AliasField("id"): wsID})
	if conn != nil {
		driver := conn.Driver().Name()
		if driver == "Postgres" || driver == "Mysql" {
			q = q.ForUpdate()
		}
	}
	return q.First(txCtx)
}

func (s *Store) findMembershipTx(txCtx context.Context, wsID, userID string) (*Membership, error) {
	return s.memberships.Find().
		Where(map[string]any{
			s.memberships.AliasField("workspace_id"): wsID,
			s.memberships.AliasField("user_id"):      userID,
		}).
		First(txCtx)
}

func (s *Store) countOwnersTx(txCtx context.Context, conn *database.Connection, wsID string) (int, error) {
	qi := conn.QuoteIdentifier
	query := fmt.Sprintf(
		"SELECT COUNT(*) FROM %s WHERE %s = ? AND %s = ?",
		qi("memberships"), qi("workspace_id"), qi("role"),
	)
	return queryIntCount(txCtx, conn, query, wsID, RoleOwner)
}

func (s *Store) countActivePendingInvitesTx(txCtx context.Context, conn *database.Connection, wsID string, now time.Time) (int, error) {
	qi := conn.QuoteIdentifier
	inviteSQL := fmt.Sprintf(
		"SELECT COUNT(*) FROM %s WHERE %s = ? AND %s IS NULL AND %s IS NULL AND %s > ?",
		qi("workspace_invites"), qi("workspace_id"), qi("accepted_at"), qi("revoked_at"), qi("expires_at"),
	)
	return queryIntCount(txCtx, conn, inviteSQL, wsID, database.Typed(now, "datetimefractional"))
}

func (s *Store) countActivePendingInviteForEmailTx(txCtx context.Context, conn *database.Connection, wsID, normalizedEmail string, now time.Time) (int, error) {
	qi := conn.QuoteIdentifier
	dupSQL := fmt.Sprintf(
		"SELECT COUNT(*) FROM %s WHERE %s = ? AND %s = ? AND %s IS NULL AND %s IS NULL AND %s > ?",
		qi("workspace_invites"), qi("workspace_id"), qi("email"), qi("accepted_at"), qi("revoked_at"), qi("expires_at"),
	)
	return queryIntCount(txCtx, conn, dupSQL, wsID, normalizedEmail, database.Typed(now, "datetimefractional"))
}

func (s *Store) countRecentInvitesTx(txCtx context.Context, conn *database.Connection, wsID, inviterID string, cutoff time.Time) (int, error) {
	qi := conn.QuoteIdentifier
	rateSQL := fmt.Sprintf(
		"SELECT COUNT(*) FROM %s WHERE (%s = ? OR %s = ?) AND %s >= ?",
		qi("workspace_invites"), qi("workspace_id"), qi("invited_by"), qi("created_at"),
	)
	return queryIntCount(txCtx, conn, rateSQL, wsID, inviterID, database.Typed(cutoff, "datetimefractional"))
}

func (s *Store) countOccupiedSeatsTx(txCtx context.Context, conn *database.Connection, wsID string, now time.Time) (int, error) {
	qi := conn.QuoteIdentifier
	memberSQL := fmt.Sprintf(
		"SELECT COUNT(*) FROM %s WHERE %s = ?",
		qi("memberships"), qi("workspace_id"),
	)
	members, err := queryIntCount(txCtx, conn, memberSQL, wsID)
	if err != nil {
		return 0, err
	}

	pending, err := s.countActivePendingInvitesTx(txCtx, conn, wsID, now)
	if err != nil {
		return 0, err
	}
	return members + pending, nil
}

func queryIntCount(ctx context.Context, conn *database.Connection, query string, args ...any) (int, error) {
	rows, err := conn.Query(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		return 0, rows.Err()
	}
	var count int
	if err := rows.Scan(&count); err != nil {
		return 0, err
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	return count, nil
}

// NormalizeSlug trims and lowercases a workspace slug.
func NormalizeSlug(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

// Slugify derives a URL-safe lowercase [a-z0-9-] slug from a workspace name.
func Slugify(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	b.Grow(min(len(lower), maxSlugLength))
	lastHyphen := true
	for _, r := range lower {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastHyphen = false
		case !lastHyphen:
			b.WriteByte('-')
			lastHyphen = true
		}
		if b.Len() >= maxSlugLength {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}

// ValidateSlug verifies that slug consists strictly of 1..63 [a-z0-9-] characters
// without leading or trailing hyphens.
func ValidateSlug(slug string) error {
	if len(slug) == 0 || len(slug) > maxSlugLength {
		return ErrInvalidSlug
	}
	if slug[0] == '-' || slug[len(slug)-1] == '-' {
		return ErrInvalidSlug
	}
	for i := 0; i < len(slug); i++ {
		c := slug[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '-' {
			return ErrInvalidSlug
		}
	}
	return nil
}

// ValidateWorkspaceName checks workspace display name requirements.
func ValidateWorkspaceName(name string) error {
	trimmed := strings.TrimSpace(name)
	count := utf8.RuneCountInString(trimmed)
	if count == 0 || count > 255 {
		return ErrInvalidWorkspaceName
	}
	return nil
}

// NormalizeEmail trims and lowercases an email address.
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// ValidateEmail checks basic syntax and length limits for an invite email address.
func ValidateEmail(email string) error {
	normalized := NormalizeEmail(email)
	if normalized == "" || len(normalized) > 255 || strings.ContainsAny(normalized, " \t\r\n<>;,") {
		return ErrInvalidEmail
	}
	addr, err := mail.ParseAddress(normalized)
	if err != nil || !strings.EqualFold(addr.Address, normalized) || !strings.Contains(addr.Address, "@") {
		return ErrInvalidEmail
	}
	return nil
}

// ValidateRole verifies that role is one of RoleOwner, RoleAdmin, or RoleMember.
func ValidateRole(role string) error {
	if slices.Contains([]string{RoleOwner, RoleAdmin, RoleMember}, strings.TrimSpace(role)) {
		return nil
	}
	return ErrInvalidRole
}

// HashInviteToken returns the lowercase SHA-256 hex digest of rawToken.
func HashInviteToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

func generateInviteToken() (rawToken, tokenHash string, err error) {
	buf := make([]byte, inviteTokenRawBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("tenancy: generate invite token: %w", err)
	}
	rawToken = base64.RawURLEncoding.EncodeToString(buf)
	return rawToken, HashInviteToken(rawToken), nil
}

func isUnverifiedEmailErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrEmailNotVerified) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "not verified")
}

func normalizeConnectionName(name string) string {
	if trimmed := strings.TrimSpace(name); trimmed != "" {
		return trimmed
	}
	return "default"
}

func normalizedClock(fn ...func() time.Time) func() time.Time {
	if len(fn) > 0 && fn[0] != nil {
		custom := fn[0]
		return func() time.Time {
			return custom().UTC().Truncate(time.Microsecond)
		}
	}
	return utcNow
}

func utcNow() time.Time {
	return time.Now().UTC().Truncate(time.Microsecond)
}

func retrySQLiteBusy(ctx context.Context, conn *database.Connection, fn func() error) error {
	if conn == nil || conn.Driver().Name() != "Sqlite" {
		return fn()
	}
	const maxTries = 25
	wait := 5 * time.Millisecond
	for attempt := 0; ; attempt++ {
		err := fn()
		if err == nil || attempt >= maxTries || !isSQLiteBusyErr(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		wait = min(wait*2, 50*time.Millisecond)
	}
}

func isSQLiteBusyErr(err error) bool {
	if errors.Is(err, sql.ErrTxDone) {
		return false
	}
	codeStr, ok := database.DriverErrorCode(err)
	if !ok {
		return false
	}
	code, convErr := strconv.Atoi(codeStr)
	if convErr != nil {
		return false
	}
	base := code & 0xff
	return base == 5 || base == 6
}

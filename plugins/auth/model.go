package auth

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gocake-dev/gocake/authentication"
	"github.com/gocake-dev/gocake/event"
	"github.com/gocake-dev/gocake/orm"
	"github.com/gocake-dev/gocake/utility"
)

const (
	// MinPasswordLength is the minimum accepted password length in characters.
	MinPasswordLength = 10
	// MaxPasswordLength is the maximum accepted bcrypt password length in bytes.
	MaxPasswordLength = 72
)

// ErrEmailTaken is returned when registering with an already registered email.
var ErrEmailTaken = errors.New("auth: email address is already registered")

// ErrEmailAlreadyExists is an alias for ErrEmailTaken.
var ErrEmailAlreadyExists = ErrEmailTaken

// User represents an authenticated user account persisted in the users table.
type User struct {
	orm.Entity
	ID              string     `json:"id" orm:"id"`
	Email           string     `json:"email" orm:"email"`
	PasswordHash    string     `json:"-" orm:"password_hash"`
	Name            string     `json:"name" orm:"name"`
	EmailVerifiedAt *time.Time `json:"email_verified_at" orm:"email_verified_at"`
	IsSuperAdmin    bool       `json:"is_super_admin" orm:"is_super_admin"`
	CreatedAt       time.Time  `json:"created_at" orm:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at" orm:"updated_at"`
}

// Accessible restricts mass-assignment so privileged and system-managed fields
// (including is_super_admin, email_verified_at, id, password_hash) can never be
// set from HTTP request payloads.
func (User) Accessible() map[string]bool {
	return map[string]bool{
		"*":                 false,
		"email":             true,
		"name":              true,
		"id":                false,
		"password_hash":     false,
		"email_verified_at": false,
		"is_super_admin":    false,
		"created_at":        false,
		"updated_at":        false,
	}
}

// IsVerified reports whether the user's email address has been verified.
func (u *User) IsVerified() bool {
	return u != nil && u.EmailVerifiedAt != nil && !u.EmailVerifiedAt.IsZero()
}

// NewUsersTable constructs the typed *orm.Table[User] with UTC timestamp
// tracking, UUID ID generation on create, and email normalization on save.
func NewUsersTable(connectionName string, nowFn ...func() time.Time) *orm.Table[User] {
	if strings.TrimSpace(connectionName) == "" {
		connectionName = "default"
	}
	now := utcNow
	if len(nowFn) > 0 && nowFn[0] != nil {
		fn := nowFn[0]
		now = func() time.Time { return fn().UTC().Truncate(time.Microsecond) }
	}
	tbl := orm.NewTable[User](orm.TableConfig{
		Alias:        "Users",
		Table:        "users",
		Connection:   connectionName,
		PrimaryKey:   []string{"id"},
		DisplayField: []string{"email"},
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
		u, ok := ev.Data("entity").(*User)
		if !ok || u == nil {
			return nil
		}
		if normalized := NormalizeEmail(u.Email); normalized != u.Email {
			if err := orm.SetColumnValue(u, "email", normalized); err != nil {
				return err
			}
		}
		isNew, _ := ev.Data("isNew").(bool)
		if isNew && strings.TrimSpace(u.ID) == "" {
			u.ID = utility.UUID()
		}
		return nil
	}))
	return tbl
}

// UserStore wraps *orm.Table[User] to implement GoCake's authentication.FlowUserAdapter
// alongside registration, lookup, email verification, and password updates.
type UserStore struct {
	table  *orm.Table[User]
	hasher authentication.PasswordHasher
	now    func() time.Time
}

var _ authentication.FlowUserAdapter = (*UserStore)(nil)

// NewUserStore constructs a UserStore backed by table and hasher.
func NewUserStore(table *orm.Table[User], hasher authentication.PasswordHasher, nowFn ...func() time.Time) *UserStore {
	if table == nil {
		panic("auth: NewUserStore requires a non-nil users table")
	}
	if hasher == nil {
		hasher = authentication.DefaultPasswordHasher{}
	}
	now := utcNow
	if len(nowFn) > 0 && nowFn[0] != nil {
		fn := nowFn[0]
		now = func() time.Time { return fn().UTC().Truncate(time.Microsecond) }
	}
	return &UserStore{
		table:  table,
		hasher: hasher,
		now:    now,
	}
}

// Table returns the underlying *orm.Table[User].
func (s *UserStore) Table() *orm.Table[User] { return s.table }

// FindByID returns the User with userID, or nil, nil when not found.
func (s *UserStore) FindByID(ctx context.Context, userID string) (*User, error) {
	id := strings.TrimSpace(userID)
	if id == "" {
		return nil, nil
	}
	return s.table.Find().Where(map[string]any{s.table.AliasField("id"): id}).First(ctx)
}

// FindByEmail returns the User matching email (trimmed and lowercased), or nil, nil.
func (s *UserStore) FindByEmail(ctx context.Context, email string) (*User, error) {
	normalized := NormalizeEmail(email)
	if normalized == "" {
		return nil, nil
	}
	return s.table.Find().Where(map[string]any{s.table.AliasField("email"): normalized}).First(ctx)
}

// FindUserByEmail implements authentication.FlowUserAdapter with case-insensitive
// trimmed email matching.
func (s *UserStore) FindUserByEmail(ctx context.Context, email string) (*authentication.FlowUser, error) {
	u, err := s.FindByEmail(ctx, email)
	if err != nil || u == nil {
		return nil, err
	}
	return toFlowUser(u), nil
}

// FindUserByID implements authentication.FlowUserAdapter.
func (s *UserStore) FindUserByID(ctx context.Context, userID string) (*authentication.FlowUser, error) {
	u, err := s.FindByID(ctx, userID)
	if err != nil || u == nil {
		return nil, err
	}
	return toFlowUser(u), nil
}

// MarkEmailVerified implements authentication.FlowUserAdapter.
func (s *UserStore) MarkEmailVerified(ctx context.Context, userID string) error {
	id := strings.TrimSpace(userID)
	if id == "" {
		return ErrUserNotFound
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	_, err := s.table.UpdateAll(ctx, map[string]any{
		"email_verified_at": now,
		"updated_at":        now,
	}, map[string]any{"id": id})
	return err
}

// UpdatePasswordHash implements authentication.FlowUserAdapter.
func (s *UserStore) UpdatePasswordHash(ctx context.Context, userID, passwordHash string) error {
	id := strings.TrimSpace(userID)
	if id == "" {
		return ErrUserNotFound
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	_, err := s.table.UpdateAll(ctx, map[string]any{
		"password_hash": passwordHash,
		"updated_at":    now,
	}, map[string]any{"id": id})
	return err
}

// SetSuperAdminByEmail grants or revokes super-admin privileges on the existing
// user matching email. Intended solely for CLI provisioning commands.
func (s *UserStore) SetSuperAdminByEmail(ctx context.Context, email string, grant bool) error {
	_, err := s.setSuperAdminByEmail(ctx, email, grant)
	return err
}

func (s *UserStore) setSuperAdminByEmail(ctx context.Context, email string, grant bool) (string, error) {
	normalized := NormalizeEmail(email)
	if !isValidEmailAddress(normalized) {
		return "", fmt.Errorf("auth: invalid email address %q", email)
	}
	u, err := s.FindByEmail(ctx, normalized)
	if err != nil {
		return "", err
	}
	if u == nil {
		return "", ErrUserNotFound
	}
	if grant && !u.IsVerified() {
		return "", ErrEmailNotVerified
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	_, err = s.table.UpdateAll(ctx, map[string]any{
		"is_super_admin": grant,
		"updated_at":     now,
	}, map[string]any{"id": u.ID})
	if err != nil {
		return "", err
	}
	return u.ID, nil
}

// UpdatePassword validates newPassword against the password policy, hashes it
// using the configured PasswordHasher, and updates userID's stored hash.
func (s *UserStore) UpdatePassword(ctx context.Context, userID, newPassword string) error {
	if err := ValidatePassword(newPassword); err != nil {
		return err
	}
	hash, err := s.hasher.Hash(newPassword)
	if err != nil {
		return err
	}
	return s.UpdatePasswordHash(ctx, userID, hash)
}

// Register validates form input, enforces mass-assignment protections via
// User.Accessible() and explicit field assignment, hashes the password, and
// creates a new non-admin unverified user.
func (s *UserStore) Register(ctx context.Context, data map[string]any) (*User, map[string]string, error) {
	errs := map[string]string{}
	email := NormalizeEmail(mapString(data, "email"))
	name := strings.TrimSpace(mapString(data, "name"))
	password := mapString(data, "password")

	if !isValidEmailAddress(email) {
		errs["email"] = "Enter a valid email address."
	}
	if name == "" {
		errs["name"] = "Enter your name."
	} else if utf8.RuneCountInString(name) > 255 {
		errs["name"] = "Name must be 255 characters or fewer."
	}
	if err := ValidatePassword(password); err != nil {
		errs["password"] = err.Error()
	}
	if confirm, hasConfirm := data["password_confirm"]; hasConfirm {
		if cs, ok := confirm.(string); ok && cs != password {
			errs["password_confirm"] = "Passwords do not match."
		}
	}
	if len(errs) > 0 {
		return nil, errs, nil
	}

	hash, err := s.hasher.Hash(password)
	if err != nil {
		return nil, nil, err
	}

	existing, err := s.FindByEmail(ctx, email)
	if err != nil {
		return nil, nil, err
	}
	if existing != nil {
		errs["email"] = "An account with this email already exists."
		return nil, errs, ErrEmailTaken
	}

	u, err := s.table.NewEntity(ctx, map[string]any{
		"email": email,
		"name":  name,
	})
	if err != nil {
		return nil, nil, err
	}
	u.ID = utility.UUID()
	u.Email = email
	u.Name = name
	u.PasswordHash = hash
	u.EmailVerifiedAt = nil
	u.IsSuperAdmin = false

	saved, err := s.table.Save(ctx, u)
	if err != nil {
		if isUniqueEmailRace(ctx, s, email) {
			errs["email"] = "An account with this email already exists."
			return nil, errs, ErrEmailTaken
		}
		return nil, nil, err
	}
	if !saved {
		return nil, nil, errors.New("auth: failed to save user")
	}
	return u, nil, nil
}

// ValidatePassword checks password length and whitespace rules.
func ValidatePassword(password string) error {
	if strings.TrimSpace(password) == "" {
		return fmt.Errorf("password must be at least %d characters", MinPasswordLength)
	}
	if utf8.RuneCountInString(password) < MinPasswordLength {
		return fmt.Errorf("password must be at least %d characters", MinPasswordLength)
	}
	if len(password) > MaxPasswordLength {
		return fmt.Errorf("password must be at most %d bytes", MaxPasswordLength)
	}
	return nil
}

func isValidEmailAddress(email string) bool {
	if email == "" || len(email) > 255 || strings.ContainsAny(email, " \t\r\n<>;,") {
		return false
	}
	addr, err := mail.ParseAddress(email)
	if err != nil {
		return false
	}
	return strings.EqualFold(addr.Address, email) && strings.Contains(addr.Address, "@")
}

func isUniqueEmailRace(ctx context.Context, s *UserStore, email string) bool {
	existing, err := s.FindByEmail(ctx, email)
	return err == nil && existing != nil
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

func toFlowUser(u *User) *authentication.FlowUser {
	if u == nil {
		return nil
	}
	return &authentication.FlowUser{
		ID:            u.ID,
		Email:         u.Email,
		EmailVerified: u.IsVerified(),
	}
}

func utcNow() time.Time {
	return time.Now().UTC().Truncate(time.Microsecond)
}

type emailNormalizingResolver struct {
	inner authentication.Resolver
}

func newEmailNormalizingResolver(inner authentication.Resolver) authentication.Resolver {
	return &emailNormalizingResolver{inner: inner}
}

func (r *emailNormalizingResolver) Find(ctx context.Context, conditions map[string]any, joinType string) (any, error) {
	if len(conditions) > 0 {
		normalized := maps.Clone(conditions)
		for k, v := range normalized {
			if k == "email" || strings.HasSuffix(k, ".email") {
				if s, ok := v.(string); ok {
					normalized[k] = NormalizeEmail(s)
				}
			}
		}
		conditions = normalized
	}
	return r.inner.Find(ctx, conditions, joinType)
}

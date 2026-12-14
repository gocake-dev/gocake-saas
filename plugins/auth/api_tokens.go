package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gocake-dev/gocake/authentication"
	"github.com/gocake-dev/gocake/cakehttp"
)

const (
	// DefaultAPITokenTTL is the default lifetime for newly issued personal API tokens.
	DefaultAPITokenTTL = 90 * 24 * time.Hour

	// MaxAPITokenNameLength is the maximum character length for a personal API token name.
	MaxAPITokenNameLength = 100

	// MaxAPITokenTTLDays is the maximum lifetime in days accepted from the token creation form.
	MaxAPITokenTTLDays = 365

	apiTokenTimeLayout = "2006-01-02 15:04:05.000000"
)

var apiTokenTimeLayouts = []string{
	apiTokenTimeLayout,
	"2006-01-02 15:04:05.999999999",
	"2006-01-02 15:04:05",
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05.999999999",
	"2006-01-02T15:04:05",
}

// APITokenSummary describes an active personal API token for display in the UI.
// Neither raw tokens nor SHA-256 token hashes are ever stored or exposed here.
type APITokenSummary struct {
	ID           int64
	Name         string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	CreatedLabel string
	ExpiresLabel string
	RevokeURL    string
}

// TokenStoreIdentifier implements authentication.Identifier by verifying
// personal API tokens against GoCake's authentication.TokenStore and resolving
// the owning User record from UserStore.
type TokenStoreIdentifier struct {
	tokens func() (*authentication.TokenStore, error)
	users  *UserStore
	errors []string
}

var _ authentication.Identifier = (*TokenStoreIdentifier)(nil)

// NewTokenStoreIdentifier constructs a TokenStoreIdentifier backed by tokenStoreFn
// and users.
func NewTokenStoreIdentifier(tokenStoreFn func() (*authentication.TokenStore, error), users *UserStore) *TokenStoreIdentifier {
	if tokenStoreFn == nil {
		panic("auth: NewTokenStoreIdentifier requires a non-nil token store provider")
	}
	if users == nil {
		panic("auth: NewTokenStoreIdentifier requires a non-nil UserStore")
	}
	return &TokenStoreIdentifier{
		tokens: tokenStoreFn,
		users:  users,
	}
}

// Identify verifies credentials[authentication.CredentialToken] as a personal
// API token and returns the owning *User when valid, or nil, nil when missing,
// invalid, revoked, or expired.
func (t *TokenStoreIdentifier) Identify(ctx context.Context, credentials map[string]string) (any, error) {
	t.errors = nil
	rawToken := strings.TrimSpace(credentials[authentication.CredentialToken])
	if rawToken == "" {
		return nil, nil
	}
	store, err := t.tokens()
	if err != nil {
		return nil, err
	}
	tok, err := store.Verify(ctx, authentication.TokenPurposeAPIToken, rawToken)
	if err != nil {
		if errors.Is(err, authentication.ErrInvalidOrExpiredToken) {
			t.errors = []string{"Invalid or expired API token."}
			return nil, nil
		}
		return nil, err
	}
	user, err := t.users.FindByID(ctx, tok.UserID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		t.errors = []string{"API token user not found."}
		return nil, nil
	}
	return user, nil
}

// Errors returns diagnostic messages from the last Identify call.
func (t *TokenStoreIdentifier) Errors() []string {
	return slices.Clone(t.errors)
}

type bearerJSONAuthenticator struct {
	*authentication.TokenAuthenticator
}

var _ authentication.StatelessAuthenticator = (*bearerJSONAuthenticator)(nil)

func newBearerJSONAuthenticator(ident authentication.Identifier) *bearerJSONAuthenticator {
	return &bearerJSONAuthenticator{
		TokenAuthenticator: authentication.NewTokenAuthenticator(ident, authentication.TokenAuthenticatorConfig{
			Header:      "Authorization",
			TokenPrefix: "Bearer",
		}),
	}
}

func (b *bearerJSONAuthenticator) Authenticate(req *cakehttp.ServerRequest) (*authentication.Result, error) {
	if _, ok := extractBearerToken(req); !ok {
		return authentication.NewResult(nil, authentication.StatusFailureCredentialsMissing), nil
	}
	return b.TokenAuthenticator.Authenticate(req)
}

func (b *bearerJSONAuthenticator) UnauthorizedChallenge(_ *cakehttp.ServerRequest) error {
	headers := http.Header{}
	headers.Set("Content-Type", "application/json")
	headers.Set("WWW-Authenticate", `Bearer realm="api"`)
	headers.Set("Cache-Control", "no-store")
	return authentication.NewAuthenticationRequiredError(
		headers,
		`{"error":"unauthorized","message":"Valid Bearer API token required."}`,
		http.StatusUnauthorized,
	)
}

// HasBearerToken reports whether req carries a syntactically valid
// Authorization: Bearer <token> header.
func HasBearerToken(req *cakehttp.ServerRequest) bool {
	_, ok := extractBearerToken(req)
	return ok
}

// IsBearerAPIRequest reports whether req targets an /api/* path (without path
// traversal) and carries an Authorization: Bearer <token> header, used to
// exempt stateless API calls from browser CSRF and CrossOriginProtection checks.
func IsBearerAPIRequest(req *cakehttp.ServerRequest) bool {
	if req == nil {
		return false
	}
	return isAPIPath(req.Path()) && HasBearerToken(req)
}

func extractBearerToken(req *cakehttp.ServerRequest) (string, bool) {
	if req == nil {
		return "", false
	}
	raw := strings.TrimSpace(req.HeaderLine("Authorization"))
	if raw == "" {
		return "", false
	}
	scheme, rest, found := strings.Cut(raw, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(rest)
	if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
		return "", false
	}
	return tok, true
}

func isAPIPath(rawPath string) bool {
	if rawPath == "" || strings.ContainsAny(rawPath, "\\\r\n\x00") || strings.Contains(rawPath, "..") {
		return false
	}
	if !matchesAPIPrefix(rawPath) {
		return false
	}
	cleanedRaw := path.Clean(rawPath)
	if !matchesAPIPrefix(cleanedRaw) {
		return false
	}
	unescaped, err := url.PathUnescape(rawPath)
	if err != nil || strings.ContainsAny(unescaped, "\\\r\n\x00") || strings.Contains(unescaped, "..") {
		return false
	}
	return matchesAPIPrefix(path.Clean(unescaped))
}

func isDecodedAPIPath(rawPath string) bool {
	if rawPath == "" {
		return false
	}
	if matchesAPIPrefix(rawPath) || matchesAPIPrefix(path.Clean(rawPath)) {
		return true
	}
	unescaped, err := url.PathUnescape(rawPath)
	if err != nil {
		return false
	}
	return matchesAPIPrefix(unescaped) || matchesAPIPrefix(path.Clean(unescaped))
}

func matchesAPIPrefix(p string) bool {
	return p == "/api" || strings.HasPrefix(p, "/api/")
}

func (p *Plugin) apiTokenTTL() time.Duration {
	if p.cfg.APITokenTTL > 0 {
		return p.cfg.APITokenTTL
	}
	return DefaultAPITokenTTL
}

func (p *Plugin) createAPIToken(ctx context.Context, userID, name string, ttl time.Duration) (string, *authentication.AuthToken, error) {
	store, err := p.tokenStore()
	if err != nil {
		return "", nil, err
	}
	if ttl <= 0 {
		ttl = p.apiTokenTTL()
	}
	return store.Issue(ctx, userID, authentication.TokenPurposeAPIToken, ttl, map[string]any{
		"name": name,
	})
}

func (p *Plugin) listActiveAPITokens(ctx context.Context, userID string) ([]APITokenSummary, error) {
	uid := strings.TrimSpace(userID)
	if uid == "" {
		return nil, nil
	}
	conn, err := p.conn()
	if err != nil {
		return nil, err
	}
	qi := conn.QuoteIdentifier
	nowText := p.now().Format(apiTokenTimeLayout)
	query := fmt.Sprintf(
		"SELECT %s, %s, %s, %s FROM %s WHERE %s = ? AND %s = ? AND %s IS NULL AND %s > ? ORDER BY %s DESC, %s DESC",
		qi("id"), qi("metadata"), qi("created"), qi("expires_at"),
		qi(authentication.DefaultTokenTable),
		qi("user_id"), qi("purpose"), qi("used_at"), qi("expires_at"),
		qi("created"), qi("id"),
	)

	var out []APITokenSummary
	err = retrySQLiteBusy(ctx, conn, func() error {
		out = nil
		rows, qErr := conn.Query(ctx, query, uid, authentication.TokenPurposeAPIToken, nowText)
		if qErr != nil {
			return qErr
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var (
				id         int64
				meta       sql.NullString
				createdRaw any
				expiresRaw any
			)
			if sErr := rows.Scan(&id, &meta, &createdRaw, &expiresRaw); sErr != nil {
				return sErr
			}
			createdAt, err := parseTokenTimestamp(createdRaw)
			if err != nil {
				return err
			}
			expiresAt, err := parseTokenTimestamp(expiresRaw)
			if err != nil {
				return err
			}
			name := extractAPITokenName(meta)
			out = append(out, APITokenSummary{
				ID:           id,
				Name:         name,
				CreatedAt:    createdAt,
				ExpiresAt:    expiresAt,
				CreatedLabel: createdAt.UTC().Format("2006-01-02 15:04 UTC"),
				ExpiresLabel: expiresAt.UTC().Format("2006-01-02 15:04 UTC"),
				RevokeURL:    "/auth/tokens/" + strconv.FormatInt(id, 10) + "/revoke",
			})
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (p *Plugin) revokeAPIToken(ctx context.Context, userID string, tokenID int64) (bool, error) {
	uid := strings.TrimSpace(userID)
	if uid == "" || tokenID <= 0 {
		return false, nil
	}
	conn, err := p.conn()
	if err != nil {
		return false, err
	}
	qi := conn.QuoteIdentifier
	nowText := p.now().Format(apiTokenTimeLayout)
	query := fmt.Sprintf(
		"UPDATE %s SET %s = ? WHERE %s = ? AND %s = ? AND %s = ? AND %s IS NULL",
		qi(authentication.DefaultTokenTable),
		qi("used_at"),
		qi("id"), qi("user_id"), qi("purpose"), qi("used_at"),
	)

	var revoked bool
	err = retrySQLiteBusy(ctx, conn, func() error {
		revoked = false
		res, eErr := conn.Execute(ctx, query, nowText, tokenID, uid, authentication.TokenPurposeAPIToken)
		if eErr != nil {
			return eErr
		}
		n, aErr := res.RowsAffected()
		if aErr != nil {
			return aErr
		}
		revoked = n > 0
		return nil
	})
	return revoked, err
}

func extractAPITokenName(meta sql.NullString) string {
	if !meta.Valid || strings.TrimSpace(meta.String) == "" {
		return "API token"
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(meta.String), &decoded); err != nil {
		return "API token"
	}
	if name, ok := decoded["name"].(string); ok {
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			return trimmed
		}
	}
	return "API token"
}

func parseTokenTimestamp(v any) (time.Time, error) {
	if v == nil {
		return time.Time{}, nil
	}
	switch x := v.(type) {
	case time.Time:
		return x.UTC(), nil
	case []byte:
		return parseTokenTimestampString(string(x))
	case string:
		return parseTokenTimestampString(x)
	default:
		return time.Time{}, fmt.Errorf("auth: unexpected timestamp type %T", v)
	}
}

func parseTokenTimestampString(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "0000-00-00") {
		return time.Time{}, nil
	}
	for _, layout := range apiTokenTimeLayouts {
		if tm, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return tm.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("auth: cannot parse token timestamp %q", s)
}

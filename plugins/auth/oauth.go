package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/gocake-dev/gocake/authentication"
)

const (
	githubProviderName      = "github"
	githubOAuthPath         = "/auth/oauth/github"
	githubOAuthCallbackPath = "/auth/oauth/github/callback"
)

// ErrOAuthEmailRequired is returned when an OAuth2 provider profile omits a
// valid email address required for account provisioning.
var ErrOAuthEmailRequired = errors.New("auth: OAuth2 profile did not provide a valid email address")

// ErrOAuthEmailUnverified is returned when an OAuth2 provider profile has an
// unverified email address, which must never provision a new local account
// (prevents pre-hijacking before the true email owner resets/claims it).
var ErrOAuthEmailUnverified = errors.New("auth: OAuth2 provider email address must be verified")

type dynamicAccountLinker struct {
	plugin *Plugin
}

func (l *dynamicAccountLinker) LinkOrCreateUser(ctx context.Context, profile *authentication.OAuth2Profile) (any, error) {
	linker, err := l.plugin.accountLinker()
	if err != nil {
		return nil, err
	}
	return linker.LinkOrCreateUser(ctx, profile)
}

func (p *Plugin) accountLinker() (*authentication.SQLAccountLinker[User], error) {
	conn, err := p.conn()
	if err != nil {
		return nil, err
	}
	return authentication.NewSQLAccountLinker(authentication.SQLAccountLinkerConfig[User]{
		UsersTable:              p.usersTable,
		Connection:              conn,
		TableName:               UserIdentitiesTable,
		IDField:                 "id",
		EmailField:              "email",
		AutoLinkByVerifiedEmail: true,
		FindUserByID: func(ctx context.Context, userID any) (*User, error) {
			return p.users.FindByID(ctx, fmt.Sprint(userID))
		},
		FindUserByEmail: func(ctx context.Context, email string) (*User, error) {
			u, err := p.users.FindByEmail(ctx, email)
			if err != nil || u == nil {
				return nil, err
			}
			// Reject auto-linking into an existing unverified local account to
			// block pre-registration account hijacking in addition to GoCake's
			// unverified OAuth claim check.
			if !u.IsVerified() {
				return nil, fmt.Errorf("%w: existing account email is not verified", authentication.ErrUnverifiedEmailCollision)
			}
			return u, nil
		},
		CreateUser: func(_ context.Context, profile *authentication.OAuth2Profile) (*User, error) {
			email := NormalizeEmail(profile.Email)
			if !isValidEmailAddress(email) {
				return nil, ErrOAuthEmailRequired
			}
			if !profile.EmailVerified {
				return nil, ErrOAuthEmailUnverified
			}
			now := p.now()
			verifiedAt := &now
			// Sentinel non-bcrypt hash disables password login until a user sets
			// a password via password reset while satisfying NOT NULL constraints.
			return &User{
				Email:           email,
				PasswordHash:    "!",
				Name:            deriveOAuthUserName(profile.Name, email),
				EmailVerifiedAt: verifiedAt,
				IsSuperAdmin:    false,
			}, nil
		},
		Now: p.cfg.Now,
	})
}

func newOAuthClient(cfg Config, baseURL string, linker authentication.AccountLinker) (*authentication.OAuth2Client, error) {
	providers := buildOAuthProviders(cfg, baseURL)
	if len(providers) == 0 {
		return nil, nil
	}
	return authentication.NewOAuth2Client(authentication.OAuth2ClientConfig{
		Providers:  providers,
		Linker:     linker,
		HTTPClient: cfg.OAuthHTTPClient,
		Now:        cfg.Now,
		StateStore: cfg.OAuthStateStore,
	})
}

func buildOAuthProviders(cfg Config, baseURL string) []authentication.OAuth2Provider {
	providers := make([]authentication.OAuth2Provider, 0, len(cfg.OAuthProviders)+1)
	hasGitHub := false
	for _, prov := range cfg.OAuthProviders {
		cp := prov
		cp.Scopes = slices.Clone(prov.Scopes)
		if cp.Name == githubProviderName {
			hasGitHub = true
			if strings.TrimSpace(cp.RedirectURL) == "" {
				cp.RedirectURL = resolveGitHubRedirectURL(baseURL)
			}
		}
		providers = append(providers, cp)
	}
	if !hasGitHub {
		clientID, clientSecret := resolveGitHubCredentials(cfg)
		if clientID != "" {
			providers = append(providers, authentication.GitHubOAuth2Provider(
				clientID,
				clientSecret,
				resolveGitHubRedirectURL(baseURL),
			))
		}
	}
	return providers
}

func resolveGitHubCredentials(cfg Config) (clientID, clientSecret string) {
	clientID = strings.TrimSpace(cfg.GitHubClientID)
	if clientID == "" {
		clientID = strings.TrimSpace(os.Getenv("GITHUB_CLIENT_ID"))
	}
	clientSecret = strings.TrimSpace(cfg.GitHubClientSecret)
	if clientSecret == "" {
		clientSecret = strings.TrimSpace(os.Getenv("GITHUB_CLIENT_SECRET"))
	}
	return clientID, clientSecret
}

func (p *Plugin) deleteUserIdentities(ctx context.Context, userID string) error {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil
	}
	conn, err := p.conn()
	if err != nil {
		return err
	}
	_, err = conn.Execute(ctx, "DELETE FROM user_identities WHERE user_id = ?", userID)
	return err
}

func resolveGitHubRedirectURL(baseURL string) string {
	if base := strings.TrimRight(strings.TrimSpace(baseURL), "/"); base != "" {
		return base + githubOAuthCallbackPath
	}
	return githubOAuthCallbackPath
}

func deriveOAuthUserName(rawName, email string) string {
	name := strings.TrimSpace(rawName)
	if name == "" {
		if local, _, ok := strings.Cut(email, "@"); ok && local != "" {
			name = local
		} else {
			name = "GitHub User"
		}
	}
	return truncateRunes(name, 255)
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	count := 0
	for _, r := range s {
		if count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

func oauthErrorResponse(err error) (int, string) {
	if oe, ok := errors.AsType[*authentication.OAuth2Error](err); ok && oe.Code == "access_denied" {
		return http.StatusBadRequest, "GitHub sign-in was cancelled."
	}
	switch {
	case errors.Is(err, authentication.ErrUnverifiedEmailCollision),
		errors.Is(err, authentication.ErrEmailCollision):
		return http.StatusConflict, "An account with this email already exists and cannot be linked without verified email ownership."
	case errors.Is(err, ErrOAuthEmailUnverified):
		return http.StatusUnprocessableEntity, "Your GitHub account must have a verified email address to sign in."
	case errors.Is(err, ErrOAuthEmailRequired):
		return http.StatusUnprocessableEntity, "Your GitHub account must provide a valid email address to sign in."
	case errors.Is(err, authentication.ErrOAuth2TokenExchange),
		errors.Is(err, authentication.ErrOAuth2UserInfo):
		return http.StatusBadGateway, "Unable to complete GitHub sign-in right now. Please try again."
	default:
		return http.StatusBadRequest, "GitHub sign-in could not be verified. Please try again."
	}
}

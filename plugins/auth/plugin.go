package auth

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gocake-dev/gocake/authentication"
	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/core"
	"github.com/gocake-dev/gocake/database"
	"github.com/gocake-dev/gocake/datasource"
	"github.com/gocake-dev/gocake/jobs"
	"github.com/gocake-dev/gocake/mailer"
	"github.com/gocake-dev/gocake/migrations"
	"github.com/gocake-dev/gocake/orm"
	"github.com/gocake-dev/gocake/routing"
)

const (
	// PluginName is the canonical GoCake plugin name for plugins/auth.
	PluginName = "Auth"

	// PasswordResetRequestJobKind is the jobs kind used to process password
	// reset requests asynchronously so HTTP response latency does not leak
	// account existence.
	PasswordResetRequestJobKind = "auth.request_password_reset" //nolint:gosec // background job kind name, not a credential

	// SessionCleanupJobKind is the jobs kind used to prune expired rows from
	// the user_sessions table.
	SessionCleanupJobKind = "auth.prune_sessions"
)

// PasswordResetRequestPayload is the JSON payload enqueued for
// PasswordResetRequestJobKind jobs.
type PasswordResetRequestPayload struct {
	Email   string `json:"email"`
	BaseURL string `json:"base_url,omitempty"`
}

//go:embed templates
var embeddedTemplates embed.FS

// Config configures the authentication plugin constructed by New.
type Config struct {
	ConnectionName     string
	BaseURL            string
	FromEmail          string
	FromName           string
	Transport          mailer.Transport
	TransportFunc      func() mailer.Transport
	Logger             *slog.Logger
	Audit              AuditFunc
	PasswordHasher     authentication.PasswordHasher
	SessionTimeout     time.Duration
	VerifyTTL          time.Duration
	ResetTTL           time.Duration
	APITokenTTL        time.Duration
	Now                func() time.Time
	UseJobs            *bool
	GitHubClientID     string
	GitHubClientSecret string
	OAuthProviders     []authentication.OAuth2Provider
	OAuthHTTPClient    *http.Client
	OAuthStateStore    authentication.OAuth2StateStore
}

// Plugin implements GoCake's authentication plugin with email/password login,
// registration, email verification, password reset, GitHub OAuth2+PKCE,
// TokenStore-backed personal API tokens, and user-bound DB session invalidation.
type Plugin struct {
	*core.BasePlugin

	cfg         Config
	logger      *slog.Logger
	hasher      authentication.PasswordHasher
	usersTable  *orm.Table[User]
	users       *UserStore
	sessions    *UserSessionHandler
	oauthClient *authentication.OAuth2Client
	provider    authentication.ServiceProvider
	middleware  *authentication.Middleware

	mu            sync.RWMutex
	transport     mailer.Transport
	transportFunc func() mailer.Transport
	audit         AuditFunc
	jobQueue      *jobs.Queue
	jobsEnabled   atomic.Bool
}

var (
	_ core.Plugin               = (*Plugin)(nil)
	_ routing.RoutesPlugin      = (*Plugin)(nil)
	_ cakehttp.MiddlewarePlugin = (*Plugin)(nil)
	_ UserLookup                = (*Plugin)(nil)
)

// New constructs an auth Plugin with the given optional configuration.
func New(configs ...Config) *Plugin {
	var cfg Config
	if len(configs) > 0 {
		cfg = configs[0]
	}
	if strings.TrimSpace(cfg.ConnectionName) == "" {
		cfg.ConnectionName = "default"
	}
	if strings.TrimSpace(cfg.FromEmail) == "" {
		cfg.FromEmail = "noreply@example.com"
	}
	if strings.TrimSpace(cfg.FromName) == "" {
		cfg.FromName = "GoCake SaaS"
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	hasher := cfg.PasswordHasher
	if hasher == nil {
		hasher = authentication.DefaultPasswordHasher{}
	}

	usersTable := NewUsersTable(cfg.ConnectionName, cfg.Now)
	users := NewUserStore(usersTable, hasher, cfg.Now)

	var sessOpts []UserSessionOption
	if cfg.SessionTimeout > 0 {
		sessOpts = append(sessOpts, WithSessionTimeout(cfg.SessionTimeout))
	}
	if cfg.Now != nil {
		sessOpts = append(sessOpts, WithSessionClock(cfg.Now))
	}
	sessions := NewUserSessionHandler(cfg.ConnectionName, sessOpts...)

	webBaseProvider := authentication.NewWebProvider(usersTable, authentication.WebAuthConfig{
		LoginURL:          "/auth/login",
		UsernameField:     "email",
		FormUsernameField: "email",
		PasswordField:     "password_hash",
		FormPasswordField: "password",
		IDField:           "id",
		Redirect:          "/auth/login",
		QueryParam:        "redirect",
		PasswordHasher:    hasher,
	})
	webProvider := func(req *cakehttp.ServerRequest) *authentication.Service {
		svc := webBaseProvider(req)
		for _, a := range svc.Authenticators() {
			if pi, ok := a.Identifier().(*authentication.PasswordIdentifier); ok {
				pi.SetResolver(newEmailNormalizingResolver(pi.Resolver()))
			}
		}
		return svc
	}

	p := &Plugin{
		BasePlugin: core.NewBasePlugin(core.PluginOptions{
			Name: PluginName,
		}),
		cfg:           cfg,
		logger:        logger,
		hasher:        hasher,
		usersTable:    usersTable,
		users:         users,
		sessions:      sessions,
		transport:     cfg.Transport,
		transportFunc: cfg.TransportFunc,
		audit:         cfg.Audit,
	}
	if cfg.UseJobs != nil {
		p.jobsEnabled.Store(*cfg.UseJobs)
	}

	apiProvider := func(_ *cakehttp.ServerRequest) *authentication.Service {
		svc := authentication.NewService(authentication.ServiceConfig{})
		svc.AddAuthenticator(newBearerJSONAuthenticator(NewTokenStoreIdentifier(p.tokenStore, p.users)))
		return svc
	}
	prefixProvider := authentication.NewPrefixRouterProvider(map[string]authentication.ServiceProvider{
		"/api/": apiProvider,
		"/":     webProvider,
	})
	p.provider = func(req *cakehttp.ServerRequest) *authentication.Service {
		if req != nil && isDecodedAPIPath(req.Path()) {
			return apiProvider(req)
		}
		return prefixProvider(req)
	}
	p.middleware = authentication.NewMiddleware(p.provider)

	oauthClient, err := newOAuthClient(cfg, p.resolveBaseURL(), &dynamicAccountLinker{plugin: p})
	if err != nil {
		panic(fmt.Errorf("auth: configure OAuth2 client: %w", err))
	}
	p.oauthClient = oauthClient
	return p
}

// RegisterMigrations registers plugins/auth schema migrations on src.
func (p *Plugin) RegisterMigrations(src *migrations.Source) {
	RegisterMigrations(src)
}

// Templates returns the embedded templates filesystem for the Auth plugin.
func (p *Plugin) Templates() (string, fs.FS) {
	sub, err := fs.Sub(embeddedTemplates, "templates")
	if err != nil {
		panic(err)
	}
	return p.Name(), sub
}

// RegisterControllers registers Auth.Auth on factory.
func (p *Plugin) RegisterControllers(factory *controller.Factory) {
	factory.Register("Auth.Auth", func() controller.Controller {
		return &AuthController{plugin: p}
	})
}

// Routes connects the /auth/* and /dashboard routes.
func (p *Plugin) Routes(routes *routing.RouteBuilder) {
	b := routes.Scope("/", map[string]string{
		"plugin":     p.Name(),
		"controller": "Auth",
	}, func(authRoutes *routing.RouteBuilder) {
		authRoutes.Connect("/auth/register", map[string]string{"action": "register"}, routing.RouteOptions{
			Name:    "auth.register",
			Methods: []string{"GET", "POST"},
		})
		authRoutes.Connect("/auth/verify", map[string]string{"action": "verify"}, routing.RouteOptions{
			Name:    "auth.verify",
			Methods: []string{"GET", "POST"},
		})
		authRoutes.Connect("/auth/login", map[string]string{"action": "login"}, routing.RouteOptions{
			Name:    "auth.login",
			Methods: []string{"GET", "POST"},
		})
		authRoutes.Connect("/auth/oauth/github", map[string]string{"action": "oauthGitHub"}, routing.RouteOptions{
			Name:    "auth.oauth_github",
			Methods: []string{"GET"},
		})
		authRoutes.Connect("/auth/oauth/github/callback", map[string]string{"action": "oauthGitHubCallback"}, routing.RouteOptions{
			Name:    "auth.oauth_github_callback",
			Methods: []string{"GET"},
		})
		authRoutes.Connect("/auth/logout", map[string]string{"action": "logout"}, routing.RouteOptions{
			Name:    "auth.logout",
			Methods: []string{"POST"},
		})
		authRoutes.Connect("/auth/forgot-password", map[string]string{"action": "forgotPassword"}, routing.RouteOptions{
			Name:    "auth.forgot_password",
			Methods: []string{"GET", "POST"},
		})
		authRoutes.Connect("/auth/reset-password", map[string]string{"action": "resetPassword"}, routing.RouteOptions{
			Name:    "auth.reset_password",
			Methods: []string{"GET", "POST"},
		})
		authRoutes.Connect("/auth/resend-verification", map[string]string{"action": "resendVerification"}, routing.RouteOptions{
			Name:    "auth.resend_verification",
			Methods: []string{"POST"},
		})
		authRoutes.Connect("/auth/tokens", map[string]string{"action": "tokens"}, routing.RouteOptions{
			Name:    "auth.tokens",
			Methods: []string{"GET", "POST"},
		})
		authRoutes.Connect("/auth/tokens/{id}/revoke", map[string]string{"action": "revokeToken"}, routing.RouteOptions{
			Name:     "auth.tokens_revoke",
			Methods:  []string{"POST"},
			Patterns: map[string]string{"id": `[0-9]+`},
			Pass:     []string{"id"},
		})
		authRoutes.Connect("/dashboard", map[string]string{"action": "dashboard"}, routing.RouteOptions{
			Name:    "auth.dashboard",
			Methods: []string{"GET"},
		})
		authRoutes.Connect("/api/me", map[string]string{"action": "apiMe"}, routing.RouteOptions{
			Name:    "auth.api_me",
			Methods: []string{"GET"},
		})
	})
	_ = b
}

// Middleware attaches GoCake's authentication.Middleware to queue.
func (p *Plugin) Middleware(queue *cakehttp.MiddlewareQueue) *cakehttp.MiddlewareQueue {
	return queue.Add(cakehttp.MiddlewareFunc(func(req *cakehttp.ServerRequest, next cakehttp.Handler) (*cakehttp.Response, error) {
		resp, err := p.middleware.Process(req, next)
		if err != nil {
			return nil, err
		}
		// GoCake's challengeResponse copies AuthenticationRequiredError.Headers via
		// Header().Add onto cakehttp.NewResponse(), leaving text/html; charset=UTF-8
		// ahead of application/json. Collapse it back down so JSON 401s carry only
		// Content-Type: application/json.
		if resp != nil && resp.StatusCode() == http.StatusUnauthorized {
			if cts := resp.Header().Values("Content-Type"); len(cts) > 1 && slices.Contains(cts, "application/json") {
				_ = resp.SetType("application/json")
			}
		}
		return resp, nil
	}))
}

// RegisterJobs registers async auth email delivery, async password-reset
// request handling, token pruning, and session cleanup jobs, plus hourly
// token and session cleanup cron schedules when sched is non-nil.
func (p *Plugin) RegisterJobs(q *jobs.Queue, reg *jobs.Registry, sched *jobs.Scheduler) error {
	if p.cfg.UseJobs == nil || *p.cfg.UseJobs {
		p.jobsEnabled.Store(true)
		if q != nil {
			p.mu.Lock()
			p.jobQueue = q
			p.mu.Unlock()
		}
	}
	if reg != nil {
		if !reg.Has(authentication.FlowEmailJobKind) {
			authentication.RegisterFlowEmailJob(reg, p.deliverFlowEmail)
		}
		if !reg.Has(PasswordResetRequestJobKind) {
			jobs.Register(reg, PasswordResetRequestJobKind, func(ctx context.Context, payload PasswordResetRequestPayload) error {
				flows, err := p.flowService(payload.BaseURL)
				if err != nil {
					return err
				}
				if err := flows.RequestPasswordReset(ctx, payload.Email); err != nil {
					if errors.Is(err, authentication.ErrInvalidEmail) {
						return jobs.Discard(err)
					}
					return err
				}
				return nil
			})
		}
		if !reg.Has(authentication.TokenCleanupJobKind) {
			jobs.Register(reg, authentication.TokenCleanupJobKind, func(ctx context.Context, _ struct{}) error {
				store, err := p.tokenStore()
				if err != nil {
					return err
				}
				_, err = store.PruneExpired(ctx)
				return err
			})
		}
		if !reg.Has(SessionCleanupJobKind) {
			jobs.Register(reg, SessionCleanupJobKind, func(ctx context.Context, _ struct{}) error {
				_, err := p.sessions.GC(ctx, p.sessions.getTimeout())
				return err
			})
		}
	}
	if sched != nil {
		if err := sched.Schedule("auth.prune_tokens", "0 * * * *", authentication.TokenCleanupJobKind, struct{}{}); err != nil {
			return fmt.Errorf("auth: schedule token cleanup: %w", err)
		}
		if err := sched.Schedule("auth.prune_sessions", "0 * * * *", SessionCleanupJobKind, struct{}{}); err != nil {
			return fmt.Errorf("auth: schedule session cleanup: %w", err)
		}
	}
	return nil
}

// RequireAuth returns a middleware that rejects unauthenticated requests with
// authentication.ErrUnauthenticated so authentication.Middleware redirects
// browser requests to /auth/login.
func (p *Plugin) RequireAuth() cakehttp.Middleware {
	return cakehttp.MiddlewareFunc(func(req *cakehttp.ServerRequest, next cakehttp.Handler) (*cakehttp.Response, error) {
		if _, ok := CurrentUserIDFromRequest(req); !ok {
			return nil, authentication.ErrUnauthenticated
		}
		return next.Handle(req)
	})
}

// SessionHandler returns the user-bound database session handler.
func (p *Plugin) SessionHandler() *UserSessionHandler { return p.sessions }

// Users returns the typed *orm.Table[User].
func (p *Plugin) Users() *orm.Table[User] { return p.usersTable }

// UserStore returns the UserStore backing authentication flows.
func (p *Plugin) UserStore() *UserStore { return p.users }

// GitHubOAuthEnabled reports whether GitHub OAuth2 login is configured.
func (p *Plugin) GitHubOAuthEnabled() bool {
	if p.oauthClient == nil {
		return false
	}
	_, ok := p.oauthClient.Provider(githubProviderName)
	return ok
}

func (p *Plugin) now() time.Time {
	if p.cfg.Now != nil {
		return p.cfg.Now().UTC().Truncate(time.Microsecond)
	}
	return utcNow()
}

// SetTransport sets the mailer transport used by verification and reset emails.
func (p *Plugin) SetTransport(tr mailer.Transport) {
	p.mu.Lock()
	p.transport = tr
	p.mu.Unlock()
}

// SetAudit sets the optional audit callback invoked on auth lifecycle events.
func (p *Plugin) SetAudit(fn AuditFunc) {
	p.mu.Lock()
	p.audit = fn
	p.mu.Unlock()
}

// EmailByID implements UserLookup.
func (p *Plugin) EmailByID(ctx context.Context, userID string) (string, error) {
	u, err := p.users.FindByID(ctx, userID)
	if err != nil {
		return "", err
	}
	if u == nil {
		return "", ErrUserNotFound
	}
	return u.Email, nil
}

// IDByVerifiedEmail implements UserLookup, rejecting unverified accounts.
func (p *Plugin) IDByVerifiedEmail(ctx context.Context, email string) (string, error) {
	u, err := p.users.FindByEmail(ctx, email)
	if err != nil {
		return "", err
	}
	if u == nil {
		return "", ErrUserNotFound
	}
	if !u.IsVerified() {
		return "", ErrEmailNotVerified
	}
	return u.ID, nil
}

// IsSuperAdmin implements UserLookup.
func (p *Plugin) IsSuperAdmin(ctx context.Context, userID string) (bool, error) {
	u, err := p.users.FindByID(ctx, userID)
	if err != nil {
		return false, err
	}
	if u == nil {
		return false, ErrUserNotFound
	}
	return u.IsSuperAdmin, nil
}

// SetSuperAdminByEmail grants or revokes super-admin privileges for the user
// matching email. When revoking privileges, all active direct and impersonating
// sessions for that user are immediately invalidated.
func (p *Plugin) SetSuperAdminByEmail(ctx context.Context, email string, grant bool) error {
	uid, err := p.users.setSuperAdminByEmail(ctx, email, grant)
	if err != nil {
		return err
	}
	if !grant && p.sessions != nil && uid != "" {
		return p.sessions.InvalidateUserSessions(ctx, uid)
	}
	return nil
}

func (p *Plugin) conn() (*database.Connection, error) {
	raw, err := datasource.Get(p.cfg.ConnectionName)
	if err != nil {
		return nil, err
	}
	conn, ok := raw.(*database.Connection)
	if !ok || conn == nil {
		return nil, fmt.Errorf("auth: datasource %q is not a *database.Connection", p.cfg.ConnectionName)
	}
	return conn, nil
}

func (p *Plugin) tokenStore() (*authentication.TokenStore, error) {
	conn, err := p.conn()
	if err != nil {
		return nil, err
	}
	var opts []authentication.TokenStoreOption
	if p.cfg.Now != nil {
		opts = append(opts, authentication.WithTokenClock(p.cfg.Now))
	}
	return authentication.NewTokenStore(conn, opts...), nil
}

func (p *Plugin) resolveTransport() mailer.Transport {
	p.mu.RLock()
	fn := p.transportFunc
	tr := p.transport
	p.mu.RUnlock()
	if fn != nil {
		if resolved := fn(); resolved != nil {
			return resolved
		}
	}
	return tr
}

func (p *Plugin) getJobQueue() *jobs.Queue {
	p.mu.RLock()
	q := p.jobQueue
	p.mu.RUnlock()
	return q
}

func (p *Plugin) resolveBaseURL() string {
	if b := strings.TrimSpace(p.cfg.BaseURL); b != "" {
		return b
	}
	if b := strings.TrimSpace(routing.FullBaseURL()); b != "" {
		return b
	}
	if b, ok := core.AppConfig().Read("App.fullBaseUrl").(string); ok {
		return strings.TrimSpace(b)
	}
	return ""
}

func (p *Plugin) flowService(baseURLOverride ...string) (*authentication.FlowService, error) {
	store, err := p.tokenStore()
	if err != nil {
		return nil, err
	}
	return p.flowServiceWithTokenStore(store, baseURLOverride...)
}

func (p *Plugin) flowServiceWithTokenStore(store *authentication.TokenStore, baseURLOverride ...string) (*authentication.FlowService, error) {
	conn, err := p.conn()
	if err != nil {
		return nil, err
	}
	baseURL := strings.TrimSpace(p.cfg.BaseURL)
	if baseURL == "" && len(baseURLOverride) > 0 {
		baseURL = strings.TrimSpace(baseURLOverride[0])
	}
	var queue *jobs.Queue
	if p.jobsEnabled.Load() {
		if q := p.getJobQueue(); q != nil {
			queue = q
		} else {
			queue = jobs.NewQueue(conn)
		}
	}
	return authentication.NewFlowService(authentication.FlowConfig{
		Tokens:             store,
		Users:              p.users,
		PasswordHasher:     p.hasher,
		PasswordMinLength:  MinPasswordLength,
		SessionInvalidator: p.sessions,
		Transport:          p.resolveTransport(),
		FromEmail:          p.cfg.FromEmail,
		FromName:           p.cfg.FromName,
		Queue:              queue,
		BaseURL:            baseURL,
		VerifyPath:         "/auth/verify",
		ResetPath:          "/auth/reset-password",
		VerifyTTL:          p.cfg.VerifyTTL,
		ResetTTL:           p.cfg.ResetTTL,
		Logger:             p.logger,
	}), nil
}

func (p *Plugin) sendAuthEmail(ctx context.Context, payload authentication.FlowEmailPayload) error {
	if q := p.getJobQueue(); q != nil {
		_, err := q.Enqueue(ctx, authentication.FlowEmailJobKind, payload)
		return err
	}
	if p.jobsEnabled.Load() {
		conn, err := p.conn()
		if err != nil {
			return err
		}
		_, err = jobs.NewQueue(conn).Enqueue(ctx, authentication.FlowEmailJobKind, payload)
		return err
	}
	return p.deliverFlowEmail(ctx, payload)
}

func (p *Plugin) deliverFlowEmail(ctx context.Context, payload authentication.FlowEmailPayload) error {
	tr := p.resolveTransport()
	if tr == nil {
		return authentication.ErrMissingMailer
	}
	m, err := mailer.New()
	if err != nil {
		return err
	}
	if _, err := m.SetTransport(tr); err != nil {
		return err
	}
	if p.cfg.FromEmail != "" {
		if p.cfg.FromName != "" {
			if _, err := m.SetFrom(p.cfg.FromEmail, p.cfg.FromName); err != nil {
				return err
			}
		} else {
			if _, err := m.SetFrom(p.cfg.FromEmail); err != nil {
				return err
			}
		}
	}
	if _, err := m.SetTo(payload.To); err != nil {
		return err
	}
	m.SetSubject(payload.Subject)
	if payload.HTMLBody != "" {
		if _, err := m.SetEmailFormat(mailer.MessageBoth); err != nil {
			return err
		}
		if _, err := m.SetBodyHtml(payload.HTMLBody); err != nil {
			return err
		}
	}
	if payload.TextBody != "" {
		if _, err := m.SetBodyText(payload.TextBody); err != nil {
			return err
		}
	}
	if payload.HTMLBody != "" {
		_, err = tr.Send(ctx, m.GetMessage())
		return err
	}
	_, err = m.Deliver(ctx, payload.TextBody)
	return err
}

func (p *Plugin) emitAudit(ctx context.Context, actorID, verb, object string, meta map[string]any) {
	p.mu.RLock()
	fn := p.audit
	p.mu.RUnlock()
	if fn == nil {
		return
	}
	if err := fn(ctx, "", actorID, verb, object, meta); err != nil && !errors.Is(err, context.Canceled) {
		p.logger.ErrorContext(ctx, "auth: audit callback failed", "verb", verb, "error", err)
	}
}

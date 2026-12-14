package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gocake-dev/gocake/authentication"
	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/controller"
	"github.com/gocake-dev/gocake/event"
)

// AuthController handles browser authentication, email verification, password
// reset, and the authenticated dashboard landing page.
type AuthController struct {
	controller.BaseController
	plugin *Plugin
	auth   *authentication.Component
}

// Initialize configures the request authentication component and public actions.
func (c *AuthController) Initialize() error {
	comp, err := authentication.NewComponent(c, authentication.ComponentConfig{
		LogoutRedirect: "/auth/login",
	})
	if err != nil {
		return err
	}
	comp.AllowUnauthenticated("register", "verify", "login", "logout", "forgotPassword", "resetPassword", "oauthGitHub", "oauthGitHubCallback")
	c.auth = comp
	return nil
}

// BeforeFilter dispatches authentication lifecycle events and enforces identity
// checks on protected actions such as dashboard and resendVerification.
func (c *AuthController) BeforeFilter(ctx context.Context) error {
	if err := c.auth.BeforeFilter(ctx); err != nil {
		return err
	}
	return c.auth.CheckIdentity()
}

// BeforeRender ensures csrfToken is available to Auth templates even when
// mounted outside internal/app's custom view class.
func (c *AuthController) BeforeRender(_ context.Context, _ *event.Event) error {
	if req := c.Request(); req != nil && !c.ViewBuilder().HasVar(cakehttp.CsrfAttribute) {
		if tok, ok := req.Attribute(cakehttp.CsrfAttribute); ok && tok != nil {
			c.Set(cakehttp.CsrfAttribute, tok)
		}
	}
	return nil
}

// Register handles GET /auth/register and POST /auth/register.
func (c *AuthController) Register(ctx context.Context) error {
	if c.auth.Identity() != nil {
		return c.Redirect("/dashboard")
	}
	c.Set("errors", map[string]string{})
	if !c.Request().IsMethod(http.MethodPost) {
		c.Set("email", "")
		c.Set("name", "")
		return nil
	}

	body := c.Request().ParsedBody()
	email := NormalizeEmail(mapString(body, "email"))
	name := strings.TrimSpace(mapString(body, "name"))
	c.Set("email", email)
	c.Set("name", name)

	user, fieldErrs, err := c.plugin.users.Register(ctx, body)
	if err != nil {
		if errors.Is(err, ErrEmailAlreadyExists) {
			c.sendExistingAccountNotice(ctx, email)
			c.plugin.emitAudit(ctx, "", "auth.register_duplicate", "email", map[string]any{"email": email})
			c.Flash().Info(registerNeutralFlash)
			return c.Redirect("/auth/login")
		}
		return err
	}
	if len(fieldErrs) > 0 {
		c.Set("errors", fieldErrs)
		c.Flash().Error("Please fix the errors below and try again.")
		c.Response().SetStatus(http.StatusUnprocessableEntity)
		return nil
	}

	flows, err := c.plugin.flowService()
	if err != nil {
		return err
	}
	if err := flows.RequestEmailVerification(ctx, user.ID, user.Email); err != nil {
		c.plugin.logger.ErrorContext(ctx, "auth: failed to queue verification email", "user_id", user.ID, "error", err)
	}
	c.plugin.emitAudit(WithUserID(ctx, user.ID), user.ID, "auth.register", "user:"+user.ID, map[string]any{"email": user.Email})
	c.Flash().Info(registerNeutralFlash)
	return c.Redirect("/auth/login")
}

const registerNeutralFlash = "If your details are valid, check your email for next steps."

func (c *AuthController) sendExistingAccountNotice(ctx context.Context, email string) {
	loginURL := "/auth/login"
	forgotURL := "/auth/forgot-password"
	if base := strings.TrimRight(c.plugin.resolveBaseURL(), "/"); base != "" {
		loginURL = base + loginURL
		forgotURL = base + forgotURL
	}
	payload := authentication.FlowEmailPayload{
		To:      email,
		Subject: "Registration attempt for your account",
		TextBody: "Someone tried to register with your email address.\n\n" +
			"If this was you, sign in at " + loginURL + " or reset your password at " + forgotURL + ".\n\n" +
			"If you did not make this request, you can safely ignore this message.",
	}
	if err := c.plugin.sendAuthEmail(ctx, payload); err != nil {
		c.plugin.logger.ErrorContext(ctx, "auth: failed to queue existing-account notice email", "error", err)
	}
}

// Verify handles GET /auth/verify?token=... (confirmation page only) and POST /auth/verify.
func (c *AuthController) Verify(ctx context.Context) error {
	setNoStore(c.Response())
	token := strings.TrimSpace(c.Request().Query().Get("token"))
	if !c.Request().IsMethod(http.MethodPost) {
		c.Set("token", token)
		return nil
	}

	if bodyTok := strings.TrimSpace(mapString(c.Request().ParsedBody(), "token")); bodyTok != "" {
		token = bodyTok
	}
	if token == "" {
		c.Set("token", "")
		c.Flash().Error("Verification token is required.")
		c.Response().SetStatus(http.StatusUnprocessableEntity)
		return nil
	}

	store, err := c.plugin.tokenStore()
	if err != nil {
		return err
	}
	tok, err := store.Verify(ctx, authentication.TokenPurposeEmailVerify, token)
	if err != nil {
		if errors.Is(err, authentication.ErrInvalidOrExpiredToken) {
			c.Set("token", "")
			c.Flash().Error("Verification link is invalid or has expired.")
			c.Response().SetStatus(http.StatusBadRequest)
			return nil
		}
		return err
	}
	flows, err := c.plugin.flowServiceWithTokenStore(store)
	if err != nil {
		return err
	}
	if err := flows.ConfirmEmailVerification(ctx, token); err != nil {
		if errors.Is(err, authentication.ErrInvalidOrExpiredToken) {
			c.Set("token", "")
			c.Flash().Error("Verification link is invalid or has expired.")
			c.Response().SetStatus(http.StatusBadRequest)
			return nil
		}
		return err
	}

	verifiedUserID := tok.UserID
	c.plugin.emitAudit(WithUserID(ctx, verifiedUserID), verifiedUserID, "auth.verify_email", "user:"+verifiedUserID, nil)
	c.Flash().Success("Your email address has been verified.")
	if sessionUserID, _ := CurrentUserIDFromRequest(c.Request()); sessionUserID != "" {
		return c.Redirect("/dashboard")
	}
	return c.Redirect("/auth/login")
}

// Login handles GET /auth/login and POST /auth/login.
func (c *AuthController) Login(ctx context.Context) error {
	target := c.auth.LoginRedirect("/dashboard")
	safeRedirect := c.auth.Service().LoginRedirect(c.Request())
	c.Set("loginAction", loginActionURL(safeRedirect))
	c.Set("email", NormalizeEmail(mapString(c.Request().ParsedBody(), "email")))
	c.Set("githubEnabled", c.plugin.GitHubOAuthEnabled())
	c.Set("githubOAuthURL", githubOAuthLoginURL(safeRedirect))
	c.Set("oauthError", "")

	if !c.Request().IsMethod(http.MethodPost) {
		if c.auth.Identity() != nil {
			return c.Redirect(target)
		}
		return nil
	}

	res := c.auth.Result()
	if res == nil || !res.IsValid() {
		c.Flash().Error("Invalid email or password.")
		c.Response().SetStatus(http.StatusUnauthorized)
		return nil
	}

	if _, fromSession := c.auth.Service().AuthenticationProvider().(*authentication.PrimaryKeySessionAuthenticator); fromSession {
		return c.Redirect(target)
	}

	uid, _ := CurrentUserIDFromRequest(c.Request())
	if pi, ok := c.auth.Service().IdentificationProvider().(*authentication.PasswordIdentifier); ok && pi.NeedsPasswordRehash() && uid != "" {
		if rawPW := mapString(c.Request().ParsedBody(), "password"); rawPW != "" {
			if err := c.plugin.users.UpdatePassword(ctx, uid, rawPW); err != nil {
				c.plugin.logger.ErrorContext(ctx, "auth: password rehash failed", "user_id", uid, "error", err)
			}
		}
	}

	c.plugin.emitAudit(WithUserID(ctx, uid), uid, "auth.login", "user:"+uid, nil)
	c.Flash().Success("Signed in successfully.")
	return c.Redirect(target)
}

// Logout handles POST /auth/logout.
func (c *AuthController) Logout(ctx context.Context) error {
	if err := c.Request().AllowMethod(http.MethodPost); err != nil {
		return err
	}
	uid, hasUser := CurrentUserIDFromRequest(c.Request())
	if sess := c.Request().Session(); sess != nil {
		sess.Delete("AuthImpersonate")
	}
	target, err := c.auth.Logout()
	if err != nil {
		return err
	}
	if hasUser {
		c.plugin.emitAudit(WithUserID(ctx, uid), uid, "auth.logout", "user:"+uid, nil)
	}
	c.Flash().Info("You have been signed out.")
	return c.Redirect(target)
}

// ForgotPassword handles GET /auth/forgot-password and POST /auth/forgot-password.
func (c *AuthController) ForgotPassword(ctx context.Context) error {
	if !c.Request().IsMethod(http.MethodPost) {
		c.Set("email", "")
		return nil
	}
	email := NormalizeEmail(mapString(c.Request().ParsedBody(), "email"))
	c.Set("email", email)
	if !isValidEmailAddress(email) {
		c.Flash().Error("Enter a valid email address.")
		c.Response().SetStatus(http.StatusUnprocessableEntity)
		return nil
	}

	if q := c.plugin.getJobQueue(); q != nil {
		if _, err := q.Enqueue(ctx, PasswordResetRequestJobKind, PasswordResetRequestPayload{
			Email:   email,
			BaseURL: c.plugin.resolveBaseURL(),
		}); err != nil {
			return err
		}
	} else {
		flows, err := c.plugin.flowService()
		if err != nil {
			return err
		}
		if err := flows.RequestPasswordReset(ctx, email); err != nil {
			if errors.Is(err, authentication.ErrInvalidEmail) {
				c.Flash().Error("Enter a valid email address.")
				c.Response().SetStatus(http.StatusUnprocessableEntity)
				return nil
			}
			return err
		}
	}

	c.plugin.emitAudit(ctx, "", "auth.password_reset_requested", "email", map[string]any{"email": email})
	c.Flash().Info("If an account exists for that email address, we have sent password reset instructions.")
	return c.Redirect("/auth/login")
}

// ResetPassword handles GET /auth/reset-password and POST /auth/reset-password.
func (c *AuthController) ResetPassword(ctx context.Context) error {
	setNoStore(c.Response())
	token := strings.TrimSpace(c.Request().Query().Get("token"))
	if !c.Request().IsMethod(http.MethodPost) {
		c.Set("token", token)
		return nil
	}

	body := c.Request().ParsedBody()
	if bodyTok := strings.TrimSpace(mapString(body, "token")); bodyTok != "" {
		token = bodyTok
	}
	c.Set("token", token)

	password := mapString(body, "password")
	if confirm, hasConfirm := body["password_confirm"].(string); hasConfirm && confirm != password {
		c.Flash().Error("Passwords do not match.")
		c.Response().SetStatus(http.StatusUnprocessableEntity)
		return nil
	}
	if err := ValidatePassword(password); err != nil {
		c.Flash().Error(err.Error())
		c.Response().SetStatus(http.StatusUnprocessableEntity)
		return nil
	}

	store, err := c.plugin.tokenStore()
	if err != nil {
		return err
	}
	var resetUserID string
	if tok, verr := store.Verify(ctx, authentication.TokenPurposePasswordReset, token); verr == nil && tok != nil {
		resetUserID = tok.UserID
	}
	flows, err := c.plugin.flowServiceWithTokenStore(store, "")
	if err != nil {
		return err
	}
	if err := flows.CompletePasswordReset(ctx, token, password); err != nil {
		switch {
		case errors.Is(err, authentication.ErrInvalidPassword), errors.Is(err, authentication.ErrPasswordTooLong):
			c.Flash().Error(err.Error())
			c.Response().SetStatus(http.StatusUnprocessableEntity)
			return nil
		case errors.Is(err, authentication.ErrInvalidOrExpiredToken):
			c.Flash().Error("Password reset link is invalid or has expired.")
			c.Response().SetStatus(http.StatusBadRequest)
			return nil
		default:
			return err
		}
	}

	if resetUserID != "" {
		if derr := c.plugin.deleteUserIdentities(ctx, resetUserID); derr != nil {
			c.plugin.logger.Error("auth: failed to unlink OAuth identities on password reset", "user_id", resetUserID, "error", derr)
		}
	}

	if _, err := c.auth.Logout(); err != nil {
		return err
	}
	auditObject := "password_reset"
	if resetUserID != "" {
		auditObject = "user:" + resetUserID
	}
	c.plugin.emitAudit(WithUserID(ctx, resetUserID), resetUserID, "auth.password_reset_completed", auditObject, nil)
	c.Flash().Success("Your password has been reset. Please sign in.")
	return c.Redirect("/auth/login")
}

// ResendVerification handles POST /auth/resend-verification for the signed-in user.
func (c *AuthController) ResendVerification(ctx context.Context) error {
	if err := c.Request().AllowMethod(http.MethodPost); err != nil {
		return err
	}
	user, ok := c.currentUser()
	if !ok {
		return authentication.ErrUnauthenticated
	}
	if user.IsVerified() {
		c.Flash().Info("Your email address is already verified.")
		return c.Redirect("/dashboard")
	}

	flows, err := c.plugin.flowService()
	if err != nil {
		return err
	}
	if err := flows.RequestEmailVerification(ctx, user.ID, user.Email); err != nil {
		return err
	}
	c.plugin.emitAudit(WithUserID(ctx, user.ID), user.ID, "auth.verify_email_requested", "user:"+user.ID, map[string]any{"email": user.Email})
	c.Flash().Success("Verification email sent. Check your inbox.")
	return c.Redirect("/dashboard")
}

// OauthGitHub handles GET /auth/oauth/github to initiate GitHub OAuth2+PKCE login.
func (c *AuthController) OauthGitHub(_ context.Context) error {
	setNoStore(c.Response())
	if err := c.Request().AllowMethod(http.MethodGet); err != nil {
		return err
	}
	if !c.plugin.GitHubOAuthEnabled() {
		return notFoundNoStoreError("GitHub OAuth2 is not configured.")
	}
	authURL, err := c.plugin.oauthClient.BeginAuth(c.Request(), c.Response(), githubProviderName)
	if err != nil {
		return err
	}
	return c.Redirect(authURL)
}

// OauthGitHubCallback handles GET /auth/oauth/github/callback to validate state,
// exchange the PKCE code, link/create the local user, and rotate the session ID.
func (c *AuthController) OauthGitHubCallback(ctx context.Context) error {
	setNoStore(c.Response())
	if err := c.Request().AllowMethod(http.MethodGet); err != nil {
		return err
	}
	if !c.plugin.GitHubOAuthEnabled() {
		return notFoundNoStoreError("GitHub OAuth2 is not configured.")
	}
	cbRes, err := c.plugin.oauthClient.HandleCallback(ctx, c.Request(), c.Response(), githubProviderName)
	if err != nil {
		status, msg := oauthErrorResponse(err)
		c.plugin.logger.WarnContext(ctx, "auth: GitHub OAuth2 callback rejected", "status", status, "error", err)
		c.plugin.emitAudit(ctx, "", "auth.oauth_failed", "provider:"+githubProviderName, map[string]any{
			"provider": githubProviderName,
			"status":   status,
		})
		return c.renderOAuthLoginError(ctx, status, msg)
	}
	if cbRes == nil || cbRes.Result == nil || !cbRes.IsValid() {
		c.plugin.emitAudit(ctx, "", "auth.oauth_failed", "provider:"+githubProviderName, map[string]any{
			"provider": githubProviderName,
			"status":   http.StatusUnauthorized,
		})
		return c.renderOAuthLoginError(ctx, http.StatusUnauthorized, "GitHub sign-in could not be completed.")
	}
	user, ok := cbRes.Data().(*User)
	if !ok || user == nil || strings.TrimSpace(user.ID) == "" {
		return c.renderOAuthLoginError(ctx, http.StatusUnauthorized, "GitHub sign-in could not be completed.")
	}
	if err := c.auth.SetIdentity(user); err != nil {
		return err
	}
	c.plugin.emitAudit(WithUserID(ctx, user.ID), user.ID, "auth.oauth_login", "user:"+user.ID, map[string]any{
		"provider": githubProviderName,
	})
	c.Flash().Success("Signed in with GitHub.")
	target := cbRes.Redirect
	if target == "" {
		target = "/dashboard"
	}
	return c.Redirect(target)
}

func (c *AuthController) renderOAuthLoginError(ctx context.Context, status int, msg string) error {
	// Render the login template directly without touching c.Flash() so failed
	// OAuth callbacks never mint an anonymous session cookie.
	c.Set("loginAction", "/auth/login")
	c.Set("email", "")
	c.Set("githubEnabled", c.plugin.GitHubOAuthEnabled())
	c.Set("githubOAuthURL", githubOAuthPath)
	c.Set("oauthError", msg)
	c.Response().SetStatus(status)
	return c.Render(ctx, "login")
}

// Tokens handles GET /auth/tokens and POST /auth/tokens for managing personal API tokens.
func (c *AuthController) Tokens(ctx context.Context) error {
	setNoStore(c.Response())
	user, ok := c.currentUser()
	if !ok {
		return authentication.ErrUnauthenticated
	}

	defaultDays := max(int(c.plugin.apiTokenTTL()/(24*time.Hour)), 1)
	c.Set("errors", map[string]string{})
	c.Set("tokenName", "")
	c.Set("expiresInDays", strconv.Itoa(defaultDays))
	c.Set("newToken", "")
	c.Set("newTokenName", "")

	if c.Request().IsMethod(http.MethodPost) {
		if isImpersonatingSession(c.Request()) {
			return httpNoStoreError(http.StatusForbidden, "API tokens cannot be modified while impersonating another user.")
		}
		body := c.Request().ParsedBody()
		name := strings.TrimSpace(mapString(body, "name"))
		c.Set("tokenName", name)

		fieldErrs := map[string]string{}
		if name == "" {
			fieldErrs["name"] = "Enter a token name."
		} else if utf8.RuneCountInString(name) > MaxAPITokenNameLength {
			fieldErrs["name"] = fmt.Sprintf("Token name must be %d characters or fewer.", MaxAPITokenNameLength)
		}

		ttl := c.plugin.apiTokenTTL()
		if rawDays := strings.TrimSpace(mapString(body, "expires_in_days")); rawDays != "" {
			c.Set("expiresInDays", rawDays)
			days, convErr := strconv.Atoi(rawDays)
			if convErr != nil || days < 1 || days > MaxAPITokenTTLDays {
				fieldErrs["expires_in_days"] = fmt.Sprintf("Expiration must be between 1 and %d days.", MaxAPITokenTTLDays)
			} else {
				ttl = time.Duration(days) * 24 * time.Hour
			}
		}

		if len(fieldErrs) > 0 {
			c.Set("errors", fieldErrs)
			c.Flash().Error("Please fix the errors below and try again.")
			c.Response().SetStatus(http.StatusUnprocessableEntity)
		} else {
			rawToken, tok, err := c.plugin.createAPIToken(ctx, user.ID, name, ttl)
			if err != nil {
				return err
			}
			c.plugin.emitAudit(WithUserID(ctx, user.ID), user.ID, "auth.api_token_created", fmt.Sprintf("api_token:%d", tok.ID), map[string]any{
				"name": name,
			})
			c.Set("newToken", rawToken)
			c.Set("newTokenName", name)
			c.Set("tokenName", "")
			c.Response().SetStatus(http.StatusCreated)
		}
	}

	tokens, err := c.plugin.listActiveAPITokens(ctx, user.ID)
	if err != nil {
		return err
	}
	c.Set("tokens", tokens)
	return nil
}

// RevokeToken handles POST /auth/tokens/{id}/revoke for the signed-in token owner.
func (c *AuthController) RevokeToken(ctx context.Context, id string) error {
	setNoStore(c.Response())
	if err := c.Request().AllowMethod(http.MethodPost); err != nil {
		return err
	}
	user, ok := c.currentUser()
	if !ok {
		return authentication.ErrUnauthenticated
	}
	if isImpersonatingSession(c.Request()) {
		return httpNoStoreError(http.StatusForbidden, "API tokens cannot be modified while impersonating another user.")
	}
	tokenID, err := strconv.ParseInt(strings.TrimSpace(id), 10, 64)
	if err != nil || tokenID <= 0 {
		return notFoundNoStoreError("API token not found.")
	}
	revoked, err := c.plugin.revokeAPIToken(ctx, user.ID, tokenID)
	if err != nil {
		return err
	}
	if !revoked {
		return notFoundNoStoreError("API token not found.")
	}
	c.plugin.emitAudit(WithUserID(ctx, user.ID), user.ID, "auth.api_token_revoked", fmt.Sprintf("api_token:%d", tokenID), nil)
	c.Flash().Success("API token revoked.")
	return c.Redirect("/auth/tokens")
}

// ApiMe handles GET /api/me using stateless Bearer token authentication only.
func (c *AuthController) ApiMe(_ context.Context) error {
	setNoStore(c.Response())
	if err := c.Request().AllowMethod(http.MethodGet); err != nil {
		return err
	}
	if _, ok := c.auth.Service().AuthenticationProvider().(*bearerJSONAuthenticator); !ok {
		return c.writeUnauthorizedJSON()
	}
	user, ok := c.currentUser()
	if !ok {
		return c.writeUnauthorizedJSON()
	}
	payload := struct {
		ID            string `json:"id"`
		Email         string `json:"email"`
		Name          string `json:"name"`
		EmailVerified bool   `json:"email_verified"`
	}{
		ID:            user.ID,
		Email:         user.Email,
		Name:          user.Name,
		EmailVerified: user.IsVerified(),
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	c.DisableAutoRender()
	if err := c.Response().SetType("application/json"); err != nil {
		return err
	}
	c.Response().SetBody(string(encoded))
	return nil
}

func (c *AuthController) writeUnauthorizedJSON() error {
	c.DisableAutoRender()
	setNoStore(c.Response())
	c.Response().SetStatus(http.StatusUnauthorized)
	c.Response().Header().Set("WWW-Authenticate", `Bearer realm="api"`)
	if err := c.Response().SetType("application/json"); err != nil {
		return err
	}
	c.Response().SetBody(`{"error":"unauthorized","message":"Valid Bearer API token required."}`)
	return nil
}

// Dashboard handles GET /dashboard for authenticated users.
func (c *AuthController) Dashboard(_ context.Context) error {
	user, ok := c.currentUser()
	if !ok {
		return authentication.ErrUnauthenticated
	}
	c.Set("user", user)
	c.Set("verified", user.IsVerified())
	return nil
}

func (c *AuthController) currentUser() (*User, bool) {
	ident := c.auth.Identity()
	if ident == nil {
		return nil, false
	}
	u, ok := ident.OriginalData().(*User)
	return u, ok && u != nil
}

func loginActionURL(safeRedirect string) string {
	if safeRedirect == "" {
		return "/auth/login"
	}
	return "/auth/login?redirect=" + url.QueryEscape(safeRedirect)
}

func githubOAuthLoginURL(safeRedirect string) string {
	if safeRedirect == "" {
		return githubOAuthPath
	}
	return githubOAuthPath + "?redirect=" + url.QueryEscape(safeRedirect)
}

func isImpersonatingSession(req *cakehttp.ServerRequest) bool {
	if req == nil || req.Session() == nil {
		return false
	}
	raw := req.Session().Read("AuthImpersonate")
	if raw == nil {
		return false
	}
	s := strings.TrimSpace(fmt.Sprint(raw))
	return s != "" && s != "<nil>"
}

func setNoStore(resp *cakehttp.Response) {
	if resp != nil {
		resp.Header().Set("Cache-Control", "no-store")
	}
}

func httpNoStoreError(code int, msg string) *cakehttp.HTTPError {
	err := cakehttp.NewHTTPError(code, msg)
	err.Headers = http.Header{"Cache-Control": {"no-store"}}
	return err
}

func notFoundNoStoreError(msg string) *cakehttp.HTTPError {
	return httpNoStoreError(http.StatusNotFound, msg)
}

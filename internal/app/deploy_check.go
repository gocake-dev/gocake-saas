package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/gocake-dev/gocake/cakehttp"
	"github.com/gocake-dev/gocake/console"
	"github.com/gocake-dev/gocake/deploy"
	"github.com/gocake-dev/gocake/mailer"
)

type deployCheckCommand struct {
	console.BaseCommand
	app *Application
}

func (c *deployCheckCommand) Description() string {
	return "Verify production deployment invariants before release."
}

func (c *deployCheckCommand) BuildOptionParser(p *console.OptionParser) *console.OptionParser {
	return p.SetDescription(c.Description()).AddOptions(
		console.OptionConfig{
			Name:    "strict",
			Boolean: true,
			Help:    "Fail on warning-level checks such as debug or memory mailer transport.",
		},
		console.OptionConfig{
			Name:    "json",
			Boolean: true,
			Help:    "Print the preflight check report as JSON.",
		},
	)
}

func (c *deployCheckCommand) Execute(ctx context.Context, args *console.Arguments, io *console.ConsoleIo) (int, error) {
	strict, err := args.BooleanOption("strict")
	if err != nil {
		return console.CodeError, err
	}
	jsonOut, err := args.BooleanOption("json")
	if err != nil {
		return console.CodeError, err
	}

	opts := deploy.CheckOptions{
		Strict: strict,
	}
	if c.app != nil {
		opts.MigrationSource = c.app.migrations
		if c.app.customMailer && c.app.mailerTransport != nil {
			opts.TransportFactory = c.app.transportFactory
		} else if mailURL := strings.TrimSpace(os.Getenv("MAILER_URL")); mailURL != "" {
			opts.MailerTransport = mailURL
		} else {
			// Derive transport strictly from MAILER_URL so standalone
			// MAILER_TRANSPORT / EMAIL_TRANSPORT overrides never mask a missing DSN.
			opts.MailerTransport = "debug"
		}
	}

	report := deploy.Check(ctx, opts)
	if c.app != nil {
		report.Items = append(report.Items, c.app.saasDeployChecks(os.LookupEnv)...)
	}
	ok := report.OK(strict)

	if jsonOut {
		payload := struct {
			OK     bool               `json:"ok"`
			Strict bool               `json:"strict"`
			Items  []deploy.CheckItem `json:"items"`
		}{
			OK:     ok,
			Strict: strict,
			Items:  report.Items,
		}
		data, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return console.CodeError, err
		}
		io.SetOutputAs(console.Raw)
		io.Out(string(data))
	} else {
		if err := renderDeployCheckReport(io, report, strict); err != nil {
			return console.CodeError, err
		}
	}

	if !ok {
		return console.CodeError, nil
	}
	return console.CodeSuccess, nil
}

func (a *Application) saasDeployChecks(lookup func(string) (string, bool)) []deploy.CheckItem {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	return []deploy.CheckItem{
		a.checkMailerURL(lookup),
		a.checkBillingProvider(),
		checkGitHubOAuthEnv(lookup),
		checkMailFromEnv(lookup),
		checkProxyTrustEnv(lookup),
	}
}

func (a *Application) checkMailerURL(lookup func(string) (string, bool)) deploy.CheckItem {
	if a != nil && a.customMailer && a.mailerTransport != nil {
		return deploy.CheckItem{
			Name:    "mailer_url",
			Status:  deploy.StatusPass,
			Message: "Custom mailer transport configured explicitly",
		}
	}
	raw, ok := lookup("MAILER_URL")
	mailURL := strings.TrimSpace(raw)
	if !ok || mailURL == "" {
		if a != nil && a.mailerConfigErr != nil {
			return deploy.CheckItem{
				Name:        "mailer_url",
				Status:      deploy.StatusFail,
				Message:     a.mailerConfigErr.Error(),
				Remediation: "Set MAILER_URL to a valid GoCake mailer DSN (e.g. smtp://user:pass@smtp.example.com:587?tls=true).",
			}
		}
		return deploy.CheckItem{
			Name:    "mailer_url",
			Status:  deploy.StatusSkip,
			Message: "Skipped MAILER_URL validation because MAILER_URL is not set",
		}
	}
	if a != nil && a.mailerConfigErr != nil {
		return deploy.CheckItem{
			Name:        "mailer_url",
			Status:      deploy.StatusFail,
			Message:     a.mailerConfigErr.Error(),
			Remediation: "Set MAILER_URL to a valid supported mailer DSN (smtp://, resend://, sendgrid://, postmark://, or mail://).",
		}
	}
	if err := validateMailerDSN(mailURL); err != nil {
		return deploy.CheckItem{
			Name:        "mailer_url",
			Status:      deploy.StatusFail,
			Message:     err.Error(),
			Remediation: "Set MAILER_URL to a valid supported mailer DSN (smtp://, resend://, sendgrid://, postmark://, or mail://).",
		}
	}
	scheme, _, _ := strings.Cut(mailURL, "://")
	return deploy.CheckItem{
		Name:    "mailer_url",
		Status:  deploy.StatusPass,
		Message: fmt.Sprintf("MAILER_URL is valid (scheme: %s)", strings.ToLower(strings.TrimSpace(scheme))),
	}
}

func (a *Application) checkBillingProvider() deploy.CheckItem {
	if a == nil || a.billingPlugin == nil {
		return deploy.CheckItem{
			Name:    "billing_provider",
			Status:  deploy.StatusSkip,
			Message: "Billing plugin is not mounted",
		}
	}
	if err := a.billingPlugin.ValidateProductionConfig(false); err != nil {
		return deploy.CheckItem{
			Name:        "billing_provider",
			Status:      deploy.StatusFail,
			Message:     err.Error(),
			Remediation: "Configure STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET, STRIPE_PRICE_PRO, STRIPE_PRICE_TEAM, and an https:// STRIPE_API_BASE_URL (if set) before deploying.",
		}
	}
	providerName := "custom"
	if prov := a.billingPlugin.Provider(); prov != nil && strings.TrimSpace(prov.Name()) != "" {
		providerName = prov.Name()
	}
	return deploy.CheckItem{
		Name:    "billing_provider",
		Status:  deploy.StatusPass,
		Message: fmt.Sprintf("Billing provider configured (%s)", providerName),
	}
}

func checkGitHubOAuthEnv(lookup func(string) (string, bool)) deploy.CheckItem {
	idRaw, _ := lookup("GITHUB_CLIENT_ID")
	secretRaw, _ := lookup("GITHUB_CLIENT_SECRET")
	hasID := strings.TrimSpace(idRaw) != ""
	hasSecret := strings.TrimSpace(secretRaw) != ""

	switch {
	case !hasID && !hasSecret:
		return deploy.CheckItem{
			Name:    "github_oauth",
			Status:  deploy.StatusPass,
			Message: "GitHub OAuth is disabled (GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET unset)",
		}
	case hasID && hasSecret:
		return deploy.CheckItem{
			Name:    "github_oauth",
			Status:  deploy.StatusPass,
			Message: "GitHub OAuth is configured",
		}
	case hasID:
		return deploy.CheckItem{
			Name:        "github_oauth",
			Status:      deploy.StatusWarn,
			Message:     "GITHUB_CLIENT_ID is set without GITHUB_CLIENT_SECRET",
			Remediation: "Set GITHUB_CLIENT_SECRET for GitHub OAuth Apps (or unset GITHUB_CLIENT_ID if OAuth is unused).",
		}
	default:
		return deploy.CheckItem{
			Name:        "github_oauth",
			Status:      deploy.StatusFail,
			Message:     "GITHUB_CLIENT_SECRET is set without GITHUB_CLIENT_ID",
			Remediation: "Set GITHUB_CLIENT_ID alongside GITHUB_CLIENT_SECRET, or unset both to disable GitHub OAuth.",
		}
	}
}

func checkMailFromEnv(lookup func(string) (string, bool)) deploy.CheckItem {
	raw, ok := lookup("MAIL_FROM")
	trimmed := strings.TrimSpace(raw)
	if !ok || trimmed == "" {
		return deploy.CheckItem{
			Name:        "mail_from",
			Status:      deploy.StatusWarn,
			Message:     "MAIL_FROM is unset (defaulting to noreply@example.com)",
			Remediation: "Set MAIL_FROM to a verified sender email address on your sending domain (e.g. noreply@yourdomain.com).",
		}
	}
	msg, err := mailer.NewMessage()
	if err != nil {
		return deploy.CheckItem{
			Name:        "mail_from",
			Status:      deploy.StatusFail,
			Message:     fmt.Sprintf("MAIL_FROM check failed: %v", err),
			Remediation: "Set MAIL_FROM to a valid sender email address (e.g. noreply@example.com).",
		}
	}
	if _, err := msg.SetFrom(trimmed); err != nil {
		return deploy.CheckItem{
			Name:        "mail_from",
			Status:      deploy.StatusFail,
			Message:     fmt.Sprintf("MAIL_FROM is invalid: %v", err),
			Remediation: "Set MAIL_FROM to a valid sender email address (e.g. noreply@example.com).",
		}
	}
	return deploy.CheckItem{
		Name:    "mail_from",
		Status:  deploy.StatusPass,
		Message: fmt.Sprintf("MAIL_FROM is set (%s)", trimmed),
	}
}

func checkProxyTrustEnv(lookup func(string) (string, bool)) deploy.CheckItem {
	trustedRaw, hasTrusted := lookup(defaultTrustedProxyLookups)
	trusted := strings.TrimSpace(trustedRaw)
	if hasTrusted && trusted != "" {
		prefixes, err := cakehttp.ParseTrustedProxies(trusted)
		if err != nil {
			return deploy.CheckItem{
				Name:        "proxy_trust",
				Status:      deploy.StatusFail,
				Message:     fmt.Sprintf("TRUSTED_PROXIES is invalid: %v", err),
				Remediation: "Set TRUSTED_PROXIES to a comma-separated list of reverse-proxy IPs or CIDRs (e.g. 172.16.0.0/12,fdaa::/16 on Fly.io).",
			}
		}
		return deploy.CheckItem{
			Name:    "proxy_trust",
			Status:  deploy.StatusPass,
			Message: fmt.Sprintf("TRUSTED_PROXIES configured (%d prefix(es))", len(prefixes)),
		}
	}

	trustProxyRaw, hasTrustProxy := lookup("TRUST_PROXY")
	trustProxyStr := strings.TrimSpace(trustProxyRaw)
	if hasTrustProxy && trustProxyStr != "" {
		enabled, err := strconv.ParseBool(trustProxyStr)
		if err != nil {
			return deploy.CheckItem{
				Name:        "proxy_trust",
				Status:      deploy.StatusFail,
				Message:     fmt.Sprintf("TRUST_PROXY is invalid: %v", err),
				Remediation: "Prefer setting TRUSTED_PROXIES to explicit reverse-proxy CIDRs instead of blanket TRUST_PROXY.",
			}
		}
		if enabled {
			return deploy.CheckItem{
				Name:        "proxy_trust",
				Status:      deploy.StatusWarn,
				Message:     "TRUST_PROXY=true without TRUSTED_PROXIES trusts X-Forwarded-* headers from any peer",
				Remediation: "Set TRUSTED_PROXIES to your reverse proxy's explicit IP/CIDR list (e.g. 172.16.0.0/12,fdaa::/16 on Fly.io).",
			}
		}
	}

	return deploy.CheckItem{
		Name:        "proxy_trust",
		Status:      deploy.StatusWarn,
		Message:     "TRUSTED_PROXIES is unset (behind a reverse proxy, all clients will share a single auth rate-limit bucket)",
		Remediation: "Set TRUSTED_PROXIES to your reverse proxy's explicit IP/CIDR list (e.g. 172.16.0.0/12,fdaa::/16 on Fly.io).",
	}
}

func renderDeployCheckReport(io *console.ConsoleIo, report deploy.CheckReport, strict bool) error {
	rows := make([][]string, 0, len(report.Items)+1)
	rows = append(rows, []string{"Check", "Status", "Message"})
	var remediations []string
	for _, item := range report.Items {
		rows = append(rows, []string{item.Name, styledDeployStatus(item.Status), item.Message})
		if item.Remediation != "" && (item.Status == deploy.StatusFail || item.Status == deploy.StatusWarn) {
			remediations = append(remediations, fmt.Sprintf("  %s: %s", item.Name, item.Remediation))
		}
	}
	if err := console.NewTableHelper(io).Output(rows); err != nil {
		return err
	}
	if len(remediations) > 0 {
		io.Out()
		io.Out("<comment>Remediation:</comment>")
		for _, line := range remediations {
			io.Out(line)
		}
	}
	io.Out()
	if report.OK(strict) {
		io.Success("All production preflight checks passed.")
	} else {
		io.Error("Production preflight checks failed.")
	}
	return nil
}

func styledDeployStatus(status deploy.CheckStatus) string {
	switch status {
	case deploy.StatusPass:
		return "<success>PASS</success>"
	case deploy.StatusWarn:
		return "<warning>WARN</warning>"
	case deploy.StatusFail:
		return "<error>FAIL</error>"
	case deploy.StatusSkip:
		return "<comment>SKIP</comment>"
	default:
		return strings.ToUpper(string(status))
	}
}

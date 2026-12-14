package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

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
		a.checkBillingProvider(),
		checkGitHubOAuthEnv(lookup),
		checkMailFromEnv(lookup),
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
			Remediation: "Configure STRIPE_SECRET_KEY and STRIPE_WEBHOOK_SECRET (plus STRIPE_PRICE_PRO / STRIPE_PRICE_TEAM) before deploying.",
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
			Name:    "mail_from",
			Status:  deploy.StatusPass,
			Message: "MAIL_FROM is unset (defaulting to noreply@example.com)",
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

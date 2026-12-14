package activity

import (
	"context"
	"fmt"
	"html"
	"net/mail"
	"strings"

	"github.com/gocake-dev/gocake/core"
	"github.com/gocake-dev/gocake/jobs"
	"github.com/gocake-dev/gocake/mailer"
	"github.com/gocake-dev/gocake/routing"
)

// RunDailyDigest queries recent events for each workspace returned by
// Config.WorkspaceDigestTargets and enqueues (or delivers) HTML+text digest
// emails to workspace owners and admins, skipping workspaces with zero events.
func (p *Plugin) RunDailyDigest(ctx context.Context) error {
	if p.cfg.WorkspaceDigestTargets == nil {
		return nil
	}
	targets, err := p.cfg.WorkspaceDigestTargets(ctx)
	if err != nil {
		return fmt.Errorf("activity: load digest targets: %w", err)
	}
	if len(targets) == 0 {
		return nil
	}

	since := p.now().Add(-p.digestWindow())
	limit := p.digestLimit()

	for _, ws := range targets {
		wsID := SanitizeField(ws.ID)
		if wsID == "" {
			continue
		}
		recipients := sanitizeRecipients(ws.Recipients)
		if len(recipients) == 0 {
			continue
		}
		events, err := p.store.ListSince(ctx, wsID, since, limit)
		if err != nil {
			return fmt.Errorf("activity: list digest events for %s: %w", wsID, err)
		}
		if len(events) == 0 {
			continue
		}

		msg, err := p.buildDigestMessage(ws, recipients, events)
		if err != nil {
			return err
		}
		if err := p.dispatchDigestMessage(ctx, msg); err != nil {
			return err
		}
	}
	return nil
}

func (p *Plugin) dispatchDigestMessage(ctx context.Context, msg *mailer.Message) error {
	if q := p.resolveJobQueue(); q != nil {
		_, err := mailer.DeliverLater(ctx, q, msg)
		return err
	}
	if p.cfg.UseJobs == nil || *p.cfg.UseJobs {
		conn, err := p.conn()
		if err == nil {
			_, err = mailer.DeliverLater(ctx, jobs.NewQueue(conn), msg)
			return err
		}
	}
	if tr := p.resolveTransport(); tr != nil {
		_, err := tr.Send(ctx, msg)
		return err
	}
	return ErrMissingMailer
}

func (p *Plugin) buildDigestMessage(ws DigestWorkspace, recipients []string, events []ActivityEvent) (*mailer.Message, error) {
	msg, err := mailer.NewMessage()
	if err != nil {
		return nil, err
	}
	fromEmail := SanitizeField(p.cfg.FromEmail)
	fromName := SanitizeField(p.cfg.FromName)
	if fromEmail != "" {
		if fromName != "" {
			if _, err := msg.SetFrom(fromEmail, fromName); err != nil {
				return nil, err
			}
		} else if _, err := msg.SetFrom(fromEmail); err != nil {
			return nil, err
		}
	}

	toAddrs := make([]mailer.Address, 0, len(recipients))
	for _, rcpt := range recipients {
		toAddrs = append(toAddrs, mailer.Address{Email: rcpt})
	}
	if _, err := msg.SetToAddresses(toAddrs...); err != nil {
		return nil, err
	}

	wsName := SanitizeField(ws.Name)
	wsSlug := SanitizeField(ws.Slug)
	if wsName == "" {
		wsName = wsSlug
	}
	if wsName == "" {
		wsName = SanitizeField(ws.ID)
	}

	msg.SetSubject(fmt.Sprintf("[%s] Daily activity digest (%d events)", wsName, len(events)))
	if _, err := msg.SetEmailFormat(mailer.MessageBoth); err != nil {
		return nil, err
	}

	activityURL := p.digestActivityURL(wsSlug)
	textBody, htmlBody := formatDigestBodies(wsName, activityURL, events)
	if _, err := msg.SetBody(map[string]string{
		mailer.MessageText: textBody,
		mailer.MessageHTML: htmlBody,
	}); err != nil {
		return nil, err
	}
	return msg, nil
}

func (p *Plugin) digestActivityURL(slug string) string {
	if slug == "" {
		return ""
	}
	rel := "/w/" + slug + "/activity"
	if base := p.resolveBaseURL(); base != "" {
		return base + rel
	}
	return rel
}

func (p *Plugin) resolveBaseURL() string {
	if b := strings.TrimSpace(p.cfg.BaseURL); b != "" {
		return strings.TrimRight(b, "/")
	}
	if b := strings.TrimSpace(routing.FullBaseURL()); b != "" {
		return strings.TrimRight(b, "/")
	}
	if b, ok := core.AppConfig().Read("App.fullBaseUrl").(string); ok && strings.TrimSpace(b) != "" {
		return strings.TrimRight(strings.TrimSpace(b), "/")
	}
	return ""
}

func formatDigestBodies(wsName, activityURL string, events []ActivityEvent) (string, string) {
	var text strings.Builder
	fmt.Fprintf(&text, "Daily activity digest for %s (%d events in the last 24 hours):\n\n", wsName, len(events))

	var htmlBuf strings.Builder
	fmt.Fprintf(&htmlBuf,
		`<h2>Daily activity digest for %s</h2><p>%d events recorded in the last 24 hours.</p><table><thead><tr><th>Time (UTC)</th><th>Event</th><th>Actor</th><th>Object</th><th>Details</th></tr></thead><tbody>`,
		html.EscapeString(wsName),
		len(events),
	)

	for _, ev := range events {
		ts := ev.CreatedAt.UTC().Format("2006-01-02 15:04:05")
		verb := SanitizeField(ev.Verb)
		actor := SanitizeField(ev.ActorID)
		if actor == "" {
			actor = "system"
		}
		object := SanitizeField(ev.Object)
		summary := FormatMetaSummary(ev.MetaJSON)

		fmt.Fprintf(&text, "- %s UTC | %s | actor=%s | object=%s", ts, verb, actor, object)
		if summary != "" {
			fmt.Fprintf(&text, " | %s", summary)
		}
		text.WriteByte('\n')

		fmt.Fprintf(&htmlBuf,
			`<tr><td>%s UTC</td><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>`,
			html.EscapeString(ts),
			html.EscapeString(verb),
			html.EscapeString(actor),
			html.EscapeString(object),
			html.EscapeString(summary),
		)
	}

	htmlBuf.WriteString(`</tbody></table>`)
	if activityURL != "" {
		fmt.Fprintf(&text, "\nView full workspace activity log: %s\n", activityURL)
		fmt.Fprintf(&htmlBuf, `<p><a href="%s">Open workspace activity log</a></p>`, html.EscapeString(activityURL))
	}
	return text.String(), htmlBuf.String()
}

func sanitizeRecipients(raw []string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		if strings.ContainsAny(r, "\r\n\x00") {
			continue
		}
		email := strings.ToLower(strings.TrimSpace(r))
		if email == "" || len(email) > 255 {
			continue
		}
		addr, err := mail.ParseAddress(email)
		if err != nil || !strings.EqualFold(addr.Address, email) || !strings.Contains(addr.Address, "@") {
			continue
		}
		if _, dup := seen[email]; dup {
			continue
		}
		seen[email] = struct{}{}
		out = append(out, email)
	}
	return out
}

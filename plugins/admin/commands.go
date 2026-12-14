package admin

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/gocake-dev/gocake/console"
)

type superAdminCommand struct {
	console.BaseCommand
	plugin *Plugin
	grant  bool
}

func (c *superAdminCommand) Description() string {
	if c.grant {
		return "Grant super-admin privileges to an existing user account by email."
	}
	return "Revoke super-admin privileges from an existing user account by email."
}

func (c *superAdminCommand) BuildOptionParser(p *console.OptionParser) *console.OptionParser {
	return p.SetDescription(c.Description()).AddArgument(console.ArgumentConfig{
		Name:     "email",
		Help:     "Email address of the existing user account.",
		Required: true,
	})
}

func (c *superAdminCommand) Execute(ctx context.Context, args *console.Arguments, io *console.ConsoleIo) (int, error) {
	email, err := args.Argument("email")
	if err != nil {
		return console.CodeError, err
	}
	trimmed := strings.ToLower(strings.TrimSpace(email))
	if trimmed == "" || !strings.Contains(trimmed, "@") {
		io.Error(fmt.Sprintf("Invalid email address %q.", email))
		return console.CodeError, nil
	}
	if c.plugin == nil || c.plugin.cfg.SetSuperAdminByEmail == nil {
		err := errors.New("admin: super-admin provisioning callback is not configured")
		io.Error(err.Error())
		return console.CodeError, err
	}

	if err := c.plugin.cfg.SetSuperAdminByEmail(ctx, trimmed, c.grant); err != nil {
		io.Error(err.Error())
		return console.CodeError, err
	}

	verb := "admin.super_admin_revoked"
	msg := fmt.Sprintf("Revoked super-admin from %s.", trimmed)
	if c.grant {
		verb = "admin.super_admin_granted"
		msg = fmt.Sprintf("Granted super-admin to %s.", trimmed)
	}
	c.plugin.emitAudit(ctx, "", verb, "email:"+trimmed, map[string]any{
		"email": trimmed,
		"grant": c.grant,
	})
	io.Success(msg)
	return console.CodeSuccess, nil
}

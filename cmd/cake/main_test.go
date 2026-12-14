package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gocake-dev/gocake/command"
	"github.com/gocake-dev/gocake/console"
	"github.com/gocake-dev/gocake/console/consoletest"
	"github.com/gocake-dev/gocake/datasource"
)

func TestCakeCLICommands(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cli.sqlite")
	datasource.Drop("default")
	t.Setenv("DATABASE_URL", "sqlite:///"+dbPath)
	t.Setenv("SECURITY_SALT", "a8f3e9c1b4d7025f6a8c3e1b9d4f7a2c5e8b0d3f6a9c1e4b7d0f3a6c9e2b5d8f")
	t.Cleanup(func() { datasource.Drop("default") })

	runCmd := func(args ...string) string {
		t.Helper()
		datasource.Drop("default")
		out := consoletest.NewStubOutput()
		errOut := consoletest.NewStubOutput()
		cio := console.NewConsoleIo(out, errOut, nil)
		code, err := run(context.Background(), append([]string{"cake"}, args...), cio)
		if err != nil || code != console.CodeSuccess {
			t.Fatalf("cake %s: code=%d err=%v out=%s errOut=%s", strings.Join(args, " "), code, err, out.Output(), errOut.Output())
		}
		return out.Output()
	}

	routesOut := runCmd("routes")
	if !strings.Contains(routesOut, "/") || !strings.Contains(routesOut, "Home") ||
		!strings.Contains(routesOut, "/auth/login") || !strings.Contains(routesOut, "/dashboard") ||
		!strings.Contains(routesOut, "/auth/oauth/github") || !strings.Contains(routesOut, "/auth/tokens") ||
		!strings.Contains(routesOut, "/api/me") {
		t.Fatalf("unexpected routes output:\n%s", routesOut)
	}

	migrateOut := runCmd("migrations", "migrate", "--no-lock")
	for _, wantMig := range []string{
		"CreateJobsTable",
		"CreateRealtimeEventsTable",
		"AuthCreateUsersTable",
		"AuthCreateTokensTable",
		"AuthCreateUserSessionsTable",
		"AuthCreateUserIdentitiesTable",
		"AuthAddSessionImpersonatorID",
		"TenancyCreateWorkspacesTable",
		"TenancyCreateMembershipsTable",
		"TenancyCreateWorkspaceInvitesTable",
		"ActivityCreateEventsTable",
		"BillingCreateSubscriptionsTable",
		"BillingCreateEventsTable",
	} {
		if !strings.Contains(migrateOut, wantMig) {
			t.Fatalf("unexpected migrate output (missing %s):\n%s", wantMig, migrateOut)
		}
	}

	inspectJSON := runCmd("inspect", "--json")
	var report command.InspectReport
	if err := json.Unmarshal([]byte(inspectJSON), &report); err != nil {
		t.Fatalf("inspect --json invalid JSON: %v\n%s", err, inspectJSON)
	}
	if !report.App.HasRoutes || !report.App.HasControllers || !report.App.HasMigrations {
		t.Fatalf("unexpected app capabilities: %+v", report.App)
	}
	if len(report.Routes) == 0 || len(report.Controllers) == 0 {
		t.Fatalf("expected non-empty routes and controllers: routes=%d controllers=%d", len(report.Routes), len(report.Controllers))
	}
	if !report.Migrations.DBReachable || len(report.Migrations.Applied) != 14 || len(report.Migrations.Pending) != 0 {
		t.Fatalf("unexpected inspect migrations: %+v", report.Migrations)
	}
}

func TestCakeCLISaltGuardBehavior(t *testing.T) {
	tmpDir := t.TempDir()
	t.Chdir(tmpDir)
	datasource.Drop("default")
	t.Setenv("DATABASE_URL", "sqlite:///"+filepath.Join(tmpDir, "inspect.sqlite"))
	t.Setenv("DEBUG", "false")
	t.Setenv("SECURITY_SALT", "")
	t.Setenv("GOCAKE_DEV_PORT", "")
	t.Cleanup(func() { datasource.Drop("default") })

	// `cake inspect --json` must succeed without SECURITY_SALT and without creating tmp/security-salt.
	out := consoletest.NewStubOutput()
	errOut := consoletest.NewStubOutput()
	cio := console.NewConsoleIo(out, errOut, nil)
	code, err := run(context.Background(), []string{"cake", "inspect", "--json"}, cio)
	if err != nil || code != console.CodeSuccess {
		t.Fatalf("cake inspect --json failed: code=%d err=%v errOut=%s", code, err, errOut.Output())
	}
	var report command.InspectReport
	if err := json.Unmarshal([]byte(out.Output()), &report); err != nil {
		t.Fatalf("invalid inspect JSON: %v\n%s", err, out.Output())
	}
	if _, statErr := os.Stat(filepath.Join(tmpDir, "tmp", "security-salt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("inspect must not create tmp/security-salt (err=%v)", statErr)
	}

	// `cake server` in DEBUG=false without SECURITY_SALT must fail fast and never write tmp/security-salt.
	datasource.Drop("default")
	srvCode, srvErr := run(context.Background(), []string{"cake", "server"}, cio)
	if srvErr == nil || srvCode == console.CodeSuccess {
		t.Fatalf("expected cake server without SECURITY_SALT to fail, got code=%d err=%v", srvCode, srvErr)
	}
	if _, statErr := os.Stat(filepath.Join(tmpDir, "tmp", "security-salt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("failed cake server must not create tmp/security-salt (err=%v)", statErr)
	}
}

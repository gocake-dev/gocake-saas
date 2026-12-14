package main

import (
	"context"
	"encoding/json"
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
	t.Setenv("SECURITY_SALT", "test-salt-at-least-32-characters-long-for-hmac-99")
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
	if !strings.Contains(routesOut, "/") || !strings.Contains(routesOut, "Home") {
		t.Fatalf("unexpected routes output:\n%s", routesOut)
	}

	migrateOut := runCmd("migrations", "migrate", "--no-lock")
	if !strings.Contains(migrateOut, "CreateJobsTable") || !strings.Contains(migrateOut, "CreateRealtimeEventsTable") {
		t.Fatalf("unexpected migrate output:\n%s", migrateOut)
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
	if !report.Migrations.DBReachable || len(report.Migrations.Applied) != 3 || len(report.Migrations.Pending) != 0 {
		t.Fatalf("unexpected inspect migrations: %+v", report.Migrations)
	}
}

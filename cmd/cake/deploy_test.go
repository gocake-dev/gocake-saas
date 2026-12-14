package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/gocake-dev/gocake/console"
	"github.com/gocake-dev/gocake/console/consoletest"
	"github.com/gocake-dev/gocake/datasource"
	"github.com/gocake-dev/gocake/deploy"
)

func TestCakeCLIDeployCheckEndToEnd(t *testing.T) {
	tmpDir := t.TempDir()
	t.Chdir(tmpDir)

	const salt = "a8f3e9c1b4d7025f6a8c3e1b9d4f7a2c5e8b0d3f6a9c1e4b7d0f3a6c9e2b5d8f"
	dbPath := filepath.Join(tmpDir, "cli-deploy.sqlite")
	datasource.Drop("default")
	t.Cleanup(func() { datasource.Drop("default") })

	t.Setenv("DATABASE_URL", "sqlite:///"+dbPath)
	t.Setenv("DEBUG", "false")
	t.Setenv("SECURITY_SALT", salt)
	t.Setenv("APP_FULL_BASE_URL", "https://cli-test.example.com")
	t.Setenv("MAILER_URL", "smtp://user:pass@smtp.example.com:587?tls=true")
	t.Setenv("MAIL_FROM", "noreply@cli-test.example.com")
	t.Setenv("STRIPE_SECRET_KEY", "sk_test_cli_12345")
	t.Setenv("STRIPE_WEBHOOK_SECRET", "whsec_cli_12345")
	t.Setenv("STRIPE_PRICE_PRO", "price_cli_pro_123")
	t.Setenv("STRIPE_PRICE_TEAM", "price_cli_team_123")
	t.Setenv("TRUSTED_PROXIES", "172.16.0.0/12,fdaa::/16")
	t.Setenv("TRUST_PROXY", "")
	t.Setenv("GOCAKE_DEV_PORT", "")

	runArgs := func(args ...string) (int, string, string, error) {
		t.Helper()
		datasource.Drop("default")
		out := consoletest.NewStubOutput()
		errOut := consoletest.NewStubOutput()
		cio := console.NewConsoleIo(out, errOut, nil)
		code, err := run(context.Background(), append([]string{"cake"}, args...), cio)
		return code, out.Output(), errOut.Output(), err
	}

	// Migrate first.
	if code, out, errOut, err := runArgs("migrations", "migrate", "--no-lock"); err != nil || code != console.CodeSuccess {
		t.Fatalf("migrations migrate: code=%d err=%v out=%s errOut=%s", code, err, out, errOut)
	}

	// Valid production env -> exit 0, JSON ok=true.
	code, out, errOut, err := runArgs("deploy", "check", "--strict", "--json")
	if err != nil || code != console.CodeSuccess {
		t.Fatalf("deploy check --strict --json: code=%d err=%v out=%s errOut=%s", code, err, out, errOut)
	}
	var report struct {
		OK     bool               `json:"ok"`
		Strict bool               `json:"strict"`
		Items  []deploy.CheckItem `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("invalid deploy check JSON: %v\n%s", err, out)
	}
	if !report.OK || !report.Strict {
		t.Fatalf("expected OK=true Strict=true, got %+v", report)
	}

	// Even with malformed env vars and missing DATABASE_URL, deploy check emits
	// structured JSON without creating tmp/security-salt or tmp/dev.sqlite.
	t.Setenv("DATABASE_URL", "")
	t.Setenv("APP_FULL_BASE_URL", "://invalid-url")
	t.Setenv("MAILER_URL", "://invalid-mailer")
	t.Setenv("STRIPE_WEBHOOK_SECRET", "")

	code, out, errOut, err = runArgs("deploy", "check", "--strict", "--json")
	if err != nil || code != console.CodeError {
		t.Fatalf("expected CodeError with nil err on bad env, got code=%d err=%v out=%s errOut=%s", code, err, out, errOut)
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("expected structured JSON on bad env, got error %v\n%s", err, out)
	}
	if report.OK {
		t.Fatalf("expected OK=false on bad env, got %+v", report)
	}
	if _, statErr := os.Stat(filepath.Join(tmpDir, "tmp", "security-salt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("deploy check must not create tmp/security-salt (err=%v)", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(tmpDir, "tmp", "dev.sqlite")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("deploy check must not create tmp/dev.sqlite (err=%v)", statErr)
	}
}

// Command cake runs the GoCake SaaS console and server entrypoint
// (`cake server`, `cake dev`, `cake inspect`, `cake routes`, `cake migrations`,
// `cake jobs`, `cake deploy`, `cake bake`).
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/gocake-dev/gocake/console"

	"github.com/gocake-dev/gocake-saas/internal/app"
)

func run(ctx context.Context, argv []string, io *console.ConsoleIo) (int, error) {
	opts := []app.Option{
		app.WithLogger(slog.New(slog.NewTextHandler(os.Stderr, nil))),
	}
	if allowsMissingSalt(argv) {
		opts = append(opts, app.WithOptionalSecuritySalt(), app.WithAllowDevBillingInProd())
	}
	if isDeployCheck(argv) {
		opts = append(opts, app.WithDeployCheckMode())
	}
	a, err := app.NewWithContext(ctx, opts...)
	if err != nil {
		return console.CodeError, err
	}
	defer func() { _ = a.Close() }()
	return console.NewCommandRunner(a, "cake").Run(ctx, argv, io)
}

func allowsMissingSalt(argv []string) bool {
	if len(argv) <= 1 {
		return true
	}
	cmd := argv[1]
	if strings.HasPrefix(cmd, "-") {
		return true
	}
	switch cmd {
	case "help", "version", "inspect", "routes", "dev", "deploy", "bake", "migrations", "admin":
		return true
	default:
		return false
	}
}

func isDeployCheck(argv []string) bool {
	return len(argv) > 2 && argv[1] == "deploy" && argv[2] == "check"
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code, err := run(ctx, os.Args, nil)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
	}
	os.Exit(code)
}

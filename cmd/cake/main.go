// Command cake runs the GoCake SaaS console and server entrypoint
// (`cake server`, `cake dev`, `cake inspect`, `cake routes`, `cake migrations`,
// `cake jobs`, `cake deploy`, `cake bake`).
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/gocake-dev/gocake/console"

	"github.com/gocake-dev/gocake-saas/internal/app"
)

func run(ctx context.Context, argv []string, io *console.ConsoleIo) (int, error) {
	a := app.New()
	defer func() { _ = a.Close() }()
	return console.NewCommandRunner(a, "cake").Run(ctx, argv, io)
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

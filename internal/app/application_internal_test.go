package app

import (
	"log/slog"
	"net/http"
	"testing"

	"github.com/gocake-dev/gocake/cakehttp"
)

func TestMiddlewareNeverEnqueuesNilOnCrossOriginError(t *testing.T) {
	a, err := New(
		WithLogger(slog.New(slog.DiscardHandler)),
		WithSecuritySalt("a8f3e9c1b4d7025f6a8c3e1b9d4f7a2c5e8b0d3f6a9c1e4b7d0f3a6c9e2b5d8f"),
		WithAllowDevBillingInProd(),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })

	// Simulate an invalid cross-origin configuration reaching Middleware() directly.
	a.crossOriginMW = nil
	a.trustedOrigins = []string{"not-a-valid-origin"}

	q := a.Middleware(cakehttp.NewMiddlewareQueue())
	if q == nil || q.Count() == 0 {
		t.Fatalf("expected non-empty middleware queue")
	}
	req, err := cakehttp.NewServerRequestFromConfig(cakehttp.ServerRequestConfig{})
	if err != nil {
		t.Fatal(err)
	}
	resp, mwErr := q.Run(req, a)
	if mwErr != nil {
		t.Fatalf("unexpected middleware error (expected cakeerror to render 500): %v", mwErr)
	}
	if resp == nil || resp.StatusCode() != http.StatusInternalServerError {
		t.Fatalf("expected 500 fail-closed response, got %v", resp)
	}
}

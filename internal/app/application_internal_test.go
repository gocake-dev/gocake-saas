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
		WithSecuritySalt("test-salt-at-least-32-characters-long-for-hmac-99"),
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

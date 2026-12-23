# gocake-saas

Production multi-tenant SaaS starter template and extractable `core.Plugin` reference repository built on [`github.com/gocake-dev/gocake`](https://github.com/gocake-dev/gocake) (`v0.5.1`).

- **Zero `replace` directives**: consumes published `gocake v0.5.1` directly from Go module proxy.
- **Zero Node.js / npm build step**: server-rendered HTML templates + CSS + SHA-256 verified vendored HTMX (`webroot/js/htmx.min.js`) embedded into a single static Go binary via `//go:embed`.
- **3-database portable**: tested across SQLite, PostgreSQL, and MySQL/MariaDB with `-race`.
- **Extractable vertical-slice plugins**: 5 isolated plugins under `plugins/` with zero cross-plugin imports and zero `internal/` imports, enforced in CI by `./scripts/check-boundaries.sh`.

## Architecture

Each plugin under `plugins/<name>/` implements `core.Plugin` plus GoCake lifecycle interfaces (`MigrationsPlugin`, `TemplatesPlugin`, `ControllersPlugin`, `JobsPlugin`, `RealtimePlugin`, `routing.RoutesPlugin`, `cakehttp.MiddlewarePlugin`, `console.ConsolePlugin`, `event.EventsPlugin`) and wires cross-plugin collaborations solely through narrow ports in `internal/app/`.

| Plugin | Routes | Jobs & Cron | SQL Tables | Ports & Contracts | Extraction Boundary |
| --- | --- | --- | --- | --- | --- |
| `plugins/auth` | `/auth/register`, `/auth/verify`, `/auth/login`, `/auth/oauth/github`, `/auth/oauth/github/callback`, `/auth/logout`, `/auth/forgot-password`, `/auth/reset-password`, `/auth/resend-verification`, `/auth/tokens`, `/auth/tokens/{id}/revoke`, `/dashboard`, `/api/me`, mounted `/admin/users/*` | `gocake.auth.send_email`, `auth.request_password_reset`, `gocake.auth.prune_tokens` (cron `0 * * * *`), `auth.prune_sessions` (cron `0 * * * *`) | `users`, `gocake_auth_tokens`, `user_sessions`, `user_identities` (`20260201000000`–`20260205000000`) | `UserLookup`, `AuditFunc`, `CurrentUserID`, `CurrentUserIDFromRequest`, `WithUserID`, `NewAdminUsersController` | Zero `internal/` or sibling `plugins/*` imports; no cross-plugin FKs |
| `plugins/tenancy` | `/workspaces`, `/w/{slug}`, `/w/{slug}/members`, `/w/{slug}/invites`, `/w/{slug}/invites/{inviteID}/revoke`, `/invites/accept`, `/w/{slug}/members/{memberID}/role`, `/w/{slug}/members/{memberID}/remove`, mounted `/admin/workspaces/*` | `gocake.mail.send` (async workspace invite emails) | `workspaces`, `memberships`, `workspace_invites` (`20260210000000`–`20260212000000`) | `UserDirectory`, `AuditFunc`, `SeatLimitFunc`, `Scoped[E]`, `CurrentWorkspace`, `CurrentFromRequest`, `NewAdminWorkspacesController` | Zero `internal/` or sibling `plugins/*` imports; scalar `user_id` only |
| `plugins/billing` | `/w/{slug}/billing`, `/w/{slug}/billing/checkout`, `/w/{slug}/billing/portal`, `/webhooks/billing`, mounted `/admin/subscriptions/*` | `billing.process_webhook` | `subscriptions`, `billing_events` (`20260220000000`–`20260221000000`) | `BillingProvider` (`StripeProvider`, `DevBillingProvider`), `PlanCatalog`, `TenantFunc`, `SeatUsageFunc`, `AuditFunc`, `SeatLimit`, `NewAdminSubscriptionsController` | Zero `internal/` or sibling `plugins/*` imports; scalar `workspace_id` only |
| `plugins/activity` | `/w/{slug}/activity`, `/w/{slug}/activity/stream` (SSE) | `activity.daily_digest` (cron `0 8 * * *`), `gocake.mail.send` | `activity_events` (`20260230000000`) | `Audit`, `WorkspaceDigestTargets`, `IsMember`, `Hub`/`HubFunc`, `Tenant`, `TenantFromRequest` | Zero `internal/` or sibling `plugins/*` imports; scalar `workspace_id` & `actor_id` |
| `plugins/admin` | `/admin`, `/admin/jobs`, `/admin/jobs/{id}/retry`, `/admin/impersonate`, `/admin/stop-impersonating` (+ mounted `/admin/<slug>/*` scaffolds) | Inspects/retries `gocake_jobs` (`20260240000000`–`20260249999999` reserved) | Reads `gocake_jobs` (zero plugin-owned tables) | `Mount(slug, label, factory)`, `RequireSuperAdmin`, `IsSuperAdmin`, `SetSuperAdminByEmail`, `Impersonate`, `StopImpersonating`, `AuditFunc` | Zero `internal/` or sibling `plugins/*` imports; pure shell mounting external scaffolds |

Framework core migrations (`20260101000000`–`20260103000000`) manage `gocake_jobs`, `gocake_cron_locks`, and `gocake_realtime_events`.

## Quickstart

```bash
git clone https://github.com/gocake-dev/gocake-saas.git
cd gocake-saas

# Run all database migrations (defaults to tmp/dev.sqlite when DATABASE_URL is unset)
go run ./cmd/cake migrations migrate

# Start the HTTP server in development mode (auto-creates tmp/security-salt and enables DevBillingProvider)
DEBUG=true EMBEDDED_WORKER=true go run ./cmd/cake server
```

Or use GoCake's hot-reloading development launcher:

```bash
DEBUG=true go run ./cmd/cake dev
```

To promote an existing registered user to super-admin (CLI-only; there is no web privilege-escalation path):

```bash
go run ./cmd/cake admin grant-super-admin admin@example.com
```

Inspect application topology, routes, scaffolds, and migrations at any time:

```bash
go run ./cmd/cake inspect --json
go run ./cmd/cake routes
```

## Testing & Boundary Verification

```bash
# Enforce vendored JS SHA-256 checksums, zero cross-plugin/internal imports, and non-admin scaffold tenant scoping
./scripts/check-boundaries.sh

# Run full test suite with race detector (SQLite by default)
go test -race -count=1 ./...

# Include PostgreSQL and MariaDB/MySQL
GOCAKE_TEST_POSTGRES_URL="postgres://gocake:gocake@127.0.0.1:5432" \
GOCAKE_TEST_MYSQL_URL="mysql://root:gocake@127.0.0.1:3306" \
go test -race -count=1 ./...
```

## Production Deployment

1. Copy `.env.example` and configure production secrets (`DEBUG=false`, `SECURITY_SALT`, HTTPS `APP_FULL_BASE_URL`, `DATABASE_URL`, `MAILER_URL`, `MAIL_FROM`, `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, optional `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET`).
2. Apply migrations and run strict preflight verification:

```bash
go run ./cmd/cake migrations migrate
go run ./cmd/cake deploy check --strict --json
```

3. Build and run the distroless Docker image (`gcr.io/distroless/static-debian12:nonroot`, entrypoint `/app/cake`):

```bash
docker build -t gocake-saas:latest .
docker run --rm gocake-saas:latest --help
docker run --rm -p 8080:8080 --env-file .env gocake-saas:latest
```

4. Or deploy to Fly.io using the included [`fly.toml`](fly.toml) (runs `migrations migrate` as `release_command`, separates `web` and `worker` processes, enables `REALTIME_BROKER=dbpoll` and `EMBEDDED_WORKER=false`, and checks `/healthz`).

## Documentation & Agent Resources

- [Repository Agent Guide (`AGENTS.md`)](AGENTS.md)
- [GoCake Documentation](https://gocake-dev.github.io/gocake/)
- [GoCake `llms.txt` Index](https://gocake-dev.github.io/gocake/llms.txt)
- [GoCake `SKILL.md`](https://gocake-dev.github.io/gocake/SKILL.md)
- [MIT License](LICENSE)

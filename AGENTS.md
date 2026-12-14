# gocake-saas

Multi-tenant SaaS starter template & extractable `core.Plugin` ecosystem built on [`github.com/gocake-dev/gocake`](https://github.com/gocake-dev/gocake) (`v0.3.0`) with server-rendered HTML templates + vendored HTMX (zero Node/npm build pipeline, single static Go binary).

## Topology-First Agent Workflow

1. **Discover topology first (1 command, not 20 greps)**:
   ```bash
   go run ./cmd/cake inspect --json
   go run ./cmd/cake inspect --summary
   go run ./cmd/cake routes
   ```
2. **Consult GoCake v0.3.0 documentation by topic slice (skip `llms-full.txt`)**:
   - Skill: `https://gocake-dev.github.io/gocake/SKILL.md`
   - Index: `https://gocake-dev.github.io/gocake/llms.txt`
   - Topic slices:
     - `llms-scaffold.txt` — `*scaffold.Scaffold[E]`, `cake bake`, routing, controllers, views, forms
     - `llms-orm.txt` — `orm`, `database`, queries, associations, behaviors, rules, migrations
     - `llms-auth.txt` — `authentication`, OAuth2+PKCE, `TokenStore`, `FlowService`, `authorization`, CSRF, rate limiting
     - `llms-jobs.txt` — `jobs` queue, cron `Scheduler`, `RunEmbedded`, `mailer` transports & `DeliverLaterTx`
     - `llms-realtime.txt` — `realtime.Hub`, Memory/Postgres/DBPoll brokers, SSE, WebSockets
     - `llms-deploy.txt` — `deploy check/init/run`, `/healthz` & `/readyz`, `TrustedProxies`, `cake inspect`, `cake dev`

## Repository Layout

- `cmd/cake/main.go`: Single-binary CLI & server entrypoint (`cake server`, `cake dev`, `cake inspect`, `cake routes`, `cake migrations`, `cake jobs`, `cake deploy`, `cake bake`)
- `internal/app/`: Application shell (`application.go`), extractable plugin runner interfaces (`plugins.go`), view wiring (`view.go`), `HomeController`
- `testutil/`: 3-DB isolated test harness (`SQLite` always, `PostgreSQL` via `GOCAKE_TEST_POSTGRES_URL`, `MySQL/MariaDB` via `GOCAKE_TEST_MYSQL_URL`), importable by plugin tests without touching `internal/`
- `plugins/<name>/`: Extractable vertical slice plugins (`auth`, `tenancy`, `billing`, `activity`, `admin`)
- `templates/`: Embedded base HTML layouts (`layout/default.html`, `layout/error.html`), flash elements (`element/flash/*.html`), and `Home/` views
- `webroot/`: Embedded CSS (`webroot/css/app.css`) and SHA-256 verified vendored HTMX (`webroot/js/htmx.min.js`, `webroot/js/SHA256SUMS`, `webroot/js/README.md`)
- `scripts/check-boundaries.sh`: Enforces vendored JS checksums (failing on any unlisted `webroot/**/*.js`), zero direct/transitive/test cross-plugin Go imports, and forbids `plugins/*` non-test packages from importing `internal/...`

## Strict Plugin Isolation Rules

Every plugin under `plugins/<name>/` is designed for independent extraction into its own Go module:

1. **Fixed file set per plugin**: `plugin.go`, `ports.go`, `model.go`, `handlers.go`, `migrations.go`, `templates/` (plus `*_test.go`).
2. **Zero cross-plugin or internal Go imports**: `plugins/<A>` MUST NEVER import `plugins/<B>` (directly, transitively, or in tests), and non-test `plugins/<A>` packages MUST NEVER import `internal/...`. Enforced automatically by `./scripts/check-boundaries.sh` and CI.
3. **Zero cross-plugin DB foreign keys**: store scalar IDs (`user_id`, `organization_id`, etc.) without SQL `FOREIGN KEY` constraints across plugin boundaries.
4. **Adapt in `internal/app`**: cross-plugin orchestration and concrete dependencies are wired in `internal/app/` via `ports.go` interfaces and `core.Plugin` hooks (`MigrationsPlugin`, `TemplatesPlugin`, `ControllersPlugin`, `JobsPlugin`, `RealtimePlugin`, `routing.RoutesPlugin`, `cakehttp.MiddlewarePlugin`, `console.ConsolePlugin`, `event.EventsPlugin`).
5. **Compile-time interface assertions**: every `Plugin` struct MUST declare compile-time interface assertions in `plugin.go` for every hook it implements (for example: `var _ app.MigrationsPlugin = (*Plugin)(nil)`, `var _ app.JobsPlugin = (*Plugin)(nil)`, `var _ app.RealtimePlugin = (*Plugin)(nil)`, `var _ routing.RoutesPlugin = (*Plugin)(nil)`).
6. **Embed all plugin assets/templates**: use `//go:embed` and register via `TemplatesPlugin` (`Templates.AddPluginTemplates(name, embedFS)`) so the compiled binary never depends on disk paths.

## Migration Version Ranges & Type-Name Prefixes

All migrations register into the single unified `migrations.Source` in `internal/app`. Each component owns a non-overlapping version block and struct-name prefix so migration IDs and GoCake schema log names never collide:

| Component | Version Range | Migration Struct Prefix |
| --- | --- | --- |
| Framework core (`jobs`, `realtime`) | `jobs`: `20260101000000`–`20260102000000`, `realtime`: `20260103000000` | `CreateJobsTable`, `CreateCronLocksTable`, `CreateRealtimeEventsTable` |
| `plugins/auth` | `20260201000000`–`20260209999999` | `Auth...` |
| `plugins/tenancy` | `20260210000000`–`20260219999999` | `Tenancy...` |
| `plugins/billing` | `20260220000000`–`20260229999999` | `Billing...` |
| `plugins/activity` | `20260230000000`–`20260239999999` | `Activity...` |
| `plugins/admin` | `20260240000000`–`20260249999999` | `Admin...` |

## Security & Frontend Invariants

- **Strict CSP with per-request nonces**: `cakehttp.CspMiddleware` attaches `cspScriptNonce` and sends `script-src 'self' 'nonce-...'`. NEVER add `'unsafe-eval'` or `'unsafe-inline'` for scripts.
- **Zero Node / No Alpine.js**: use vendored `webroot/js/htmx.min.js` (SHA-256 verified), native HTML `<details>` / `<dialog>`, and `webroot/css/app.css`. Never use inline `<script>` or `onclick=` handlers.
- **CSRF & Cross-Origin Defense**: `templates/layout/default.html` sets `<body hx-headers='{"X-CSRF-Token": "{{ .csrfToken }}"}'>`, layered behind `cakehttp.CrossOriginProtectionMiddleware` and `cakehttp.CsrfProtectionMiddleware` with exact-path `SkipCheck` hooks for signed webhook endpoints.
- **POST-only mutations**: state-changing browser actions MUST use `POST` (or `PUT`/`PATCH`/`DELETE`), never `GET`.
- **Multi-tenant scoping**: tenant-owned entities and queries MUST enforce tenant isolation (e.g., `tenancy.Scoped[E]`).
- **Health & Proxies**: `/healthz` and `/readyz` run via `cakehttp.NewHealthMiddleware` with `ExposeDetails: false`; reverse proxies use `cakehttp.ParseTrustedProxies`.

## Verification Gate (Run Before Every Commit)

```bash
git ls-files '*.go' | xargs gofmt -l
./scripts/check-boundaries.sh
go build ./... && go vet ./...
go test -race -count=1 ./...
golangci-lint run ./...
go run ./cmd/cake inspect --json
```

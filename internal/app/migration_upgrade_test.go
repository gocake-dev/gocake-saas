package app_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gocake-dev/gocake/console"
	"github.com/gocake-dev/gocake/console/consoletest"
	"github.com/gocake-dev/gocake/datasource"
	"github.com/gocake-dev/gocake/jobs"
	"github.com/gocake-dev/gocake/realtime"

	"github.com/gocake-dev/gocake-saas/testutil"
)

// TestMigrationUpgradeCompatibilityMultiDB verifies that migrating a database
// initialized under the v0.3.0 migration timeline (jobs 20260101000000,
// cron locks 20260102000000, realtime 20260103000000) onto GoCake v0.4.0 is
// idempotent and preserves existing job and realtime event rows across
// SQLite, PostgreSQL, and MySQL/MariaDB.
func TestMigrationUpgradeCompatibilityMultiDB(t *testing.T) {
	testutil.RunDBs(t, func(t *testing.T, dialect, dsn string) {
		testutil.SetDefaultDSN(t, dsn)
		t.Setenv("SECURITY_SALT", testValidProdSalt)
		t.Setenv("APP_FULL_BASE_URL", "http://127.0.0.1")

		runMigrate := func(args ...string) string {
			t.Helper()
			datasource.Drop("default")
			a := newTestApp(t)
			out := consoletest.NewStubOutput()
			errOut := consoletest.NewStubOutput()
			cio := console.NewConsoleIo(out, errOut, nil)
			code, err := console.NewCommandRunner(a, "cake").Run(context.Background(), append([]string{"cake"}, args...), cio)
			if err != nil || code != console.CodeSuccess {
				t.Fatalf("%s: cake %s failed: code=%d err=%v out=%s err=%s", dialect, strings.Join(args, " "), code, err, out.Output(), errOut.Output())
			}
			return out.Output()
		}

		// 1. Fresh migration runs cleanly and records the preserved 20260103000000 realtime version.
		firstOut := runMigrate("migrations", "migrate", "--no-lock")
		for _, want := range []string{"CreateJobsTable", "CreateCronLocksTable", "CreateRealtimeEventsTable"} {
			if !strings.Contains(firstOut, want) {
				t.Fatalf("%s: initial migrate missing %s:\n%s", dialect, want, firstOut)
			}
		}

		statusOut := runMigrate("migrations", "status")
		for _, ver := range []string{"20260101000000", "20260102000100", "20260103000000"} {
			if !strings.Contains(statusOut, ver) {
				t.Fatalf("%s: migration status missing version %s:\n%s", dialect, ver, statusOut)
			}
		}

		// 1b. Simulate a legacy v0.3.0 migration history row (20260102000000 instead of 20260102000100)
		//     while gocake_cron_locks already exists: upgrading onto v0.4.0 must succeed idempotently.
		conn := testutil.OpenDB(t, dsn)
		ctx := context.Background()
		if _, err := conn.Execute(ctx, "UPDATE phinxlog SET version = 20260102000000 WHERE version = 20260102000100"); err != nil {
			t.Fatalf("%s: simulate v0.3.0 cron locks migration version: %v", dialect, err)
		}
		if _, err := conn.Execute(ctx, "INSERT INTO gocake_cron_locks (name, next_run_at, locked_by) VALUES ('upgrade-lock', '2030-01-01 00:00:00', 'test-node')"); err != nil {
			t.Fatalf("%s: insert cron lock row: %v", dialect, err)
		}

		// 2. Populate gocake_jobs and gocake_realtime_events rows before upgrading migrations.
		q := jobs.NewQueue(conn)
		jobID, err := q.Enqueue(ctx, "upgrade.test", map[string]string{"marker": "keep"})
		if err != nil || jobID == 0 {
			t.Fatalf("%s: enqueue job: id=%d err=%v", dialect, jobID, err)
		}
		broker, err := realtime.NewDBPollBroker(ctx, conn,
			realtime.WithDBPollInterval(50*time.Millisecond),
			realtime.WithDBPollRetention(0),
		)
		if err != nil {
			t.Fatalf("%s: NewDBPollBroker: %v", dialect, err)
		}
		t.Cleanup(func() { _ = broker.Close() })
		if err := broker.Publish(ctx, "tenant:1:upgrade", realtime.Event{Name: "upgrade.ping", Data: []byte(`{"ok":true}`)}); err != nil {
			t.Fatalf("%s: publish realtime event: %v", dialect, err)
		}

		// 3. Running migrations onto v0.4.0 applies 20260102000100 idempotently over the existing table,
		//    and a subsequent run is a complete no-op.
		_ = runMigrate("migrations", "migrate", "--no-lock")
		secondOut := runMigrate("migrations", "migrate", "--no-lock")
		if strings.Contains(secondOut, "CreateRealtimeEventsTable") || strings.Contains(secondOut, "CreateJobsTable") || strings.Contains(secondOut, "CreateCronLocksTable") {
			t.Fatalf("%s: second migrate should be a no-op, got:\n%s", dialect, secondOut)
		}

		// 4. Populated job, cron lock, and realtime rows remain intact.
		countTable := func(sqlQuery string) int {
			t.Helper()
			rows, err := conn.Query(ctx, sqlQuery)
			if err != nil {
				t.Fatalf("%s: query %q: %v", dialect, sqlQuery, err)
			}
			defer func() { _ = rows.Close() }()
			if !rows.Next() {
				t.Fatalf("%s: query %q returned no rows", dialect, sqlQuery)
			}
			var n int
			if err := rows.Scan(&n); err != nil {
				t.Fatalf("%s: scan %q: %v", dialect, sqlQuery, err)
			}
			return n
		}
		if jobCount := countTable("SELECT COUNT(*) FROM gocake_jobs WHERE queue = 'default'"); jobCount < 1 {
			t.Fatalf("%s: expected >= 1 job row after upgrade, got %d", dialect, jobCount)
		}
		if lockCount := countTable("SELECT COUNT(*) FROM gocake_cron_locks WHERE name = 'upgrade-lock'"); lockCount != 1 {
			t.Fatalf("%s: expected 1 cron lock row after upgrade, got %d", dialect, lockCount)
		}
		if rtCount := countTable("SELECT COUNT(*) FROM gocake_realtime_events"); rtCount < 1 {
			t.Fatalf("%s: expected >= 1 realtime event row after upgrade, got %d", dialect, rtCount)
		}
	})
}

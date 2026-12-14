// Package testutil provides isolated multi-database harnesses (SQLite always,
// PostgreSQL when GOCAKE_TEST_POSTGRES_URL is set, MySQL/MariaDB when
// GOCAKE_TEST_MYSQL_URL is set) so tests execute across all supported dialects.
package testutil

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/gocake-dev/gocake/database"
	"github.com/gocake-dev/gocake/datasource"
)

const (
	// DialectSQLite identifies SQLite test databases.
	DialectSQLite = "sqlite"
	// DialectPostgres identifies PostgreSQL test databases.
	DialectPostgres = "postgres"
	// DialectMySQL identifies MySQL/MariaDB test databases.
	DialectMySQL = "mysql"

	envPostgresURL = "GOCAKE_TEST_POSTGRES_URL"
	envMySQLURL    = "GOCAKE_TEST_MYSQL_URL"
)

// ActiveDialects returns the database dialects enabled in the current environment.
// SQLite is always active; PostgreSQL and MySQL/MariaDB are included when their
// respective test server URL environment variables are set.
func ActiveDialects() []string {
	dialects := []string{DialectSQLite}
	if strings.TrimSpace(os.Getenv(envPostgresURL)) != "" {
		dialects = append(dialects, DialectPostgres)
	}
	if strings.TrimSpace(os.Getenv(envMySQLURL)) != "" {
		dialects = append(dialects, DialectMySQL)
	}
	return dialects
}

// RunDBs executes fn as a subtest for each active database dialect, passing a
// freshly created isolated database DSN.
func RunDBs(t *testing.T, fn func(t *testing.T, dialect, dsn string)) {
	t.Helper()
	for _, dialect := range ActiveDialects() {
		t.Run(dialect, func(t *testing.T) {
			fn(t, dialect, NewDB(t, dialect))
		})
	}
}

// NewDB provisions an isolated per-test database for dialect and schedules its
// removal via t.Cleanup.
func NewDB(t testing.TB, dialect string) string {
	t.Helper()
	name := "gocake_saas_" + randomHex(6)
	switch dialect {
	case DialectSQLite:
		dir, err := os.MkdirTemp("", "gocake-saas-*")
		if err != nil {
			t.Fatalf("testutil: mkdir temp: %v", err)
		}
		t.Cleanup(func() {
			_ = os.RemoveAll(dir)
		})
		return "sqlite:///" + filepath.Join(dir, name+".sqlite")
	case DialectMySQL:
		server := parseServerURL(t, envMySQLURL)
		admin := openMySQLAdmin(t, server)
		createAndCleanupDB(t, admin, "CREATE DATABASE `"+name+"`", "DROP DATABASE IF EXISTS `"+name+"`")
		return withDatabasePath(server, name)
	case DialectPostgres:
		server := parseServerURL(t, envPostgresURL)
		admin := openPostgresAdmin(t, server)
		createAndCleanupDB(t, admin, `CREATE DATABASE "`+name+`"`, `DROP DATABASE IF EXISTS "`+name+`" WITH (FORCE)`)
		return withDatabasePath(server, name)
	default:
		t.Fatalf("testutil: unsupported database dialect %q", dialect)
		return ""
	}
}

// OpenDB opens a database.Connection for dsn, verifies connectivity, and closes
// the pool on test cleanup.
func OpenDB(t testing.TB, dsn string) *database.Connection {
	t.Helper()
	conn, err := database.Open("test_"+randomHex(4), dsn)
	if err != nil {
		t.Fatalf("testutil: open %q: %v", dsn, err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := conn.Connect(ctx); err != nil {
		t.Fatalf("testutil: connect %q: %v", dsn, err)
	}
	return conn
}

// SetDefaultDSN resets the "default" datasource, sets DATABASE_URL to dsn for
// the test, and drops the "default" datasource during cleanup.
func SetDefaultDSN(t *testing.T, dsn string) {
	t.Helper()
	datasource.Drop("default")
	t.Setenv("DATABASE_URL", dsn)
	t.Cleanup(func() {
		datasource.Drop("default")
	})
}

func randomHex(numBytes int) string {
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func parseServerURL(t testing.TB, env string) *url.URL {
	t.Helper()
	raw := strings.TrimSpace(os.Getenv(env))
	if raw == "" {
		t.Fatalf("testutil: %s is not set", env)
	}
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil {
		t.Fatalf("testutil: parse %s: %v", env, err)
	}
	return u
}

func withDatabasePath(server *url.URL, dbName string) string {
	cp := *server
	cp.Path = "/" + dbName
	return cp.String()
}

func openMySQLAdmin(t testing.TB, server *url.URL) *sql.DB {
	t.Helper()
	cfg := mysql.NewConfig()
	if server.User != nil {
		cfg.User = server.User.Username()
		cfg.Passwd, _ = server.User.Password()
	}
	cfg.Net = "tcp"
	cfg.Addr = server.Host
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatalf("testutil: mysql connector: %v", err)
	}
	return sql.OpenDB(connector)
}

func openPostgresAdmin(t testing.TB, server *url.URL) *sql.DB {
	t.Helper()
	cp := *server
	if cp.Path == "" || cp.Path == "/" {
		cp.Path = "/postgres"
	}
	cc, err := pgx.ParseConfig(cp.String())
	if err != nil {
		t.Fatalf("testutil: postgres config: %v", err)
	}
	return sql.OpenDB(stdlib.GetConnector(*cc))
}

func createAndCleanupDB(t testing.TB, admin *sql.DB, createSQL, dropSQL string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := admin.ExecContext(ctx, createSQL); err != nil {
		_ = admin.Close()
		t.Fatalf("testutil: %s: %v", createSQL, err)
	}
	t.Cleanup(func() {
		defer func() { _ = admin.Close() }()
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer dropCancel()
		if err := dropWithRetry(dropCtx, admin, dropSQL); err != nil {
			t.Errorf("testutil: %s: %v", dropSQL, err)
		}
	})
}

func dropWithRetry(ctx context.Context, admin *sql.DB, dropSQL string) error {
	for wait := 50 * time.Millisecond; ; wait = min(2*wait, time.Second) {
		_, err := admin.ExecContext(ctx, dropSQL)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
	}
}

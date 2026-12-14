package admin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gocake-dev/gocake/database"
)

const (
	jobStatePending   = "pending"
	jobStateRunning   = "running"
	jobStateRetryable = "retryable"
	jobStateCompleted = "completed"
	jobStateDead      = "dead"

	defaultJobsListLimit = 100
	dbTimeLayout         = "2006-01-02 15:04:05.000000"
)

var validJobStates = map[string]bool{
	jobStatePending:   true,
	jobStateRunning:   true,
	jobStateRetryable: true,
	jobStateCompleted: true,
	jobStateDead:      true,
}

// NormalizeJobStateFilter validates stateFilter against known gocake_jobs
// states, returning "" for "all" or unknown values.
func NormalizeJobStateFilter(stateFilter string) string {
	trimmed := strings.ToLower(strings.TrimSpace(stateFilter))
	if validJobStates[trimmed] {
		return trimmed
	}
	return ""
}

// JobSummary inspects gocake_jobs and returns per-state counts across SQLite,
// PostgreSQL, and MariaDB/MySQL.
func (p *Plugin) JobSummary(ctx context.Context) (JobSummary, error) {
	conn, err := p.conn()
	if err != nil {
		return JobSummary{}, err
	}
	qi := conn.QuoteIdentifier
	query := fmt.Sprintf(
		"SELECT %s, COUNT(*) FROM %s GROUP BY %s",
		qi("state"), qi(p.cfg.JobsTable), qi("state"),
	)

	var summary JobSummary
	err = retrySQLiteBusy(ctx, conn, func() error {
		summary = JobSummary{}
		rows, qErr := conn.Query(ctx, query)
		if qErr != nil {
			return qErr
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			var (
				state string
				count int
			)
			if sErr := rows.Scan(&state, &count); sErr != nil {
				return sErr
			}
			switch strings.ToLower(strings.TrimSpace(state)) {
			case jobStatePending:
				summary.Pending += count
			case jobStateRunning:
				summary.Running += count
			case jobStateRetryable:
				summary.Retryable += count
			case jobStateCompleted:
				summary.Completed += count
			case jobStateDead:
				summary.Dead += count
			}
			summary.Total += count
		}
		return rows.Err()
	})
	return summary, err
}

// ListJobs returns recent jobs (optionally filtered by stateFilter) ordered by
// newest ID first.
func (p *Plugin) ListJobs(ctx context.Context, stateFilter string, limit int) ([]JobRow, error) {
	conn, err := p.conn()
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = defaultJobsListLimit
	}
	cleanState := NormalizeJobStateFilter(stateFilter)
	qi := conn.QuoteIdentifier

	var (
		whereSQL string
		args     []any
	)
	if cleanState != "" {
		whereSQL = fmt.Sprintf(" WHERE %s = ?", qi("state"))
		args = append(args, cleanState)
	}
	args = append(args, limit)

	query := fmt.Sprintf(
		"SELECT %s, %s, %s, %s, %s, %s, %s, %s, %s FROM %s%s ORDER BY %s DESC LIMIT ?",
		qi("id"), qi("queue"), qi("kind"), qi("state"), qi("attempt"), qi("max_attempts"),
		qi("last_error"), qi("run_at"), qi("created"),
		qi(p.cfg.JobsTable), whereSQL, qi("id"),
	)

	var jobs []JobRow
	err = retrySQLiteBusy(ctx, conn, func() error {
		jobs = nil
		rows, qErr := conn.Query(ctx, query, args...)
		if qErr != nil {
			return qErr
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			var (
				row      JobRow
				lastErr  sql.NullString
				rawRunAt any
				rawCreat any
			)
			if sErr := rows.Scan(
				&row.ID, &row.Queue, &row.Kind, &row.State,
				&row.Attempt, &row.MaxAttempts, &lastErr,
				&rawRunAt, &rawCreat,
			); sErr != nil {
				return sErr
			}
			row.LastError = lastErr.String
			row.RunAt = parseJobTime(rawRunAt)
			row.Created = parseJobTime(rawCreat)
			row.CanRetry = row.State == jobStateDead || row.State == jobStateRetryable
			jobs = append(jobs, row)
		}
		return rows.Err()
	})
	return jobs, err
}

// RetryJob resets a dead or retryable job back to pending (attempt = 0,
// run_at = now, locked_at = NULL, locked_by = NULL, last_error = NULL).
func (p *Plugin) RetryJob(ctx context.Context, actorID string, id int64) error {
	if id <= 0 {
		return ErrJobNotFound
	}
	conn, err := p.conn()
	if err != nil {
		return err
	}

	qi := conn.QuoteIdentifier
	nowText := p.now().UTC().Format(dbTimeLayout)

	var (
		foundState string
		updated    int64
	)
	updateQuery := fmt.Sprintf(
		"UPDATE %s SET %s = ?, %s = ?, %s = ?, %s = NULL, %s = NULL, %s = NULL, %s = ? WHERE %s = ? AND %s IN (?, ?)",
		qi(p.cfg.JobsTable),
		qi("state"), qi("attempt"), qi("run_at"),
		qi("locked_at"), qi("locked_by"), qi("last_error"), qi("modified"),
		qi("id"), qi("state"),
	)
	selectStateQuery := fmt.Sprintf(
		"SELECT %s FROM %s WHERE %s = ?",
		qi("state"), qi(p.cfg.JobsTable), qi("id"),
	)

	err = retrySQLiteBusy(ctx, conn, func() error {
		updated = 0
		foundState = ""
		res, execErr := conn.Execute(
			ctx, updateQuery,
			jobStatePending, 0, nowText, nowText,
			id, jobStateDead, jobStateRetryable,
		)
		if execErr != nil {
			return execErr
		}
		aff, affErr := res.RowsAffected()
		if affErr == nil && aff > 0 {
			updated = aff
			return nil
		}

		// RowsAffected can be 0 either because the job does not exist or because it
		// is not in a retryable/dead state. Disambiguate cleanly.
		rows, qErr := conn.Query(ctx, selectStateQuery, id)
		if qErr != nil {
			return qErr
		}
		defer func() { _ = rows.Close() }()
		if rows.Next() {
			if sErr := rows.Scan(&foundState); sErr != nil {
				return sErr
			}
		}
		return rows.Err()
	})
	if err != nil {
		if database.IsUniqueViolation(err) {
			return ErrJobConflict
		}
		return err
	}
	if updated == 0 {
		if foundState == "" {
			return ErrJobNotFound
		}
		return ErrJobNotRetryable
	}

	p.emitAudit(ctx, actorID, "admin.job_retried", "job:"+strconv.FormatInt(id, 10), map[string]any{
		"job_id": id,
	})
	return nil
}

func parseJobTime(raw any) time.Time {
	switch v := raw.(type) {
	case nil:
		return time.Time{}
	case time.Time:
		return v.UTC()
	case []byte:
		return parseJobTimeString(string(v))
	case string:
		return parseJobTimeString(v)
	default:
		return parseJobTimeString(fmt.Sprint(v))
	}
}

func parseJobTimeString(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" || s == "<nil>" {
		return time.Time{}
	}
	for _, layout := range []string{
		dbTimeLayout,
		"2006-01-02 15:04:05",
		time.RFC3339Nano,
		time.RFC3339,
	} {
		if ts, err := time.Parse(layout, s); err == nil {
			return ts.UTC()
		}
	}
	return time.Time{}
}

func retrySQLiteBusy(ctx context.Context, conn *database.Connection, fn func() error) error {
	if conn == nil || conn.Driver().Name() != "Sqlite" {
		return fn()
	}
	const maxTries = 25
	wait := 5 * time.Millisecond
	for attempt := 0; ; attempt++ {
		err := fn()
		if err == nil || attempt >= maxTries || !isSQLiteBusyErr(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		wait = min(wait*2, 50*time.Millisecond)
	}
}

func isSQLiteBusyErr(err error) bool {
	codeStr, ok := database.DriverErrorCode(err)
	if !ok {
		return false
	}
	code, convErr := strconv.Atoi(codeStr)
	if convErr != nil {
		return false
	}
	base := code & 0xff
	return base == 5 || base == 6
}

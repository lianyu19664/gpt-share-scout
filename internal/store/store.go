// Package store persists non-Unknown probe results, retry jobs, and resume
// checkpoints in a pure-Go SQLite database (WAL mode) and exports JSONL/CSV.
package store

import (
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"syscall"
	"time"

	_ "modernc.org/sqlite" // Pure-Go SQLite driver for zero-CGo Windows/Linux builds.

	"gpt-share-scout/internal/evaluate"
)

const (
	// MaxRetryAttempts bounds transient retry scheduling per hostname.
	MaxRetryAttempts = 3
	// wsaENOBUFS is Windows Winsock error 10055 (no buffer space / ephemeral port exhaustion).
	wsaENOBUFS syscall.Errno = 10055
)

// Store wraps a WAL-mode SQLite database for Stage 4 edge probing.
type Store struct {
	db *sql.DB
}

// RetryJob represents a deferred transient probe failure awaiting retry.
type RetryJob struct {
	Hostname    string
	Origin      string
	Attempt     int
	NextRetryAt time.Time
	LastError   string
}

// ExportRecord is the flattened row emitted by JSONL and CSV exports.
type ExportRecord struct {
	Hostname       string `json:"hostname"`
	Origin         string `json:"origin"`
	Verdict        string `json:"verdict"`
	Reason         string `json:"reason,omitempty"`
	BackendVersion string `json:"backend_version,omitempty"`
	Theme          string `json:"theme,omitempty"`
	EvidenceJSON   string `json:"evidence_json,omitempty"`
	UpdatedAt      string `json:"updated_at"`
}

// Open opens (or creates) the SQLite database at path with WAL mode enabled.
func Open(ctx context.Context, path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("open store: empty database path")
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", path, err)
	}
	// SQLite WAL works best with a single writer connection in pure-Go mode.
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite %q: %w", path, err)
	}

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA synchronous=NORMAL;",
	}
	for _, stmt := range pragmas {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("configure sqlite (%s): %w", stmt, err)
		}
	}

	schema := `
CREATE TABLE IF NOT EXISTS results (
	hostname TEXT PRIMARY KEY,
	origin TEXT NOT NULL,
	verdict TEXT NOT NULL,
	reason TEXT NOT NULL DEFAULT '',
	backend_version TEXT NOT NULL DEFAULT '',
	theme TEXT NOT NULL DEFAULT '',
	evidence_json TEXT NOT NULL DEFAULT '{}',
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_results_verdict ON results(verdict);

CREATE TABLE IF NOT EXISTS probe_jobs (
	hostname TEXT PRIMARY KEY,
	origin TEXT NOT NULL,
	attempt INTEGER NOT NULL,
	next_retry_at TEXT NOT NULL,
	last_error TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_probe_jobs_retry ON probe_jobs(next_retry_at);

CREATE TABLE IF NOT EXISTS scan_progress (
	hostname TEXT PRIMARY KEY,
	completed_at TEXT NOT NULL
);`
	if _, err := db.ExecContext(ctx, schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize sqlite schema: %w", err)
	}
	return &Store{db: db}, nil
}

// Close flushes WAL and closes the underlying SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("close sqlite store: %w", err)
	}
	return nil
}

// SaveResult records a finished evaluation. VerdictUnknown is never persisted
// into results; VerdictWAF is persisted unless skipWAF is true. In all cases
// the hostname is marked scanned and cleared from probe_jobs.
// RetryRequest describes one transient probe failure to batch-persist into probe_jobs.
type RetryRequest struct {
	Hostname   string
	Origin     string
	Attempt    int
	RetryAfter time.Duration
	Cause      error
}

// SaveResultsBatch persists a batch of evaluation results in a single SQLite
// transaction using prepared statements to maximize write throughput.
func (s *Store) SaveResultsBatch(ctx context.Context, items []evaluate.Result, skipWAF bool) error {
	return s.SaveResultsBatchOpts(ctx, items, skipWAF, false)
}

// SaveResultsBatchOpts persists a batch of evaluation results in a single SQLite
// transaction. When skipProgress is true (stateless non-resume runs), Unknown
// results and scan_progress/probe_jobs bookkeeping writes are skipped completely.
func (s *Store) SaveResultsBatchOpts(ctx context.Context, items []evaluate.Result, skipWAF, skipProgress bool) error {
	if len(items) == 0 {
		return nil
	}
	if skipProgress {
		hasStorable := false
		for _, res := range items {
			if res.Verdict != evaluate.VerdictUnknown && !(skipWAF && res.Verdict == evaluate.VerdictWAF) {
				hasStorable = true
				break
			}
		}
		if !hasStorable {
			return nil
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin save batch tx: %w", err)
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()

	const upsertResult = `
INSERT INTO results (hostname, origin, verdict, reason, backend_version, theme, evidence_json, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(hostname) DO UPDATE SET
	origin = excluded.origin,
	verdict = excluded.verdict,
	reason = excluded.reason,
	backend_version = excluded.backend_version,
	theme = excluded.theme,
	evidence_json = excluded.evidence_json,
	updated_at = excluded.updated_at;`

	stmtRes, err := tx.PrepareContext(ctx, upsertResult)
	if err != nil {
		return fmt.Errorf("prepare upsert result: %w", err)
	}
	defer func() { _ = stmtRes.Close() }()

	var stmtDel, stmtProg *sql.Stmt
	if !skipProgress {
		stmtDel, err = tx.PrepareContext(ctx, `DELETE FROM probe_jobs WHERE hostname = ?;`)
		if err != nil {
			return fmt.Errorf("prepare delete retry job: %w", err)
		}
		defer func() { _ = stmtDel.Close() }()

		stmtProg, err = tx.PrepareContext(ctx, `
INSERT INTO scan_progress (hostname, completed_at) VALUES (?, ?)
ON CONFLICT(hostname) DO UPDATE SET completed_at = excluded.completed_at;`)
		if err != nil {
			return fmt.Errorf("prepare mark scanned: %w", err)
		}
		defer func() { _ = stmtProg.Close() }()
	}

	for _, res := range items {
		shouldStore := res.Verdict != evaluate.VerdictUnknown && !(skipWAF && res.Verdict == evaluate.VerdictWAF)
		if shouldStore {
			evBytes, err := json.Marshal(res.Evidence)
			if err != nil {
				return fmt.Errorf("marshal evidence for %s: %w", res.Hostname, err)
			}
			if _, err := stmtRes.ExecContext(ctx,
				res.Hostname, res.Origin, string(res.Verdict), res.Reason,
				res.Evidence.BackendVersion, res.Evidence.Theme, string(evBytes), now,
			); err != nil {
				return fmt.Errorf("upsert result %s: %w", res.Hostname, err)
			}
		}
		if !skipProgress {
			if _, err := stmtDel.ExecContext(ctx, res.Hostname); err != nil {
				return fmt.Errorf("clear retry job %s: %w", res.Hostname, err)
			}
			if _, err := stmtProg.ExecContext(ctx, res.Hostname, now); err != nil {
				return fmt.Errorf("mark scanned %s: %w", res.Hostname, err)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit save batch (%d rows): %w", len(items), err)
	}
	tx = nil
	return nil
}

// ScheduleRetriesBatch persists a batch of transient retry requests in one SQLite transaction.
func (s *Store) ScheduleRetriesBatch(ctx context.Context, items []RetryRequest) error {
	if len(items) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin retry batch tx: %w", err)
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()

	const upsertJob = `
INSERT INTO probe_jobs (hostname, origin, attempt, next_retry_at, last_error, updated_at)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(hostname) DO UPDATE SET
	origin = excluded.origin,
	attempt = excluded.attempt,
	next_retry_at = excluded.next_retry_at,
	last_error = excluded.last_error,
	updated_at = excluded.updated_at;`

	stmtUpsert, err := tx.PrepareContext(ctx, upsertJob)
	if err != nil {
		return fmt.Errorf("prepare upsert retry job: %w", err)
	}
	defer func() { _ = stmtUpsert.Close() }()

	stmtDel, err := tx.PrepareContext(ctx, `DELETE FROM probe_jobs WHERE hostname = ?;`)
	if err != nil {
		return fmt.Errorf("prepare delete exhausted retry job: %w", err)
	}
	defer func() { _ = stmtDel.Close() }()

	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)
	for _, item := range items {
		if item.Attempt >= MaxRetryAttempts {
			if _, err := stmtDel.ExecContext(ctx, item.Hostname); err != nil {
				return fmt.Errorf("delete exhausted retry job %s: %w", item.Hostname, err)
			}
			continue
		}
		delay := item.RetryAfter
		if delay <= 0 {
			delay = time.Duration(1<<item.Attempt) * 2 * time.Second
			if IsWindowsNoBufs(item.Cause) && delay < 5*time.Second {
				delay = 5 * time.Second
			}
		}
		nextAt := now.Add(delay).Format(time.RFC3339)
		lastErr := ""
		if item.Cause != nil {
			lastErr = item.Cause.Error()
		}
		if _, err := stmtUpsert.ExecContext(ctx, item.Hostname, item.Origin, item.Attempt+1, nextAt, lastErr, nowStr); err != nil {
			return fmt.Errorf("schedule retry %s: %w", item.Hostname, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit retry batch (%d rows): %w", len(items), err)
	}
	tx = nil
	return nil
}

func (s *Store) SaveResult(ctx context.Context, res evaluate.Result, skipWAF bool) error {
	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin save result tx: %w", err)
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()

	shouldStore := res.Verdict != evaluate.VerdictUnknown && !(skipWAF && res.Verdict == evaluate.VerdictWAF)
	if shouldStore {
		evBytes, err := json.Marshal(res.Evidence)
		if err != nil {
			return fmt.Errorf("marshal evidence for %s: %w", res.Hostname, err)
		}
		const upsertResult = `
INSERT INTO results (hostname, origin, verdict, reason, backend_version, theme, evidence_json, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(hostname) DO UPDATE SET
	origin = excluded.origin,
	verdict = excluded.verdict,
	reason = excluded.reason,
	backend_version = excluded.backend_version,
	theme = excluded.theme,
	evidence_json = excluded.evidence_json,
	updated_at = excluded.updated_at;`
		if _, err := tx.ExecContext(ctx, upsertResult,
			res.Hostname, res.Origin, string(res.Verdict), res.Reason,
			res.Evidence.BackendVersion, res.Evidence.Theme, string(evBytes), now,
		); err != nil {
			return fmt.Errorf("upsert result %s: %w", res.Hostname, err)
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM probe_jobs WHERE hostname = ?;`, res.Hostname); err != nil {
		return fmt.Errorf("clear retry job %s: %w", res.Hostname, err)
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO scan_progress (hostname, completed_at) VALUES (?, ?)
ON CONFLICT(hostname) DO UPDATE SET completed_at = excluded.completed_at;`,
		res.Hostname, now,
	); err != nil {
		return fmt.Errorf("mark scanned %s: %w", res.Hostname, err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit save result %s: %w", res.Hostname, err)
	}
	tx = nil
	return nil
}

// ScheduleRetry records or advances a transient retry job up to MaxRetryAttempts.
// Returns true if the job was queued for retry, or false if attempts are exhausted.
func (s *Store) ScheduleRetry(ctx context.Context, hostname, origin string, attempt int, retryAfter time.Duration, cause error) (bool, error) {
	if attempt >= MaxRetryAttempts {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM probe_jobs WHERE hostname = ?;`, hostname); err != nil {
			return false, fmt.Errorf("delete exhausted retry job %s: %w", hostname, err)
		}
		return false, nil
	}
	delay := retryAfter
	if delay <= 0 {
		delay = time.Duration(1<<attempt) * 2 * time.Second
		if IsWindowsNoBufs(cause) && delay < 5*time.Second {
			delay = 5 * time.Second
		}
	}
	now := time.Now().UTC()
	nextAt := now.Add(delay).Format(time.RFC3339)
	lastErr := ""
	if cause != nil {
		lastErr = cause.Error()
	}
	const upsertJob = `
INSERT INTO probe_jobs (hostname, origin, attempt, next_retry_at, last_error, updated_at)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(hostname) DO UPDATE SET
	origin = excluded.origin,
	attempt = excluded.attempt,
	next_retry_at = excluded.next_retry_at,
	last_error = excluded.last_error,
	updated_at = excluded.updated_at;`
	if _, err := s.db.ExecContext(ctx, upsertJob, hostname, origin, attempt+1, nextAt, lastErr, now.Format(time.RFC3339)); err != nil {
		return false, fmt.Errorf("schedule retry %s: %w", hostname, err)
	}
	return true, nil
}

// ListDueRetries returns up to limit retry jobs whose next_retry_at <= now.
func (s *Store) ListDueRetries(ctx context.Context, now time.Time, limit int) (jobs []RetryJob, retErr error) {
	if limit <= 0 {
		limit = 256
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT hostname, origin, attempt, next_retry_at, last_error
FROM probe_jobs
WHERE next_retry_at <= ?
ORDER BY next_retry_at ASC
LIMIT ?;`, now.UTC().Format(time.RFC3339), limit)
	if err != nil {
		return nil, fmt.Errorf("query due retries: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && retErr == nil {
			retErr = fmt.Errorf("close retry rows: %w", closeErr)
		}
	}()
	for rows.Next() {
		var job RetryJob
		var nextStr string
		if err := rows.Scan(&job.Hostname, &job.Origin, &job.Attempt, &nextStr, &job.LastError); err != nil {
			return nil, fmt.Errorf("scan retry row: %w", err)
		}
		parsed, err := time.Parse(time.RFC3339, nextStr)
		if err == nil {
			job.NextRetryAt = parsed
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate retry rows: %w", err)
	}
	return jobs, nil
}

// IsScanned reports whether hostname already completed in an earlier run.
func (s *Store) IsScanned(ctx context.Context, hostname string) (bool, error) {
	var dummy int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM scan_progress WHERE hostname = ?;`, hostname).Scan(&dummy)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check scan progress %s: %w", hostname, err)
	}
	return true, nil
}

// Export streams matching rows from results as "jsonl" or "csv".
// An empty verdictFilter exports all stored verdicts.
func (s *Store) Export(ctx context.Context, w io.Writer, format, verdictFilter string) (retErr error) {
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = "jsonl"
	}
	if format != "jsonl" && format != "csv" {
		return fmt.Errorf("unsupported export format %q (use jsonl or csv)", format)
	}

	var (
		rows *sql.Rows
		err  error
	)
	if strings.TrimSpace(verdictFilter) != "" {
		rows, err = s.db.QueryContext(ctx, `
SELECT hostname, origin, verdict, reason, backend_version, theme, evidence_json, updated_at
FROM results WHERE verdict = ? ORDER BY hostname ASC;`, strings.TrimSpace(verdictFilter))
	} else {
		rows, err = s.db.QueryContext(ctx, `
SELECT hostname, origin, verdict, reason, backend_version, theme, evidence_json, updated_at
FROM results ORDER BY verdict ASC, hostname ASC;`)
	}
	if err != nil {
		return fmt.Errorf("query export results: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && retErr == nil {
			retErr = fmt.Errorf("close export rows: %w", closeErr)
		}
	}()

	var csvWriter *csv.Writer
	if format == "csv" {
		csvWriter = csv.NewWriter(w)
		if err := csvWriter.Write([]string{"hostname", "origin", "verdict", "chatgpt_tier", "usage_level", "usage_score", "plan_count", "authorized_products", "reason", "backend_version", "theme", "updated_at"}); err != nil {
			return fmt.Errorf("write csv header: %w", err)
		}
	}

	enc := json.NewEncoder(w)
	for rows.Next() {
		var rec ExportRecord
		if err := rows.Scan(&rec.Hostname, &rec.Origin, &rec.Verdict, &rec.Reason, &rec.BackendVersion, &rec.Theme, &rec.EvidenceJSON, &rec.UpdatedAt); err != nil {
			return fmt.Errorf("scan export row: %w", err)
		}
		if format == "csv" {
			var ev evaluate.Evidence
			_ = json.Unmarshal([]byte(rec.EvidenceJSON), &ev)
			if err := csvWriter.Write([]string{
				rec.Hostname, rec.Origin, rec.Verdict,
				ev.ChatGPTTier, ev.UsageLevel, fmt.Sprintf("%d", ev.UsageScore),
				fmt.Sprintf("%d", ev.PlanCount), strings.Join(ev.AuthorizedProducts, ";"),
				rec.Reason, rec.BackendVersion, rec.Theme, rec.UpdatedAt,
			}); err != nil {
				return fmt.Errorf("write csv row: %w", err)
			}
			continue
		}
		if err := enc.Encode(rec); err != nil {
			return fmt.Errorf("encode jsonl row: %w", err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate export rows: %w", err)
	}
	if csvWriter != nil {
		csvWriter.Flush()
		if err := csvWriter.Error(); err != nil {
			return fmt.Errorf("flush csv export: %w", err)
		}
	}
	return nil
}

// IsWindowsNoBufs detects Windows WSAENOBUFS (10055) socket buffer / port exhaustion.
func IsWindowsNoBufs(err error) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && errno == wsaENOBUFS {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "wsaenobufs") || strings.Contains(lower, "no buffer space available")
}

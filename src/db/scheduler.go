package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type rowScanner interface {
	Scan(dest ...any) error
}

// SchedulerTask mirrors the scheduler_tasks table, per AI.md PART 18
// "Scheduler State (Persistent)".
type SchedulerTask struct {
	ID            string
	Name          string
	Enabled       bool
	Schedule      string
	LastRun       *time.Time
	NextRun       *time.Time
	LastStatus    string
	LastStatusSet bool
	LastError     string
	RunCount      int64
	FailCount     int64
	LockedBy      string
	LockedAt      *time.Time
}

// UpsertSchedulerTask inserts task if it does not already exist, or updates
// only its Name/Schedule columns (never the run-state columns) if it does —
// this lets a binary upgrade change a built-in task's default schedule
// without clobbering the operator's recorded history on restart.
func UpsertSchedulerTask(ctx context.Context, sqlDB Handle, id, name, schedule string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	_, err := sqlDB.ExecContext(ctx, `
		INSERT INTO scheduler_tasks (id, name, schedule, enabled)
		VALUES (?, ?, ?, 1)
		ON CONFLICT(id) DO UPDATE SET name = excluded.name,
			next_run = CASE WHEN scheduler_tasks.schedule <> excluded.schedule THEN NULL ELSE scheduler_tasks.next_run END,
			schedule = excluded.schedule`,
		id, name, schedule)
	return HandleQueryError(err)
}

// UpdateSchedulerTaskConfig stores the effective schedule and enabled state
// selected from the configuration file.
func UpdateSchedulerTaskConfig(ctx context.Context, sqlDB Handle, id, schedule string, enabled bool) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	result, err := sqlDB.ExecContext(ctx, `UPDATE scheduler_tasks SET schedule = ?, enabled = ? WHERE id = ?`, schedule, enabled, id)
	if err != nil {
		return HandleQueryError(err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return HandleQueryError(err)
	}
	if changed == 0 {
		return ErrNotFound
	}
	return nil
}

// GetSchedulerTask returns a single task's persisted state.
func GetSchedulerTask(ctx context.Context, sqlDB Handle, id string) (*SchedulerTask, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	row := sqlDB.QueryRowContext(ctx, `
		SELECT id, name, enabled, schedule, last_run, next_run, last_status, last_error, run_count, fail_count, locked_by, locked_at
		FROM scheduler_tasks WHERE id = ?`, id)
	return scanSchedulerTask(row)
}

// ListSchedulerTasks returns every task's persisted state, ordered by id.
func ListSchedulerTasks(ctx context.Context, sqlDB Handle) (tasks []SchedulerTask, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	rows, err := sqlDB.QueryContext(ctx, `
		SELECT id, name, enabled, schedule, last_run, next_run, last_status, last_error, run_count, fail_count, locked_by, locked_at
		FROM scheduler_tasks ORDER BY id`)
	if err != nil {
		return nil, HandleQueryError(err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			resultErr = errors.Join(resultErr, HandleQueryError(err))
		}
	}()

	for rows.Next() {
		t, err := scanSchedulerTask(rows)
		if err != nil {
			return nil, err
		}
		tasks = append(tasks, *t)
	}
	return tasks, HandleQueryError(rows.Err())
}

// SetSchedulerTaskEnabled toggles a task's enabled flag.
func SetSchedulerTaskEnabled(ctx context.Context, sqlDB Handle, id string, enabled bool) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	res, err := sqlDB.ExecContext(ctx, `UPDATE scheduler_tasks SET enabled = ? WHERE id = ?`, enabled, id)
	if err != nil {
		return HandleQueryError(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return HandleQueryError(err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkSchedulerTaskRunning persists the active state without changing any
// prior result counters or error details.
func MarkSchedulerTaskRunning(ctx context.Context, sqlDB Handle, id string, started time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := sqlDB.ExecContext(ctx, `UPDATE scheduler_tasks SET last_run = ?, last_status = 'running' WHERE id = ?`, started.Unix(), id)
	return HandleQueryError(err)
}

// AcquireSchedulerTaskLock atomically takes a free or expired task lease.
func AcquireSchedulerTaskLock(ctx context.Context, sqlDB Handle, id, holder string, now time.Time, lease time.Duration) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if lease < 10*time.Minute {
		lease = 10 * time.Minute
	}
	res, err := sqlDB.ExecContext(ctx, `UPDATE scheduler_tasks SET locked_by=?, locked_at=?, last_status=CASE WHEN last_status='running' THEN 'interrupted' ELSE last_status END WHERE id=? AND (locked_by IS NULL OR locked_at < ?)`, holder, now.Unix(), id, now.Add(-lease).Unix())
	if err != nil {
		return false, HandleQueryError(err)
	}
	changed, err := res.RowsAffected()
	return changed == 1, HandleQueryError(err)
}

// ReleaseSchedulerTaskLock clears a lease only when it is still owned by holder.
func ReleaseSchedulerTaskLock(ctx context.Context, sqlDB Handle, id, holder string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := sqlDB.ExecContext(ctx, `UPDATE scheduler_tasks SET locked_by=NULL, locked_at=NULL WHERE id=? AND locked_by=?`, id, holder)
	return HandleQueryError(err)
}

// MarkRunningSchedulerTasksInterrupted recovers tasks left active by a crash.
// It deliberately leaves fail_count and last_error unchanged.
func MarkRunningSchedulerTasksInterrupted(ctx context.Context, sqlDB Handle) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := sqlDB.ExecContext(ctx, `UPDATE scheduler_tasks SET last_status = 'interrupted', locked_by=NULL, locked_at=NULL WHERE last_status = 'running' AND locked_by IS NULL`)
	return HandleQueryError(err)
}

// MarkSchedulerTaskInterrupted records a timed-out shutdown without counting
// the interrupted execution as a failure.
func MarkSchedulerTaskInterrupted(ctx context.Context, sqlDB Handle, id string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := sqlDB.ExecContext(ctx, `UPDATE scheduler_tasks SET last_status = 'interrupted', locked_by=NULL, locked_at=NULL WHERE id = ? AND last_status = 'running'`, id)
	return HandleQueryError(err)
}

// NormalizeSchedulerTaskStatus marks an unknown legacy status interrupted
// only while the lock identity still matches the row inspected at startup.
func NormalizeSchedulerTaskStatus(ctx context.Context, sqlDB Handle, id, status, holder string, lockedAt *time.Time) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var lockedAtValue any
	if lockedAt != nil {
		lockedAtValue = lockedAt.Unix()
	}
	lockPredicate := "locked_by = ?"
	if holder == "" {
		lockPredicate = "(locked_by IS NULL OR locked_by = '')"
	}
	query := `UPDATE scheduler_tasks SET last_status = 'interrupted', locked_by=NULL, locked_at=NULL
		WHERE id = ? AND last_status = ? AND ` + lockPredicate + ` AND locked_at IS ?`
	args := []any{id, status}
	if holder != "" {
		args = append(args, holder)
	}
	args = append(args, lockedAtValue)
	result, err := sqlDB.ExecContext(ctx, query, args...)
	if err != nil {
		return false, HandleQueryError(err)
	}
	changed, err := result.RowsAffected()
	return changed == 1, HandleQueryError(err)
}

// RecordSchedulerRun updates a task's run-state columns after an execution
// and appends a scheduler_history row, per AI.md PART 18 "Task Execution
// Flow".
func RecordSchedulerRun(ctx context.Context, sqlDB Handle, id string, startedAt, finishedAt time.Time, nextRun *time.Time, status, errMsg string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	return WithTransaction(ctx, sqlDB, func(tx *sql.Tx) error {
		var nextRunVal any
		if nextRun != nil {
			nextRunVal = nextRun.Unix()
		}
		failIncr := 0
		runIncr := 0
		switch status {
		case "success":
			runIncr = 1
		case "failed":
			failIncr = 1
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE scheduler_tasks
			SET last_run = ?, next_run = ?, last_status = ?, last_error = ?,
			    run_count = run_count + ?, fail_count = fail_count + ?, locked_by=NULL, locked_at=NULL
			WHERE id = ?`,
			startedAt.Unix(), nextRunVal, status, nullIfEmpty(errMsg), runIncr, failIncr, id); err != nil {
			return err
		}
		durationMS := finishedAt.Sub(startedAt).Milliseconds()
		_, err := tx.ExecContext(ctx, `
			INSERT INTO scheduler_history (task_id, started_at, finished_at, status, error, duration_ms)
			VALUES (?, ?, ?, ?, ?, ?)`,
			id, startedAt.Unix(), finishedAt.Unix(), status, nullIfEmpty(errMsg), durationMS)
		return err
	})
}

// SchedulerHistory returns the most recent runs of task id, newest first,
// capped at limit rows.
func SchedulerHistory(ctx context.Context, sqlDB Handle, id string, limit int) (out []SchedulerHistoryEntry, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	rows, err := sqlDB.QueryContext(ctx, `
		SELECT id, task_id, started_at, finished_at, status, error, duration_ms
		FROM scheduler_history WHERE task_id = ? ORDER BY started_at DESC, id DESC LIMIT ?`, id, limit)
	if err != nil {
		return nil, HandleQueryError(err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			resultErr = errors.Join(resultErr, HandleQueryError(err))
		}
	}()

	for rows.Next() {
		var e SchedulerHistoryEntry
		var startedAt int64
		var finishedAt, durationMS sql.NullInt64
		var errMsg sql.NullString
		if err := rows.Scan(&e.ID, &e.TaskID, &startedAt, &finishedAt, &e.Status, &errMsg, &durationMS); err != nil {
			return nil, HandleQueryError(err)
		}
		e.StartedAt = time.Unix(startedAt, 0).UTC()
		if finishedAt.Valid {
			t := time.Unix(finishedAt.Int64, 0).UTC()
			e.FinishedAt = &t
		}
		e.Error = errMsg.String
		e.DurationMS = durationMS.Int64
		out = append(out, e)
	}
	return out, HandleQueryError(rows.Err())
}

// PruneSchedulerHistory keeps only the most recent keep rows per task_id,
// per AI.md PART 10's commented retention query for scheduler_history.
func PruneSchedulerHistory(ctx context.Context, sqlDB Handle, keep int) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	_, err := sqlDB.ExecContext(ctx, `
		DELETE FROM scheduler_history WHERE id NOT IN (
			SELECT id FROM (
				SELECT id, ROW_NUMBER() OVER (PARTITION BY task_id ORDER BY started_at DESC) AS rn
				FROM scheduler_history
			) WHERE rn <= ?
		)`, keep)
	return HandleQueryError(err)
}

// SchedulerHistoryEntry mirrors one scheduler_history row.
type SchedulerHistoryEntry struct {
	ID         any
	TaskID     string
	StartedAt  time.Time
	FinishedAt *time.Time
	Status     string
	Error      string
	DurationMS int64
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func scanSchedulerTask(row rowScanner) (*SchedulerTask, error) {
	var t SchedulerTask
	var enabled int
	var lastRun, nextRun sql.NullInt64
	var lastStatus, lastError sql.NullString
	var lockedBy sql.NullString
	var lockedAt sql.NullInt64
	if err := row.Scan(&t.ID, &t.Name, &enabled, &t.Schedule, &lastRun, &nextRun, &lastStatus, &lastError, &t.RunCount, &t.FailCount, &lockedBy, &lockedAt); err != nil {
		return nil, HandleQueryError(err)
	}
	t.Enabled = enabled != 0
	if lastRun.Valid {
		v := time.Unix(lastRun.Int64, 0).UTC()
		t.LastRun = &v
	}
	if nextRun.Valid {
		v := time.Unix(nextRun.Int64, 0).UTC()
		t.NextRun = &v
	}
	t.LastStatus = lastStatus.String
	t.LastStatusSet = lastStatus.Valid
	t.LastError = lastError.String
	t.LockedBy = lockedBy.String
	if lockedAt.Valid {
		v := time.Unix(lockedAt.Int64, 0).UTC()
		t.LockedAt = &v
	}
	return &t, nil
}

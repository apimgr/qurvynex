package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// RateLimitCounter is the persisted snapshot of one HMAC-keyed weighted
// sliding-window counter, per AI.md PART 10 and PART 12.
type RateLimitCounter struct {
	Key         string
	Count       int64
	PrevCount   int64
	WindowStart int64
	UpdatedAt   int64
}

// LoadRateLimitCounters restores the last persisted counter snapshot.
func LoadRateLimitCounters(ctx context.Context, handle Handle) (counters []RateLimitCounter, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := handle.QueryContext(ctx, `SELECT key, count, prev_count, window_start, updated_at FROM rate_limits`)
	if err != nil {
		return nil, fmt.Errorf("db: load rate-limit counters: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("db: close rate-limit counters: %w", err))
		}
	}()
	for rows.Next() {
		var counter RateLimitCounter
		if err := rows.Scan(&counter.Key, &counter.Count, &counter.PrevCount, &counter.WindowStart, &counter.UpdatedAt); err != nil {
			return nil, fmt.Errorf("db: read rate-limit counter: %w", err)
		}
		counters = append(counters, counter)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("db: read rate-limit counters: %w", err)
	}
	return counters, nil
}

// SaveRateLimitCounters atomically persists a hot counter snapshot. Requests
// update memory; this batch is flushed every 30 seconds and on shutdown.
func SaveRateLimitCounters(ctx context.Context, handle Handle, counters []RateLimitCounter) error {
	if handle == nil || len(counters) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stamp := time.Now().Unix()
	err := WithTransaction(ctx, handle, func(tx *sql.Tx) error {
		for _, counter := range counters {
			if _, err := tx.ExecContext(ctx, `INSERT INTO rate_limits(key,count,prev_count,window_start,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET count=excluded.count,prev_count=excluded.prev_count,window_start=excluded.window_start,updated_at=excluded.updated_at`, counter.Key, counter.Count, counter.PrevCount, counter.WindowStart, stamp); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM rate_limits WHERE window_start + ? <= ?`, int64((48 * time.Hour).Seconds()), stamp)
		return err
	})
	if err != nil {
		return fmt.Errorf("db: persist rate-limit counters: %w", err)
	}
	return nil
}

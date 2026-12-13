package db

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// IPBlockRecord is one persisted automatic temporary block.
type IPBlockRecord struct {
	IP           string
	Reason       string
	BlockedAt    time.Time
	ExpiresAt    time.Time
	OffenseCount int
	AutoBlocked  bool
}

// LoadIPBlocks removes expired rows and returns the active automatic blocks.
func LoadIPBlocks(ctx context.Context, handle Handle, now time.Time) (blocks []IPBlockRecord, resultErr error) {
	if handle == nil {
		return nil, errors.New("db: load IP blocks requires a database")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := handle.ExecContext(ctx, `DELETE FROM ip_blocks WHERE expires_at <= ?`, now.Unix()); err != nil {
		return nil, fmt.Errorf("db: remove expired IP blocks: %w", err)
	}
	rows, err := handle.QueryContext(ctx, `SELECT ip, reason, blocked_at, expires_at, offense_count, auto_blocked FROM ip_blocks WHERE expires_at > ?`, now.Unix())
	if err != nil {
		return nil, fmt.Errorf("db: load IP blocks: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("db: close IP block rows: %w", err))
		}
	}()
	for rows.Next() {
		var block IPBlockRecord
		var blockedAt, expiresAt int64
		var autoBlocked int
		if err := rows.Scan(&block.IP, &block.Reason, &blockedAt, &expiresAt, &block.OffenseCount, &autoBlocked); err != nil {
			return nil, fmt.Errorf("db: read IP block: %w", err)
		}
		block.BlockedAt = time.Unix(blockedAt, 0).UTC()
		block.ExpiresAt = time.Unix(expiresAt, 0).UTC()
		block.AutoBlocked = autoBlocked != 0
		blocks = append(blocks, block)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("db: read IP blocks: %w", err)
	}
	return blocks, nil
}

// SaveIPBlock creates or extends one automatic temporary block.
func SaveIPBlock(ctx context.Context, handle Handle, block IPBlockRecord) error {
	if handle == nil || block.IP == "" || !block.ExpiresAt.After(block.BlockedAt) {
		return errors.New("db: invalid temporary IP block")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	autoBlocked := 0
	if block.AutoBlocked {
		autoBlocked = 1
	}
	_, err := handle.ExecContext(ctx, `INSERT INTO ip_blocks(ip,reason,blocked_at,expires_at,offense_count,auto_blocked)
		VALUES(?,?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason,blocked_at=excluded.blocked_at,
		expires_at=excluded.expires_at,offense_count=excluded.offense_count,auto_blocked=excluded.auto_blocked`,
		block.IP, block.Reason, block.BlockedAt.Unix(), block.ExpiresAt.Unix(), block.OffenseCount, autoBlocked)
	if err != nil {
		return fmt.Errorf("db: save temporary IP block: %w", err)
	}
	return nil
}

// DeleteIPBlock removes one automatic temporary block.
func DeleteIPBlock(ctx context.Context, handle Handle, ip string) error {
	if handle == nil || ip == "" {
		return errors.New("db: delete IP block requires a database and IP")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := handle.ExecContext(ctx, `DELETE FROM ip_blocks WHERE ip = ?`, ip); err != nil {
		return fmt.Errorf("db: delete temporary IP block: %w", err)
	}
	return nil
}

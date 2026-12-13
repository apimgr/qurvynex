package db

import (
	"context"
	"errors"
	"time"
)

// UpdateCheckState is the last successful release check for this server.
type UpdateCheckState struct {
	Channel        string
	CurrentVersion string
	LatestVersion  string
	Available      bool
	CheckedAt      time.Time
}

// SaveUpdateCheckState atomically replaces the singleton server result.
func SaveUpdateCheckState(ctx context.Context, sqlDB Handle, state UpdateCheckState) error {
	if state.Channel == "" || state.CurrentVersion == "" || state.LatestVersion == "" || state.CheckedAt.IsZero() {
		return errors.New("db: update check state is incomplete")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := sqlDB.ExecContext(ctx, `INSERT INTO update_check_state
		(id, channel, current_version, latest_version, available, checked_at)
		VALUES ('server', ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET channel=excluded.channel,
		current_version=excluded.current_version, latest_version=excluded.latest_version,
		available=excluded.available, checked_at=excluded.checked_at`,
		state.Channel, state.CurrentVersion, state.LatestVersion, state.Available, state.CheckedAt.UTC().Unix())
	return HandleQueryError(err)
}

// GetUpdateCheckState reads the last successful server update check.
func GetUpdateCheckState(ctx context.Context, sqlDB Handle) (*UpdateCheckState, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	state := new(UpdateCheckState)
	var available int
	var checkedAt int64
	err := sqlDB.QueryRowContext(ctx, `SELECT channel, current_version, latest_version, available, checked_at
		FROM update_check_state WHERE id = 'server'`).Scan(
		&state.Channel, &state.CurrentVersion, &state.LatestVersion, &available, &checkedAt)
	if err != nil {
		return nil, HandleQueryError(err)
	}
	state.Available = available != 0
	state.CheckedAt = time.Unix(checkedAt, 0).UTC()
	return state, nil
}

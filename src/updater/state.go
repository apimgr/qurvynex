package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// StateFile is the name of the update state file kept in the data
// directory. It exists because AI.md PART 22 requires the "update
// available" notice to fire "once per version ... not re-sent on every
// task run", and to surface in `--status` output without the status check
// making a network call of its own.
const StateFile = "update.json"

// State is the persisted result of the most recent update check.
type State struct {
	// Branch is the channel the check ran against.
	Branch string `json:"branch"`
	// CheckedAt is when the check completed (UTC).
	CheckedAt time.Time `json:"checked_at"`
	// AvailableVersion is the version the check found, empty when the
	// running build is current.
	AvailableVersion string `json:"available_version,omitempty"`
	// NotifiedKey is Release.Key of the version the operator has already
	// been told about, so the WARN log fires once per version.
	NotifiedKey string `json:"notified_key,omitempty"`
	// FailedKey prevents repeated staging of a release whose privileged
	// apply step failed. A different release key remains eligible.
	FailedKey        string `json:"failed_key,omitempty"`
	PendingUpdateKey string `json:"pending_update_key,omitempty"`
	// PendingInstalledVersion is consumed by the new process after a
	// successful staged replace to deliver the update_installed event once.
	PendingInstalledVersion string `json:"pending_installed_version,omitempty"`
	PendingPreviousVersion  string `json:"pending_previous_version,omitempty"`
}

// StatePath returns the update state file path inside dataDir.
func StatePath(dataDir string) string {
	return filepath.Join(dataDir, StateFile)
}

// LoadState reads path. A missing or unreadable file yields the zero
// State and no error: the state is a cache, never a source of truth, and
// losing it costs at most one duplicate notification.
func LoadState(path string) State {
	data, err := os.ReadFile(path)
	if err != nil {
		return State{}
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return State{}
	}
	return s
}

// SaveState writes s to path atomically, so a crash mid-write cannot
// leave a truncated file behind.
func SaveState(path string, s State) (resultErr error) {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("updater: create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, StateFile+".*")
	if err != nil {
		return fmt.Errorf("updater: create temp state: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		if err := os.Remove(tmpPath); err != nil && !os.IsNotExist(err) {
			resultErr = errors.Join(resultErr, fmt.Errorf("updater: remove temp state: %w", err))
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("updater: write state: %w", errors.Join(err, tmp.Close()))
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("updater: sync state: %w", errors.Join(err, tmp.Close()))
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("updater: close state: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o640); err != nil {
		return fmt.Errorf("updater: chmod state: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("updater: replace state: %w", err)
	}
	return nil
}

// MarkFailedUpdate prevents the scheduler from staging the same release
// again after a verified rollback.
func MarkFailedUpdate(path, version string) error {
	state := LoadState(path)
	key := state.PendingUpdateKey
	if key == "" {
		key = releaseKeyFromVersion(version)
	}
	state.FailedKey = key
	state.PendingUpdateKey = ""
	state.PendingInstalledVersion = ""
	state.PendingPreviousVersion = ""
	return SaveState(path, state)
}

func releaseKeyFromVersion(version string) string {
	const prefix = "devel (published "
	if strings.HasPrefix(version, prefix) && strings.HasSuffix(version, ")") {
		published, err := time.Parse(time.RFC3339, strings.TrimSuffix(strings.TrimPrefix(version, prefix), ")"))
		if err == nil {
			return DevelTag + "@" + published.UTC().Format(time.RFC3339)
		}
	}
	return version
}

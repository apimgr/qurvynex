package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type pendingUpdate struct {
	PreviousVersion  string           `json:"previous_version"`
	AttemptedVersion string           `json:"attempted_version"`
	InstallPath      string           `json:"install_path"`
	Attempt          string           `json:"attempt,omitempty"`
	Original         rollbackMetadata `json:"original"`
}

type RollbackNotice struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	FailureStage     string `json:"failure_stage"`
	Reason           string `json:"reason"`
	Audited          bool   `json:"audited,omitempty"`
}

// PendingUpdateDetails is the non-secret recovery information an elevated
// updater needs when it resumes an interrupted Windows service update.
type PendingUpdateDetails struct {
	PreviousVersion  string
	AttemptedVersion string
}

// CurrentPendingUpdate reads the protected pending record and matching ready
// marker for the installed executable.
func CurrentPendingUpdate(dataDir string) (*PendingUpdateDetails, bool, error) {
	binary, err := os.Executable()
	if err != nil {
		return nil, false, err
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		return nil, false, err
	}
	data, err := os.ReadFile(pendingPath(binary))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	var pending pendingUpdate
	if err := json.Unmarshal(data, &pending); err != nil || pending.InstallPath != binary || pending.PreviousVersion == "" || pending.AttemptedVersion == "" || strings.ContainsAny(pending.AttemptedVersion, `/\\`) {
		return nil, false, errors.New("updater: pending recovery record is invalid")
	}
	details := &PendingUpdateDetails{PreviousVersion: pending.PreviousVersion, AttemptedVersion: pending.AttemptedVersion}
	ready, err := os.ReadFile(updateMarker(dataDir, pending.AttemptedVersion, ".ready"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return details, false, nil
		}
		return nil, false, err
	}
	return details, strings.TrimSpace(string(ready)) == pending.AttemptedVersion, nil
}

func pendingPath(binaryPath string) string { return binaryPath + ".update-pending.json" }

func updateMarker(dataDir, version, suffix string) string {
	markerVersion := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-@", r) {
			return r
		}
		return '_'
	}, version)
	return filepath.Join(dataDir, "update", markerVersion+suffix)
}

// PreparePendingUpdate preserves the current executable beside the install
// path and writes the record required to finalize or recover the candidate.
func PreparePendingUpdate(binaryPath, dataDir, previousVersion, attemptedVersion string) error {
	if previousVersion == "" || attemptedVersion == "" || strings.ContainsAny(attemptedVersion, `/\\`) {
		return errors.New("updater: invalid pending update version")
	}
	if _, err := os.Lstat(pendingPath(binaryPath)); err == nil {
		return errors.New("updater: a previous update is still pending")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("updater: inspect pending update record: %w", err)
	}
	readyPath := updateMarker(dataDir, attemptedVersion, ".ready")
	if err := os.Remove(readyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("updater: clear stale readiness marker: %w", err)
	}
	info, err := os.Lstat(binaryPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("updater: installed executable is missing or unsafe")
	}
	original, err := rollbackFileMetadata(binaryPath, info)
	if err != nil {
		return err
	}
	original.Mode = uint32(info.Mode().Perm())
	previous := binaryPath + ".previous"
	if err := copyExecutable(binaryPath, previous, 0o600); err != nil {
		return fmt.Errorf("updater: preserve previous executable: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "update"), 0o700); err != nil {
		return fmt.Errorf("updater: create update marker directory: %w", err)
	}
	pending := pendingUpdate{PreviousVersion: previousVersion, AttemptedVersion: attemptedVersion, InstallPath: binaryPath, Original: original}
	if runtime.GOOS == "windows" {
		pending.Attempt = attemptedVersion
	}
	data, err := json.Marshal(pending)
	if err != nil {
		return err
	}
	return atomicUpdateFile(pendingPath(binaryPath), append(data, '\n'), 0o600)
}

// HasAnyPendingUpdate reports whether the current executable has an update
// awaiting readiness or recovery.
func HasAnyPendingUpdate() bool {
	binary, err := os.Executable()
	if err != nil {
		return false
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		return false
	}
	info, err := os.Lstat(pendingPath(binary))
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

// WriteUpdateAttempt creates the one-shot marker consumed by an unsupervised
// or SCM-started candidate.
func WriteUpdateAttempt(dataDir, version string) error {
	if version == "" || strings.ContainsAny(version, `/\\`) {
		return errors.New("updater: invalid update attempt version")
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "update"), 0o700); err != nil {
		return err
	}
	path := updateMarker(dataDir, version, ".attempt")
	if err := atomicUpdateFile(path, []byte(version+"\n"), 0o600); err != nil {
		return err
	}
	if err := setUpdateAttemptOwner(path); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// ConsumeUpdateAttempt atomically claims the one-shot marker for this start.
func ConsumeUpdateAttempt(dataDir, version string) (bool, error) {
	binary, err := os.Executable()
	if err != nil {
		return false, err
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		return false, err
	}
	return consumeUpdateAttempt(dataDir, version, binary)
}

func consumeUpdateAttempt(dataDir, version, binary string) (bool, error) {
	if version == "" || strings.ContainsAny(version, `/\\`) {
		return false, errors.New("updater: invalid update attempt version")
	}
	pendingData, err := os.ReadFile(pendingPath(binary))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	var pending pendingUpdate
	if err := json.Unmarshal(pendingData, &pending); err != nil {
		return false, fmt.Errorf("updater: read pending update: %w", err)
	}
	if pending.AttemptedVersion != version || pending.InstallPath != binary || (pending.Attempt != "" && pending.Attempt != version) {
		return false, nil
	}
	consumed := updateMarker(dataDir, version, ".attempt.consumed")
	if os.Getenv(updateAttemptEnvironment()) == version {
		if err := atomicUpdateFile(consumed, []byte(version+"\n"), 0o600); err != nil {
			return false, fmt.Errorf("updater: persist consumed update attempt: %w", err)
		}
		_ = os.Unsetenv(updateAttemptEnvironment())
		return true, nil
	}
	path := updateMarker(dataDir, version, ".attempt")
	marker, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if strings.TrimSpace(string(marker)) != version {
		return false, errors.New("updater: attempt marker version does not match pending update")
	}
	if err := os.Rename(path, consumed); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("updater: consume update attempt: %w", err)
	}
	return true, nil
}

func updateAttemptEnvironment() string { return "SHORTNER_UPDATE_ATTEMPT" }

// MarkUpdateReady records that the candidate's listeners are bound.
func MarkUpdateReady(dataDir, version string) error {
	if version == "" || strings.ContainsAny(version, `/\\`) {
		return errors.New("updater: invalid ready version")
	}
	return atomicUpdateFile(updateMarker(dataDir, version, ".ready"), []byte(version+"\n"), 0o600)
}

// WriteRollbackNotice leaves a one-shot notification handoff for the
// restored server process.
func WriteRollbackNotice(dataDir string, notice RollbackNotice) error {
	if notice.AttemptedVersion == "" || strings.ContainsAny(notice.AttemptedVersion, `/\\`) || notice.PreviousVersion == "" || notice.FailureStage == "" || notice.Reason == "" {
		return errors.New("updater: rollback notice is incomplete")
	}
	data, err := json.Marshal(notice)
	if err != nil {
		return err
	}
	path := updateMarker(dataDir, notice.AttemptedVersion, ".rolled_back")
	if err := atomicUpdateFile(path, append(data, '\n'), 0o600); err != nil {
		return err
	}
	if err := setUpdateAttemptOwner(path); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// ConsumeRollbackNotice reads and removes a pending rollback notification.
func ConsumeRollbackNotice(dataDir string) (RollbackNotice, error) {
	entries, err := os.ReadDir(filepath.Join(dataDir, "update"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return RollbackNotice{}, nil
		}
		return RollbackNotice{}, err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".rolled_back") {
			continue
		}
		path := filepath.Join(dataDir, "update", entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			return RollbackNotice{}, err
		}
		var notice RollbackNotice
		if err := json.Unmarshal(data, &notice); err != nil {
			return RollbackNotice{}, fmt.Errorf("updater: read rollback notice: %w", err)
		}
		return notice, nil
	}
	return RollbackNotice{}, nil
}

// RemoveRollbackNotice deletes the handoff only after the update_failed
// notification has been accepted by the notifier.
func RemoveRollbackNotice(dataDir, version string) error {
	if version == "" || strings.ContainsAny(version, `/\\`) {
		return errors.New("updater: invalid rollback notice version")
	}
	if err := os.Remove(updateMarker(dataDir, version, ".rolled_back")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// RecoverUnreadyUpdate restores a candidate after its one-shot start was
// consumed without a matching readiness marker. Windows SCM services are
// recovered by the elevated updater process, never by the service account.
func RecoverUnreadyUpdate(dataDir, version string) (bool, error) {
	binary, err := os.Executable()
	if err != nil {
		return false, err
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		return false, err
	}
	return recoverUnreadyUpdate(dataDir, version, binary, isWindowsServiceProcess(), os.Getenv(updateAttemptEnvironment()))
}

func recoverUnreadyUpdate(dataDir, version, binary string, windowsService bool, attemptEnvironment string) (bool, error) {
	data, err := os.ReadFile(pendingPath(binary))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	var pending pendingUpdate
	if err := json.Unmarshal(data, &pending); err != nil {
		return false, err
	}
	if pending.AttemptedVersion != version || pending.InstallPath != binary || windowsService || attemptEnvironment == version {
		return false, nil
	}
	if ready, err := os.ReadFile(updateMarker(dataDir, version, ".ready")); err == nil && strings.TrimSpace(string(ready)) == version {
		if err := FinalizePendingUpdate(binary, dataDir, version); err != nil {
			return false, err
		}
		return false, nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if _, err := os.Stat(updateMarker(dataDir, version, ".attempt.consumed")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if err := RestorePendingUpdate(binary); err != nil {
		return false, err
	}
	if err := WriteRollbackNotice(dataDir, RollbackNotice{PreviousVersion: pending.PreviousVersion, AttemptedVersion: version, FailureStage: "readiness", Reason: "candidate exited before readiness"}); err != nil {
		return false, err
	}
	if runtime.GOOS != "windows" {
		if err := ClearPendingAfterRollback(binary, dataDir, version); err != nil {
			return false, err
		}
	}
	return true, nil
}

// CleanupRolledBackUpdate removes Windows recovery files on the restored
// version's next start, after the failed candidate image has exited.
func CleanupRolledBackUpdate(dataDir, currentVersion string) error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(pendingPath(binary))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var pending pendingUpdate
	if err := json.Unmarshal(data, &pending); err != nil {
		return err
	}
	if pending.PreviousVersion != currentVersion || pending.InstallPath != binary {
		return nil
	}
	if _, err := os.Stat(updateMarker(dataDir, pending.AttemptedVersion, ".rolled_back")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return ClearPendingAfterRollback(binary, dataDir, pending.AttemptedVersion)
}

// MarkReadyForCurrentUpdate writes readiness only when the installed version
// matches an outstanding protected pending record.
func MarkReadyForCurrentUpdate(dataDir, version string) error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(pendingPath(binary))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var pending pendingUpdate
	if err := json.Unmarshal(data, &pending); err != nil {
		return fmt.Errorf("updater: read pending update: %w", err)
	}
	if pending.AttemptedVersion != version || pending.InstallPath != binary {
		return nil
	}
	return MarkUpdateReady(dataDir, version)
}

// WaitUpdateReady waits for a candidate's readiness marker until timeout.
func WaitUpdateReady(dataDir, version string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(updateMarker(dataDir, version, ".ready"))
		if err == nil && strings.TrimSpace(string(data)) == version {
			return nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("updater: version %s did not become ready before timeout", version)
}

// RestorePendingUpdate restores the protected sibling executable after a
// candidate fails its readiness check.
func RestorePendingUpdate(binaryPath string) error {
	previous := binaryPath + ".previous"
	info, err := os.Lstat(previous)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("updater: previous executable is missing or unsafe")
	}
	data, err := os.ReadFile(pendingPath(binaryPath))
	if err != nil {
		return fmt.Errorf("updater: pending recovery record is unavailable: %w", err)
	}
	var pending pendingUpdate
	if err := json.Unmarshal(data, &pending); err != nil || pending.InstallPath != binaryPath || pending.Original.Mode == 0 {
		return errors.New("updater: pending recovery record is invalid")
	}
	if err := restorePendingBinary(binaryPath, previous); err != nil {
		return err
	}
	return restoreRollbackFileMetadata(binaryPath, pending.Original)
}

// FinalizePendingUpdate removes rollback state after readiness is confirmed.
func FinalizePendingUpdate(binaryPath, dataDir, version string) error {
	for _, path := range []string{
		pendingPath(binaryPath), binaryPath + ".previous",
		binaryPath + ".candidate-failed",
		updateMarker(dataDir, version, ".attempt"),
		updateMarker(dataDir, version, ".attempt.consumed"),
		updateMarker(dataDir, version, ".ready"),
	} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("updater: finalize pending update: %w", err)
		}
	}
	return removeFailedRunningImage(binaryPath + ".failed")
}

// ClearPendingAfterRollback removes only state that is no longer needed
// after the prior executable has been restored.
func ClearPendingAfterRollback(binaryPath, dataDir, version string) error {
	for _, path := range []string{
		pendingPath(binaryPath), binaryPath + ".previous", binaryPath + ".candidate-failed",
		updateMarker(dataDir, version, ".attempt"), updateMarker(dataDir, version, ".attempt.consumed"), updateMarker(dataDir, version, ".ready"),
	} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("updater: clear rolled back update state: %w", err)
		}
	}
	if err := removeFailedRunningImage(binaryPath + ".failed"); err != nil {
		return err
	}
	return nil
}

// ClearPendingAfterRollbackForCurrent resolves the running executable path
// before removing its completed rollback state.
func ClearPendingAfterRollbackForCurrent(dataDir, version string) error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		return err
	}
	return ClearPendingAfterRollback(binary, dataDir, version)
}

// FinalizeCurrentPendingUpdate resolves the running executable and finalizes
// its matching pending update.
func FinalizeCurrentPendingUpdate(dataDir, version string) error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		return err
	}
	if err := FinalizePendingUpdate(binary, dataDir, version); err != nil {
		return err
	}
	statePath := StatePath(dataDir)
	state := LoadState(statePath)
	if state.PendingInstalledVersion == version {
		state.PendingInstalledVersion = ""
		state.PendingPreviousVersion = ""
		state.PendingUpdateKey = ""
		return SaveState(statePath, state)
	}
	return nil
}

// HasPendingUpdate reports whether the current executable has a matching
// pending record for version.
func HasPendingUpdate(version string) bool {
	binary, err := os.Executable()
	if err != nil {
		return false
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		return false
	}
	data, err := os.ReadFile(pendingPath(binary))
	if err != nil {
		return false
	}
	var pending pendingUpdate
	return json.Unmarshal(data, &pending) == nil && pending.AttemptedVersion == version && pending.InstallPath == binary
}

// RestoreCurrentPendingUpdate restores the previous version of the running
// executable after readiness fails.
func RestoreCurrentPendingUpdate() error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		return err
	}
	if err := stopServiceForUpdate(); err != nil {
		return err
	}
	return RestorePendingUpdate(binary)
}

func copyExecutable(source, destination string, mode os.FileMode) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	inputCloseErr := in.Close()
	syncErr := out.Sync()
	closeErr := out.Close()
	if err := errors.Join(copyErr, inputCloseErr, syncErr, closeErr); err != nil {
		_ = os.Remove(destination)
		return err
	}
	return nil
}

func atomicUpdateFile(path string, data []byte, mode os.FileMode) (resultErr error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".update-marker-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		if err := os.Remove(tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		syncErr := dir.Sync()
		closeErr := dir.Close()
		if err := errors.Join(syncErr, closeErr); err != nil {
			return err
		}
	}
	return nil
}

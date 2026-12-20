package updater

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUpdateMarkerSanitizesDevelVersionForWindowsPaths(t *testing.T) {
	version := (Release{TagName: DevelTag, PublishedAt: time.Date(2026, 12, 13, 6, 0, 0, 0, time.UTC)}).Version()
	path := updateMarker(t.TempDir(), version, ".ready")
	if strings.ContainsAny(filepath.Base(path), `:/\\`) {
		t.Fatalf("marker filename %q contains a path-invalid separator", filepath.Base(path))
	}
}

func TestAttemptMarkerIsOneShotAndBoundToPendingVersion(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	binary := filepath.Join(root, "qurvynex")
	if err := os.WriteFile(binary, []byte("previous"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := PreparePendingUpdate(binary, dataDir, "v1", "v2"); err != nil {
		t.Fatal(err)
	}
	if err := WriteUpdateAttempt(dataDir, "v2"); err != nil {
		t.Fatal(err)
	}
	if claimed, err := consumeUpdateAttempt(dataDir, "v1", binary); err != nil || claimed {
		t.Fatalf("consume mismatched version = %t, %v", claimed, err)
	}
	if claimed, err := consumeUpdateAttempt(dataDir, "v2", binary); err != nil || !claimed {
		t.Fatalf("consume matching version = %t, %v", claimed, err)
	}
	if claimed, err := consumeUpdateAttempt(dataDir, "v2", binary); err != nil || claimed {
		t.Fatalf("consume marker twice = %t, %v", claimed, err)
	}
	if _, err := os.Stat(updateMarker(dataDir, "v2", ".attempt.consumed")); err != nil {
		t.Fatalf("consumed marker missing: %v", err)
	}
}

func TestEnvironmentAttemptIsAcceptedOnlyForMatchingPendingVersion(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	binary := filepath.Join(root, "qurvynex")
	if err := os.WriteFile(binary, []byte("previous"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := PreparePendingUpdate(binary, dataDir, "v1", "v2"); err != nil {
		t.Fatal(err)
	}
	t.Setenv(updateAttemptEnvironment(), "v2")
	if claimed, err := consumeUpdateAttempt(dataDir, "v1", binary); err != nil || claimed {
		t.Fatalf("mismatched environment attempt = %t, %v", claimed, err)
	}
	if claimed, err := consumeUpdateAttempt(dataDir, "v2", binary); err != nil || !claimed {
		t.Fatalf("matching environment attempt = %t, %v", claimed, err)
	}
	if _, err := os.Stat(updateMarker(dataDir, "v2", ".attempt.consumed")); err != nil {
		t.Fatalf("environment attempt did not persist consumed marker: %v", err)
	}
}

func TestUnreadyEnvironmentAttemptRestoresPreviousBinary(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	binary := filepath.Join(root, "qurvynex")
	if err := os.WriteFile(binary, []byte("previous"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := PreparePendingUpdate(binary, dataDir, "v1", "v2"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary, []byte("candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(updateAttemptEnvironment(), "v2")
	if claimed, err := consumeUpdateAttempt(dataDir, "v2", binary); err != nil || !claimed {
		t.Fatalf("consume environment attempt = %t, %v", claimed, err)
	}
	if recovered, err := recoverUnreadyUpdate(dataDir, "v2", binary, false, os.Getenv(updateAttemptEnvironment())); err != nil || !recovered {
		t.Fatalf("recover unready candidate = %t, %v", recovered, err)
	}
	data, err := os.ReadFile(binary)
	if err != nil || string(data) != "previous" {
		t.Fatalf("recovered binary = %q, %v", data, err)
	}
	if _, err := os.Stat(pendingPath(binary)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pending update record remains after recovery: %v", err)
	}
}

func TestReadyWaitAndFinalizePendingUpdate(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	binary := filepath.Join(root, "qurvynex")
	if err := os.WriteFile(binary, []byte("previous"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := PreparePendingUpdate(binary, dataDir, "v1", "v2"); err != nil {
		t.Fatal(err)
	}
	if err := WriteUpdateAttempt(dataDir, "v2"); err != nil {
		t.Fatal(err)
	}
	if err := MarkUpdateReady(dataDir, "v2"); err != nil {
		t.Fatal(err)
	}
	if err := WaitUpdateReady(dataDir, "v2", time.Second); err != nil {
		t.Fatal(err)
	}
	if err := FinalizePendingUpdate(binary, dataDir, "v2"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{pendingPath(binary), binary + ".previous", updateMarker(dataDir, "v2", ".attempt"), updateMarker(dataDir, "v2", ".ready")} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("finalized path %s still exists: %v", path, err)
		}
	}
}

func TestRestorePendingUpdateRestoresBytesAndMode(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "qurvynex")
	if err := os.WriteFile(binary, []byte("previous bytes"), 0o751); err != nil {
		t.Fatal(err)
	}
	if err := PreparePendingUpdate(binary, filepath.Join(root, "data"), "v1", "v2"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary, []byte("candidate bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := RestorePendingUpdate(binary); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(binary)
	if err != nil || string(data) != "previous bytes" {
		t.Fatalf("restored bytes = %q, %v", data, err)
	}
	info, err := os.Stat(binary)
	if err != nil || info.Mode().Perm() != 0o751 {
		t.Fatalf("restored mode = %v, %v", info, err)
	}
}

func TestWaitUpdateReadyTimesOut(t *testing.T) {
	if err := WaitUpdateReady(t.TempDir(), "v2", time.Millisecond); err == nil {
		t.Fatal("WaitUpdateReady() succeeded without a marker")
	}
}

func TestPendingRecordIncludesWindowsAttemptField(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "qurvynex")
	dataDir := filepath.Join(root, "data")
	if err := os.WriteFile(binary, []byte("previous"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := PreparePendingUpdate(binary, dataDir, "v1", "v2"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(pendingPath(binary))
	if err != nil {
		t.Fatal(err)
	}
	var record pendingUpdate
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	if record.PreviousVersion != "v1" || record.AttemptedVersion != "v2" || record.InstallPath != binary {
		t.Fatalf("pending record = %+v", record)
	}
}

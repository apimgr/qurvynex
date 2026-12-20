package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func cleanupPendingTestBinary(t *testing.T) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, path := range []string{pendingPath(binary), binary + ".previous", binary + ".failed", binary + ".candidate-failed"} {
			_ = os.Remove(path)
		}
	})
}

// ago returns a UTC timestamp days in the past, for defer-window tests.
func ago(days int) time.Time {
	return time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour)
}

func TestValidBranch(t *testing.T) {
	for _, name := range Branches {
		if !ValidBranch(name) {
			t.Errorf("ValidBranch(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"", "nightly", "Stable", "release"} {
		if ValidBranch(name) {
			t.Errorf("ValidBranch(%q) = true, want false", name)
		}
	}
}

func TestNormalizeBranchAliases(t *testing.T) {
	for _, alias := range []string{"daily", "rolling", "dev", "development"} {
		if got := NormalizeBranch(alias); got != BranchDevel {
			t.Errorf("NormalizeBranch(%q) = %q, want %q", alias, got, BranchDevel)
		}
	}
}

func TestCreateUpdateTempDirIsProjectScoped(t *testing.T) {
	tempRoot := t.TempDir()
	t.Setenv("TMPDIR", tempRoot)

	dir, err := createUpdateTempDir()
	if err != nil {
		t.Fatalf("createUpdateTempDir() error = %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	wantPrefix := filepath.Join(tempRoot, repoOwner, repoName, "runs", repoName+"-")
	if !strings.HasPrefix(dir, wantPrefix) {
		t.Errorf("temp dir = %q, want prefix %q", dir, wantPrefix)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat temp dir: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Errorf("temp dir permissions = %o, want 700", info.Mode().Perm())
	}
}

func TestReleaseVersionAndKey(t *testing.T) {
	published := time.Date(2026, 8, 19, 6, 0, 0, 0, time.UTC)
	stable := Release{TagName: "v1.2.3", PublishedAt: published}
	if got := stable.Version(); got != "1.2.3" {
		t.Errorf("Version() = %q, want 1.2.3", got)
	}
	if got := stable.Key(); got != "v1.2.3" {
		t.Errorf("Key() = %q, want v1.2.3", got)
	}

	// The rolling devel tag never changes, so both the label and the
	// notification key must be derived from the publish time instead.
	devel := Release{TagName: DevelTag, Prerelease: true, PublishedAt: published}
	if got := devel.Version(); !strings.Contains(got, "2026-08-19T06:00:00Z") {
		t.Errorf("Version() = %q, want the publish time", got)
	}
	if got := devel.Key(); got != "devel@2026-08-19T06:00:00Z" {
		t.Errorf("Key() = %q, want the publish-time key", got)
	}
	second := Release{TagName: DevelTag, Prerelease: true, PublishedAt: published.Add(24 * time.Hour)}
	if devel.Key() == second.Key() {
		t.Error("two nightly rebuilds share a notification key; the notice would fire only once")
	}
}

func TestMatchesBranch(t *testing.T) {
	stable := Release{TagName: "v1.0.0"}
	beta := Release{TagName: "20251205143022-beta", Prerelease: true}
	devel := Release{TagName: DevelTag, Prerelease: true}
	other := Release{TagName: "v2.0.0-rc1", Prerelease: true}

	tests := []struct {
		name    string
		release Release
		branch  string
		want    bool
	}{
		// Channels are cumulative: stable releases match everywhere.
		{"stable/stable", stable, BranchStable, true},
		{"stable/beta", stable, BranchBeta, true},
		{"stable/devel", stable, BranchDevel, true},
		{"beta/stable", beta, BranchStable, false},
		{"beta/beta", beta, BranchBeta, true},
		{"beta/devel", beta, BranchDevel, true},
		{"devel/stable", devel, BranchStable, false},
		{"devel/beta", devel, BranchBeta, false},
		{"devel/devel", devel, BranchDevel, true},
		{"rc/devel", other, BranchDevel, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchesBranch(tt.release, tt.branch); got != tt.want {
				t.Errorf("matchesBranch(%q, %q) = %v, want %v", tt.release.TagName, tt.branch, got, tt.want)
			}
		})
	}
}

func TestEligible(t *testing.T) {
	tests := []struct {
		name      string
		release   Release
		deferDays int
		want      bool
	}{
		{"no window", Release{PublishedAt: ago(0)}, 0, true},
		{"negative window", Release{PublishedAt: ago(0)}, -5, true},
		{"no publish date without window", Release{}, 0, true},
		{"no publish date with window", Release{}, 30, false},
		{"aged past window", Release{PublishedAt: ago(40)}, 30, true},
		{"exactly at window", Release{PublishedAt: ago(30)}, 30, true},
		{"inside window", Release{PublishedAt: ago(5)}, 30, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Eligible(tt.release, tt.deferDays, time.Now().UTC()); got != tt.want {
				t.Errorf("Eligible = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSelect(t *testing.T) {
	now := time.Now().UTC()
	// GitHub returns releases newest-first; these mirror the AI.md PART 22
	// "Defer Semantics" worked example.
	releases := []Release{
		{TagName: "v1.2.4", PublishedAt: ago(5)},
		{TagName: "20260810000000-beta", Prerelease: true, PublishedAt: ago(10)},
		{TagName: "v1.2.3", PublishedAt: ago(40)},
		{TagName: "v1.2.2", PublishedAt: ago(90)},
	}

	tests := []struct {
		name      string
		current   string
		branch    string
		deferDays int
		want      string
	}{
		{"newest stable", "v1.2.2", BranchStable, 0, "v1.2.4"},
		{"defer window picks the aged release", "v1.2.2", BranchStable, 30, "v1.2.3"},
		{"beta sees betas and stables", "v1.2.2", BranchBeta, 0, "v1.2.4"},
		{"already current", "v1.2.4", BranchStable, 0, ""},
		{"current is newest stable, beta channel", "v1.2.4", BranchBeta, 0, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Select(releases, tt.current, tt.branch, 0, tt.deferDays, now)
			if tt.want == "" {
				if got != nil {
					t.Fatalf("Select = %q, want nil", got.TagName)
				}
				return
			}
			if got == nil {
				t.Fatalf("Select = nil, want %q", tt.want)
			}
			if got.TagName != tt.want {
				t.Errorf("Select = %q, want %q", got.TagName, tt.want)
			}
		})
	}
}

func TestSelectUsesVersionOrderingAndStrictReleaseTags(t *testing.T) {
	now := time.Now().UTC()
	olderPublished := now.Add(-30 * 24 * time.Hour)
	newerPublished := now.Add(-2 * 24 * time.Hour)
	releases := []Release{
		{TagName: "v1.9.9", PublishedAt: newerPublished},
		{TagName: "v1.10.0", PublishedAt: olderPublished},
		{TagName: "v1.9.0", PublishedAt: now.Add(-60 * 24 * time.Hour)},
		{TagName: "v1.11.0-rc1", PublishedAt: now},
		{TagName: "20261213060000-beta", Prerelease: true, PublishedAt: now.Add(-time.Hour)},
		{TagName: "20261213600000-beta", Prerelease: true, PublishedAt: now},
	}
	if got := Select(releases, "v1.9.0", BranchStable, 0, 0, now); got == nil || got.TagName != "v1.10.0" {
		t.Fatalf("stable candidate = %v, want highest strict SemVer v1.10.0", got)
	}
	if got := Select(releases, "v1.9.0", BranchBeta, 0, 0, now); got == nil || got.TagName != "20261213060000-beta" {
		t.Fatalf("beta candidate = %v, want valid timestamp beta", got)
	}
}

func TestSelectSupportsUppercaseAndUnprefixedStableAndSemVerBetaTags(t *testing.T) {
	now := time.Now().UTC()
	stableTags := []string{"1.2.4", "V1.2.5"}
	releases := []Release{
		{TagName: stableTags[0], PublishedAt: ago(10)},
		{TagName: stableTags[1], PublishedAt: ago(5)},
		{TagName: "v1.2.6-beta", Prerelease: true, PublishedAt: ago(4)},
		{TagName: "1.2.7-beta", Prerelease: true, PublishedAt: ago(3)},
	}
	if got := Select(releases, "1.2.3", BranchStable, 0, 0, now); got == nil || got.TagName != "V1.2.5" {
		t.Fatalf("stable candidate = %v, want V1.2.5", got)
	}
	if got := Select(releases, "1.2.6-beta", BranchBeta, 0, 0, now); got == nil || got.TagName != "1.2.7-beta" {
		t.Fatalf("beta candidate = %v, want 1.2.7-beta", got)
	}
}

func TestSelectCrossFormatRequiresRunningMetadataAndStableWinsPublishTie(t *testing.T) {
	when := time.Date(2026, 12, 13, 6, 0, 0, 0, time.UTC)
	current := Release{TagName: "20261212060000-beta", Prerelease: true, PublishedAt: when.Add(-24 * time.Hour)}
	stable := Release{TagName: "v2.0.0", PublishedAt: when}
	beta := Release{TagName: "20261213060000-beta", Prerelease: true, PublishedAt: when}
	if got := Select([]Release{beta, stable, current}, current.TagName, BranchBeta, 0, 0, when); got == nil || got.TagName != stable.TagName {
		t.Fatalf("publish-time tie candidate = %v, want stable %s", got, stable.TagName)
	}
	if got := Select([]Release{stable}, current.TagName, BranchStable, 0, 0, when); got != nil {
		t.Fatalf("cross-format candidate without current metadata = %v, want nil", got)
	}
}

func TestSelectNeverDowngrades(t *testing.T) {
	// The running build is the newest release. Walking past it would pick
	// the next entry down, silently installing an older binary.
	releases := []Release{
		{TagName: "v2.0.0", PublishedAt: ago(1)},
		{TagName: "v1.9.0", PublishedAt: ago(60)},
	}
	if got := Select(releases, "v2.0.0", BranchStable, 0, 0, time.Now().UTC()); got != nil {
		t.Errorf("Select = %q, want nil (a downgrade was selected)", got.TagName)
	}
}

func TestSelectDevelUsesBuildEpoch(t *testing.T) {
	published := time.Now().UTC().Add(-2 * time.Hour)
	releases := []Release{{TagName: DevelTag, Prerelease: true, PublishedAt: published}}

	// Built before tonight's nightly: an update exists.
	older := published.Add(-24 * time.Hour).Unix()
	if got := Select(releases, "devel", BranchDevel, older, 0, time.Now().UTC()); got == nil {
		t.Error("Select = nil, want the newer nightly")
	}
	// Built after it: nothing to do, even though the tag is unchanged.
	newer := published.Add(time.Hour).Unix()
	if got := Select(releases, "devel", BranchDevel, newer, 0, time.Now().UTC()); got != nil {
		t.Errorf("Select = %q, want nil (candidate is not more than one hour newer)", got.Version())
	}
	if got := Select(releases, "devel", BranchDevel, published.Add(-61*time.Minute).Unix(), 0, time.Now().UTC()); got == nil {
		t.Error("Select = nil, want candidate more than one hour newer")
	}
}

func TestBinaryName(t *testing.T) {
	want := "qurvynex-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		want += ".exe"
	}
	if got := BinaryName(); got != want {
		t.Errorf("BinaryName() = %q, want %q", got, want)
	}
}

// withAPI points the package at srv for the duration of the test.
func withAPI(t *testing.T, srv *httptest.Server) {
	t.Helper()
	prev := apiBaseURL
	apiBaseURL = srv.URL
	t.Cleanup(func() { apiBaseURL = prev })
}

func TestCheckForUpdateNotFoundMeansCurrent(t *testing.T) {
	// AI.md PART 22: "HTTP 404 from GitHub API means no updates available".
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer srv.Close()
	withAPI(t, srv)

	release, err := CheckForUpdate(context.Background(), "v1.0.0", BranchStable, 0)
	if err != nil {
		t.Fatalf("CheckForUpdate error = %v, want nil", err)
	}
	if release != nil {
		t.Errorf("CheckForUpdate = %q, want nil", release.TagName)
	}
}

func TestCheckForUpdateStableUsesFullListForSemVerOrdering(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		if _, err := fmt.Fprint(w, `[{"tag_name":"v1.5.0","prerelease":false,"published_at":"2026-01-01T00:00:00Z"}]`); err != nil {
			t.Errorf("writing release response: %v", err)
		}
	}))
	defer srv.Close()
	withAPI(t, srv)

	release, err := CheckForUpdate(context.Background(), "v1.0.0", BranchStable, 0)
	if err != nil {
		t.Fatalf("CheckForUpdate error = %v", err)
	}
	if gotPath != "/repos/apimgr/qurvynex/releases" {
		t.Errorf("path = %q, want the full release-list endpoint", gotPath)
	}
	if release == nil || release.TagName != "v1.5.0" {
		t.Fatalf("CheckForUpdate = %+v, want v1.5.0", release)
	}
}

func TestCheckEligibleUsesFullList(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		if _, err := fmt.Fprintf(w, `[{"tag_name":"v1.2.4","published_at":%q},{"tag_name":"v1.2.3","published_at":%q}]`,
			ago(5).Format(time.RFC3339), ago(40).Format(time.RFC3339)); err != nil {
			t.Errorf("writing releases response: %v", err)
		}
	}))
	defer srv.Close()
	withAPI(t, srv)

	release, err := CheckEligible(context.Background(), "v1.2.2", BranchStable, 0, 30, time.Now().UTC())
	if err != nil {
		t.Fatalf("CheckEligible error = %v", err)
	}
	if gotPath != "/repos/apimgr/qurvynex/releases" {
		t.Errorf("path = %q, want the full releases list (the newest may be deferred)", gotPath)
	}
	if release == nil || release.TagName != "v1.2.3" {
		t.Fatalf("CheckEligible = %+v, want the aged v1.2.3", release)
	}
}

func TestCheckForUpdateAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	withAPI(t, srv)

	if _, err := CheckForUpdate(context.Background(), "v1.0.0", BranchStable, 0); err == nil {
		t.Fatal("CheckForUpdate error = nil, want an API error")
	}
}

func TestVerifyChecksum(t *testing.T) {
	path := filepath.Join(t.TempDir(), "binary")
	payload := []byte("qurvynex release binary")
	if err := os.WriteFile(path, payload, 0o644); err != nil {
		t.Fatalf("setup: %v", err)
	}
	sum := sha256.Sum256(payload)
	hash := hex.EncodeToString(sum[:])

	if err := verifyChecksum(path, hash); err != nil {
		t.Errorf("verifyChecksum error = %v, want nil", err)
	}
	// Hex case must not matter.
	if err := verifyChecksum(path, strings.ToUpper(hash)); err != nil {
		t.Errorf("verifyChecksum (uppercase) error = %v, want nil", err)
	}
	if err := verifyChecksum(path, strings.Repeat("0", 64)); err == nil {
		t.Error("verifyChecksum error = nil, want a mismatch error")
	}
	if err := verifyChecksum(filepath.Join(t.TempDir(), "missing"), hash); err == nil {
		t.Error("verifyChecksum error = nil for a missing file, want an error")
	}
}

func TestFetchExpectedChecksum(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := fmt.Fprint(w, "aaaa  qurvynex-linux-amd64\nbbbb  qurvynex-darwin-arm64\n"); err != nil {
			t.Errorf("writing checksum response: %v", err)
		}
	}))
	defer srv.Close()
	withAPI(t, srv)

	release := &Release{Assets: []Asset{{Name: "sha256.txt", BrowserDownloadURL: srv.URL + "/sha256.txt"}}}
	got, err := fetchExpectedChecksum(context.Background(), release, "qurvynex-darwin-arm64")
	if err != nil {
		t.Fatalf("fetchExpectedChecksum error = %v", err)
	}
	if got != "bbbb" {
		t.Errorf("checksum = %q, want bbbb", got)
	}

	if _, err := fetchExpectedChecksum(context.Background(), release, "qurvynex-plan9-386"); err == nil {
		t.Error("error = nil for an unlisted asset, want an error")
	}
	if _, err := fetchExpectedChecksum(context.Background(), &Release{}, "qurvynex-linux-amd64"); err == nil {
		t.Error("error = nil for a release with no sha256.txt, want an error")
	}
}

func TestDoUpdateWithoutPlatformAsset(t *testing.T) {
	// A release carrying no binary for this platform must fail before it
	// touches the running executable.
	err := DoUpdate(context.Background(), &Release{TagName: "v1.0.0"})
	if !errors.Is(err, ErrNoAsset) {
		t.Errorf("DoUpdate error = %v, want ErrNoAsset", err)
	}
}

func TestStageAndApplyUpdateVerifiesOfficialRelease(t *testing.T) {
	cleanupPendingTestBinary(t)
	payload := []byte("verified staged release")
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	assetName := BinaryName()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/binary":
			_, _ = w.Write(payload)
		case "/sha256.txt":
			_, _ = fmt.Fprintf(w, "%s  %s\n", digest, assetName)
		case "/repos/apimgr/qurvynex/releases":
			_, _ = fmt.Fprintf(w, `[{"tag_name":"v2.0.0","published_at":"2026-01-01T00:00:00Z","assets":[{"name":%q,"browser_download_url":%q,"size":%d},{"name":"sha256.txt","browser_download_url":%q}]}]`,
				assetName, srvURL(r), len(payload), srvURLPath(r, "/sha256.txt"))
		case "/repos/apimgr/qurvynex/releases/tags/v2.0.0", "/repos/apimgr/qurvynex/releases/latest":
			_, _ = fmt.Fprintf(w, `{"tag_name":"v2.0.0","assets":[{"name":%q,"browser_download_url":%q,"size":%d},{"name":"sha256.txt","browser_download_url":%q}]}`,
				assetName, srvURL(r), len(payload), srvURLPath(r, "/sha256.txt"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	withAPI(t, srv)
	// Replace the release's binary URL with this server's binary endpoint.
	release := &Release{TagName: "v2.0.0", Assets: []Asset{
		{Name: assetName, BrowserDownloadURL: srv.URL + "/binary", Size: int64(len(payload))},
		{Name: "sha256.txt", BrowserDownloadURL: srv.URL + "/sha256.txt"},
	}}
	dataDir := t.TempDir()
	if err := StageUpdate(context.Background(), release, dataDir); err != nil {
		t.Fatalf("StageUpdate() error = %v", err)
	}
	stagedPath := filepath.Join(dataDir, "update", "qurvynex.new")
	got, err := os.ReadFile(stagedPath)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("staged payload = %q, error = %v", got, err)
	}
	prevReplace, prevRestart := replaceStagedBinary, restartStagedBinary
	replaceStagedBinary = func(current, staged, _ string) error {
		if current == "" || staged == stagedPath {
			t.Errorf("replace paths = %q, %q", current, staged)
		}
		verified, err := os.ReadFile(staged)
		if err != nil || string(verified) != string(payload) {
			t.Errorf("verified replacement payload = %q, error = %v", verified, err)
		}
		return nil
	}
	restartStagedBinary = func() error { return nil }
	t.Cleanup(func() { replaceStagedBinary, restartStagedBinary = prevReplace, prevRestart })
	if err := ApplyStaged(context.Background(), dataDir, "1.0.0", BranchStable, 0); err != nil {
		t.Fatalf("ApplyStaged() error = %v", err)
	}
	if _, err := os.Stat(stagedPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("staged binary remains after apply: %v", err)
	}
	if !HasPendingUpdate("2.0.0") {
		t.Error("pending readiness record is missing after apply")
	}
	state := LoadState(StatePath(dataDir))
	if state.PendingInstalledVersion != "2.0.0" || state.PendingPreviousVersion != "1.0.0" {
		t.Errorf("pending installed event state = %+v", state)
	}
}

func TestRemoveStagedUpdateFilesPreservesAttemptAndReadinessMarkers(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"qurvynex.new", "qurvynex.new.sha256", "release.json", "v2.attempt", "v2.ready"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("marker"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeStagedUpdateFiles(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"qurvynex.new", "qurvynex.new.sha256", "release.json"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("staged file %q remains (err=%v)", name, err)
		}
	}
	for _, name := range []string{"v2.attempt", "v2.ready"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("update marker %q was removed: %v", name, err)
		}
	}
}

func TestVerifiedStagedCopyRequiresExpectedOwner(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("candidate binary")
	stagedPath := filepath.Join(dir, "candidate")
	if err := os.WriteFile(stagedPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	protected, err := verifiedStagedCopy(stagedPath, dir, hex.EncodeToString(sum[:]), int64(len(payload)), dir)
	if err != nil {
		t.Fatalf("verifiedStagedCopy() error = %v", err)
	}
	if err := os.Remove(protected); err != nil {
		t.Fatal(err)
	}
}

func TestApplyStagedSurfacesReplaceAndRestartFailures(t *testing.T) {
	payload := []byte("verified staged release")
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	assetName := BinaryName()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/binary":
			_, _ = w.Write(payload)
		case "/sha256.txt":
			_, _ = fmt.Fprintf(w, "%s  %s\n", digest, assetName)
		case "/repos/apimgr/qurvynex/releases":
			_, _ = fmt.Fprintf(w, `[{"tag_name":"v2.0.0","published_at":"2026-01-01T00:00:00Z","assets":[{"name":%q,"browser_download_url":%q,"size":%d},{"name":"sha256.txt","browser_download_url":%q}]}]`,
				assetName, srvURL(r), len(payload), srvURLPath(r, "/sha256.txt"))
		case "/repos/apimgr/qurvynex/releases/tags/v2.0.0", "/repos/apimgr/qurvynex/releases/latest":
			_, _ = fmt.Fprintf(w, `{"tag_name":"v2.0.0","assets":[{"name":%q,"browser_download_url":%q,"size":%d},{"name":"sha256.txt","browser_download_url":%q}]}`,
				assetName, srvURL(r), len(payload), srvURLPath(r, "/sha256.txt"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	withAPI(t, srv)

	tests := []struct {
		name          string
		replaceErr    error
		restartErr    error
		wantRestarted bool
	}{
		{name: "replacement failure", replaceErr: errors.New("replace failed")},
		{name: "restart failure", restartErr: errors.New("restart failed"), wantRestarted: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cleanupPendingTestBinary(t)
			dataDir := t.TempDir()
			updateDir := filepath.Join(dataDir, "update")
			if err := os.MkdirAll(updateDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(updateDir, "qurvynex.new"), payload, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(updateDir, "release.json"), []byte(`{"tag_name":"v2.0.0"}`), 0o600); err != nil {
				t.Fatal(err)
			}

			prevReplace, prevRestart := replaceStagedBinary, restartStagedBinary
			restarted := false
			replaceStagedBinary = func(current, staged, _ string) error {
				if current == "" {
					t.Error("replacement received an empty current binary path")
				}
				verified, err := os.ReadFile(staged)
				if err != nil || string(verified) != string(payload) {
					t.Errorf("verified replacement payload = %q, error = %v", verified, err)
				}
				return tt.replaceErr
			}
			restartStagedBinary = func() error {
				restarted = true
				return tt.restartErr
			}
			t.Cleanup(func() { replaceStagedBinary, restartStagedBinary = prevReplace, prevRestart })

			err := ApplyStaged(context.Background(), dataDir, "1.0.0", BranchStable, 0)
			wantErr := tt.replaceErr
			if wantErr == nil {
				wantErr = tt.restartErr
			}
			if !errors.Is(err, wantErr) {
				t.Fatalf("ApplyStaged() error = %v, want %v", err, wantErr)
			}
			if restarted != tt.wantRestarted {
				t.Errorf("restart called = %t, want %t", restarted, tt.wantRestarted)
			}
			if _, err := os.Stat(filepath.Join(updateDir, "qurvynex.new")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("staged binary remains after failure: %v", err)
			}
			if tt.restartErr != nil {
				if !HasAnyPendingUpdate() {
					t.Error("pending readiness record is missing after restart failure")
				}
			} else if _, err := os.Stat(updateDir); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("staging directory remains after replacement failure: %v", err)
			}
			state := LoadState(StatePath(dataDir))
			if tt.restartErr == nil && (state.PendingInstalledVersion != "" || state.PendingPreviousVersion != "") {
				t.Errorf("replacement failure left pending installed state: %+v", state)
			}
			if tt.restartErr != nil && (state.PendingInstalledVersion != "2.0.0" || state.PendingPreviousVersion != "1.0.0") {
				t.Errorf("restart failure lost pending installed state: %+v", state)
			}
		})
	}
}

func TestVerifiedStagedCopyRejectsSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not enable scheduled staged installation")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("official bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "staged")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("official bytes"))
	if _, err := verifiedStagedCopy(link, dir, hex.EncodeToString(sum[:]), int64(len("official bytes")), ""); err == nil {
		t.Fatal("verifiedStagedCopy followed a staged symlink")
	}
}

func TestReadStagedMetadataRejectsOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "release.json")
	if err := os.WriteFile(path, bytes.Repeat([]byte("x"), maxStagedMetadataSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readStagedMetadata(path); err == nil {
		t.Fatal("readStagedMetadata() accepted a file above its size limit")
	}
}

func TestBinaryAssetRejectsInvalidOfficialSize(t *testing.T) {
	for _, size := range []int64{0, maxUpdateBinarySize + 1} {
		release := &Release{Assets: []Asset{{
			Name: BinaryName(), BrowserDownloadURL: "https://example.com/binary", Size: size,
		}}}
		if _, _, err := binaryAsset(release, BinaryName()); err == nil {
			t.Errorf("binaryAsset(size=%d) error = nil, want invalid-size error", size)
		}
	}
}

func TestVerifiedStagedCopyRejectsSizeMismatch(t *testing.T) {
	dir := t.TempDir()
	stagedPath := filepath.Join(dir, "qurvynex.new")
	payload := []byte("official bytes")
	if err := os.WriteFile(stagedPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	if _, err := verifiedStagedCopy(stagedPath, dir, hex.EncodeToString(sum[:]), int64(len(payload)+1), ""); err == nil {
		t.Fatal("verifiedStagedCopy() accepted a staged binary with the wrong size")
	}
	if _, err := verifiedStagedCopy(stagedPath, dir, hex.EncodeToString(sum[:]), maxUpdateBinarySize+1, ""); err == nil {
		t.Fatal("verifiedStagedCopy() accepted a release size above the hard limit")
	}
}

func srvURL(r *http.Request) string { return "http://" + r.Host + "/binary" }

func srvURLPath(r *http.Request, path string) string { return "http://" + r.Host + path }

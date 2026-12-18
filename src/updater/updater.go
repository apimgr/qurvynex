// Package updater implements the self-update machinery of AI.md PART 22
// "UPDATE COMMAND": GitHub Releases lookup for the stable/beta/devel
// channels, the `defer_days` eligibility window, SHA-256 verified
// downloads, and the platform-specific binary replacement/restart that
// `--update yes` and the `update_check` scheduler task both drive.
package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/shortner/src/common/i18n"
)

// repoOwner/repoName address the GitHub repository releases are published
// to. They are the frozen `{project_org}`/`{project_name}` values from
// IDEA.md "Project variables".
const (
	repoOwner = "apimgr"
	repoName  = "shortner"
)

// Release channels, per AI.md PART 22 "Update Branches".
const (
	BranchStable          = "stable"
	BranchBeta            = "beta"
	BranchDevel           = "devel"
	maxUpdateBinarySize   = 512 << 20
	maxStagedMetadataSize = 4 << 10
	maxChecksumFileSize   = 1 << 20
	maxReleaseListSize    = 8 << 20
)

// DevelTag is the rolling pre-release tag of the `devel` channel: a single
// release that is deleted and recreated nightly, so its publish time — not
// its tag — decides whether a newer build exists.
const DevelTag = "devel"

// Branches lists every valid `server.update.branch` value, most stable
// first.
var Branches = []string{BranchStable, BranchBeta, BranchDevel}

// ValidBranch reports whether name is one of the three release channels.
func ValidBranch(name string) bool {
	return NormalizeBranch(name) != ""
}

// NormalizeBranch converts documented legacy names to the canonical name.
func NormalizeBranch(name string) string {
	switch strings.TrimSpace(name) {
	case BranchStable:
		return BranchStable
	case BranchBeta:
		return BranchBeta
	case BranchDevel, "daily", "rolling", "dev", "development":
		return BranchDevel
	default:
		return ""
	}
}

// apiBaseURL is the GitHub API root. It is a variable so tests can point
// the whole package at an httptest server instead of the network.
var apiBaseURL = "https://api.github.com"

// httpClient is used for both the API calls and the asset downloads. The
// timeout is generous enough for a multi-megabyte binary on a slow link
// but still bounded, so a hung mirror can never wedge a scheduler run.
var httpClient = &http.Client{Timeout: 10 * time.Minute, CheckRedirect: requireHTTPSRedirect}
var checksumHTTPClient = &http.Client{Timeout: 15 * time.Second, CheckRedirect: requireHTTPSRedirect}
var metadataHTTPClient = &http.Client{Timeout: 15 * time.Second}

var replaceStagedBinary = replaceBinary
var restartStagedBinary = restartSelf

// ErrNoAsset is returned when a release carries no binary for this
// platform, which is a release-publishing problem rather than a transient
// network error.
var ErrNoAsset = errors.New("updater: release has no binary for this platform")

// Release is one GitHub release, decoded from the Releases API.
type Release struct {
	TagName     string    `json:"tag_name"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []Asset   `json:"assets"`
}

// Asset is one downloadable file attached to a release.
type Asset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

// Version returns the human label for this release: the tag for a normal
// release, and "devel (published ...)" for the rolling devel tag, whose
// tag alone never changes.
func (r Release) Version() string {
	if r.TagName == DevelTag {
		return fmt.Sprintf("%s (published %s)", DevelTag, r.PublishedAt.UTC().Format(time.RFC3339))
	}
	return strings.TrimPrefix(strings.TrimPrefix(r.TagName, "v"), "V")
}

// Key returns a stable per-version identity used to fire the "update
// available" notification exactly once per version (AI.md PART 22
// "Surfacing rules"). The rolling devel tag is keyed by publish time
// because every nightly rebuild reuses the tag.
func (r Release) Key() string {
	if r.TagName == DevelTag {
		return DevelTag + "@" + r.PublishedAt.UTC().Format(time.RFC3339)
	}
	return r.TagName
}

// CheckForUpdate returns the newest release on branch that is newer than
// the running build, or nil when the running build is current. It is the
// unfiltered check behind `--update check` / `--update yes`, which per
// AI.md PART 22 "Defer Semantics" always see the true latest release.
//
// buildEpoch is the caller's own embedded build timestamp (version.Epoch),
// needed to detect a newer nightly on the rolling `devel` tag.
func CheckForUpdate(ctx context.Context, currentVersion, branch string, buildEpoch int64) (*Release, error) {
	return checkForUpdate(ctx, currentVersion, branch, buildEpoch, 0, time.Now().UTC())
}

// CheckEligible is CheckForUpdate restricted to releases that have already
// aged past deferDays, per AI.md PART 22 "Defer Semantics". Only the
// scheduled `update_check` task uses it — the defer window gates the task
// alone, never an explicit operator action.
func CheckEligible(ctx context.Context, currentVersion, branch string, buildEpoch int64, deferDays int, now time.Time) (*Release, error) {
	return checkForUpdate(ctx, currentVersion, branch, buildEpoch, deferDays, now)
}

// checkForUpdate fetches the candidate releases for branch and selects the
// newest eligible one.
func checkForUpdate(ctx context.Context, currentVersion, branch string, buildEpoch int64, deferDays int, now time.Time) (*Release, error) {
	branch = NormalizeBranch(branch)
	if branch == "" {
		return nil, errors.New("updater: invalid update channel")
	}
	releases, err := fetchReleases(ctx)
	if err != nil {
		return nil, err
	}
	return Select(releases, currentVersion, branch, buildEpoch, deferDays, now), nil
}

// fetchReleases retrieves the full release list because strict SemVer and
// cumulative-channel comparisons cannot rely on GitHub publication order.
//
// HTTP 404 means the repository has published no matching release yet —
// per AI.md PART 22, that is "no updates available", not an error.
func fetchReleases(ctx context.Context) (releases []Release, resultErr error) {
	url := apiBaseURL + "/repos/" + repoOwner + "/" + repoName + "/releases?per_page=100"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github.v3+json")

	resp, err := metadataHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("updater: close releases response: %w", err))
		}
	}()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("updater: GitHub API error: %d", resp.StatusCode)
	}

	if err := json.NewDecoder(io.LimitReader(resp.Body, maxReleaseListSize)).Decode(&releases); err != nil {
		return nil, err
	}
	return releases, nil
}

// Select picks the newest eligible release using the channel-specific
// SemVer, beta timestamp, and publication-time ordering rules.
func Select(releases []Release, currentVersion, branch string, buildEpoch int64, deferDays int, now time.Time) *Release {
	branch = NormalizeBranch(branch)
	if branch == "" {
		return nil
	}
	runningPublishedAt := time.Time{}
	if buildEpoch > 0 {
		runningPublishedAt = time.Unix(buildEpoch, 0).UTC()
	}
	for _, release := range releases {
		if release.TagName == currentVersion && release.TagName != DevelTag {
			if !release.PublishedAt.IsZero() {
				runningPublishedAt = release.PublishedAt
			}
			break
		}
	}
	var stable, beta, devel *Release
	for i := range releases {
		r := releases[i]
		if r.TagName == DevelTag && r.Prerelease {
			if branch == BranchDevel && !runningPublishedAt.IsZero() && r.PublishedAt.After(runningPublishedAt.Add(time.Hour)) && (devel == nil || r.PublishedAt.After(devel.PublishedAt)) {
				devel = &r
			}
			continue
		}
		if _, ok := parseStableTag(r.TagName); ok && !r.Prerelease {
			if Eligible(r, scheduledDefer(branch, deferDays), now) && newerThanCurrent(r, currentVersion, runningPublishedAt, releaseStable) && (stable == nil || compareStableTags(r.TagName, stable.TagName) > 0) {
				stable = &r
			}
			continue
		}
		if _, ok := parseBetaTag(r.TagName); ok && r.Prerelease && branch != BranchStable {
			betaOrder := 0
			if beta != nil {
				betaOrder = compareBetaTags(r.TagName, beta.TagName)
				if betaOrder == 0 && !sameBetaFormat(r.TagName, beta.TagName) && r.PublishedAt.After(beta.PublishedAt) {
					betaOrder = 1
				}
			}
			if Eligible(r, scheduledDefer(branch, deferDays), now) && newerThanCurrent(r, currentVersion, runningPublishedAt, releaseBeta) && (beta == nil || betaOrder > 0) {
				beta = &r
			}
		}
	}
	if branch == BranchStable {
		return stable
	}
	if branch == BranchBeta {
		if stable == nil {
			return beta
		}
		if beta == nil || !beta.PublishedAt.After(stable.PublishedAt) {
			return stable
		}
		return beta
	}
	var selected *Release
	for _, candidate := range []*Release{stable, beta, devel} {
		if candidate != nil && (selected == nil || candidate.PublishedAt.After(selected.PublishedAt)) {
			selected = candidate
		}
	}
	return selected
}

type releaseFormat uint8

const (
	releaseStable releaseFormat = iota + 1
	releaseBeta
)

var stableTagPattern = regexp.MustCompile(`^[vV]?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
var betaTagPattern = regexp.MustCompile(`^(?:([0-9]{14})|[vV]?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))-beta$`)

func parseStableTag(tag string) ([3]uint64, bool) {
	match := stableTagPattern.FindStringSubmatch(tag)
	if match == nil {
		return [3]uint64{}, false
	}
	var parsed [3]uint64
	for i := range parsed {
		value, err := strconv.ParseUint(match[i+1], 10, 64)
		if err != nil {
			return [3]uint64{}, false
		}
		parsed[i] = value
	}
	return parsed, true
}

func parseBetaTag(tag string) (time.Time, bool) {
	match := betaTagPattern.FindStringSubmatch(tag)
	if match == nil {
		return time.Time{}, false
	}
	if match[1] != "" {
		parsed, err := time.Parse("20060102150405", match[1])
		return parsed.UTC(), err == nil
	}
	return time.Time{}, true
}

func compareStableTags(left, right string) int {
	a, aok := parseStableTag(left)
	b, bok := parseStableTag(right)
	if !aok || !bok {
		return 0
	}
	for i := range a {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func compareBetaTags(left, right string) int {
	a, aok := parseBetaTag(left)
	b, bok := parseBetaTag(right)
	if !aok || !bok {
		return 0
	}
	if a.IsZero() && b.IsZero() {
		return compareStableTags(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(left, "v"), "V"), "-beta"), strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(right, "v"), "V"), "-beta"))
	}
	if a.IsZero() || b.IsZero() || a.Equal(b) {
		return 0
	}
	if a.Before(b) {
		return -1
	}
	return 1
}

func scheduledDefer(branch string, deferDays int) int {
	if branch == BranchDevel {
		return 0
	}
	return deferDays
}

func newerThanCurrent(candidate Release, current string, runningPublishedAt time.Time, format releaseFormat) bool {
	if candidate.TagName == current {
		return false
	}
	if format == releaseStable {
		if _, ok := parseStableTag(current); ok {
			return compareStableTags(candidate.TagName, current) > 0
		}
	}
	if format == releaseBeta {
		if _, ok := parseBetaTag(current); ok && sameBetaFormat(candidate.TagName, current) {
			return compareBetaTags(candidate.TagName, current) > 0
		}
	}
	if runningPublishedAt.IsZero() || candidate.PublishedAt.IsZero() {
		return false
	}
	if candidate.TagName == DevelTag {
		return candidate.PublishedAt.After(runningPublishedAt.Add(time.Hour))
	}
	return candidate.PublishedAt.After(runningPublishedAt)
}

func sameBetaFormat(left, right string) bool {
	leftMatch, rightMatch := betaTagPattern.FindStringSubmatch(left), betaTagPattern.FindStringSubmatch(right)
	if leftMatch == nil || rightMatch == nil {
		return false
	}
	return (leftMatch[1] != "") == (rightMatch[1] != "")
}

// Eligible reports whether r has been public long enough to be adopted,
// per AI.md PART 22: "a release is eligible only once
// now - published_at >= defer_days". A missing publication time cannot
// satisfy a non-zero defer window.
func Eligible(r Release, deferDays int, now time.Time) bool {
	if deferDays <= 0 {
		return true
	}
	if r.PublishedAt.IsZero() {
		return false
	}
	return now.UTC().Sub(r.PublishedAt.UTC()) >= time.Duration(deferDays)*24*time.Hour
}

// matchesBranch implements the cumulative channels of AI.md PART 22
// "Channel Semantics": each channel also accepts every release from all
// more-stable channels, so a beta or devel user is never left older than a
// stable release.
func matchesBranch(r Release, branch string) bool {
	branch = NormalizeBranch(branch)
	if branch == "" {
		return false
	}
	// Stable releases match every channel.
	if !r.Prerelease {
		_, validStable := parseStableTag(r.TagName)
		return validStable
	}
	_, isBeta := parseBetaTag(r.TagName)
	isDevel := r.TagName == DevelTag
	switch branch {
	case BranchBeta:
		return isBeta
	case BranchDevel:
		return isBeta || isDevel
	default:
		return false
	}
}

// DoUpdate downloads release's binary for this platform, verifies it
// against the release's sha256.txt, and replaces the running executable.
// It does not restart anything — see Restart.
func DoUpdate(ctx context.Context, release *Release, outputLanguage ...string) (returnErr error) {
	return doUpdate(ctx, release, "", "", false, outputLanguage...)
}

// DoUpdateWithRollback verifies and installs a manual update after preserving
// the current executable and pending readiness record required by PART 22.
func DoUpdateWithRollback(ctx context.Context, release *Release, dataDir, currentVersion string, outputLanguage ...string) (returnErr error) {
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(currentVersion) == "" {
		return errors.New("updater: rollback data directory and current version are required")
	}
	if HasAnyPendingUpdate() {
		return errors.New("updater: cannot apply an update while a previous update is pending")
	}
	return doUpdate(ctx, release, dataDir, currentVersion, true, outputLanguage...)
}

func doUpdate(ctx context.Context, release *Release, dataDir, currentVersion string, snapshot bool, outputLanguage ...string) (returnErr error) {
	lang := i18n.CLILanguage("", "")
	if len(outputLanguage) > 0 {
		lang = i18n.Resolve(outputLanguage[0])
	}
	assetName := BinaryName()
	downloadURL, expectedSize, err := binaryAsset(release, assetName)
	if err != nil {
		return err
	}

	tempDir, err := createUpdateTempDir()
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(tempDir); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("updater: remove temporary directory: %w", err))
		}
	}()
	tmpFile, err := os.CreateTemp(tempDir, repoName+"-update-*")
	if err != nil {
		return fmt.Errorf("updater: create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	// The per-update directory is removed on every error path. A successful
	// replacement renames the file away first, so removal only clears it.
	defer func() {
		if err := os.Remove(tmpPath); err != nil && !os.IsNotExist(err) {
			returnErr = errors.Join(returnErr, fmt.Errorf("updater: remove temporary download: %w", err))
		}
	}()

	if err := downloadExpectedSize(ctx, downloadURL, tmpFile, expectedSize); err != nil {
		return errors.Join(err, tmpFile.Close())
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("updater: close temp file: %w", err)
	}

	// Checksum verification is mandatory (AI.md PART 22 "Update Checksum
	// Verification") — an unverified binary is never installed.
	expectedHash, err := fetchExpectedChecksum(ctx, release, assetName)
	if err != nil {
		return fmt.Errorf("updater: fetch checksum: %w", err)
	}
	if err := verifyChecksum(tmpPath, expectedHash); err != nil {
		return err
	}

	if runtime.GOOS != "windows" {
		if err := os.Chmod(tmpPath, 0o755); err != nil {
			return fmt.Errorf("updater: set permissions: %w", err)
		}
	}

	currentPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("updater: locate executable: %w", err)
	}
	currentPath, err = filepath.EvalSymlinks(currentPath)
	if err != nil {
		return fmt.Errorf("updater: resolve symlinks: %w", err)
	}
	protectedCopy, err := verifiedStagedCopy(tmpPath, filepath.Dir(currentPath), expectedHash, expectedSize, "")
	if err != nil {
		return fmt.Errorf("updater: stage verified binary beside install: %w", err)
	}
	defer func() {
		if err := os.Remove(protectedCopy); err != nil && !errors.Is(err, os.ErrNotExist) {
			returnErr = errors.Join(returnErr, fmt.Errorf("updater: remove protected update staging file: %w", err))
		}
	}()
	if snapshot {
		if err := PreparePendingUpdate(currentPath, dataDir, currentVersion, release.Version()); err != nil {
			return fmt.Errorf("updater: prepare pending update: %w", err)
		}
		if err := WriteUpdateAttempt(dataDir, release.Version()); err != nil {
			_ = os.Remove(pendingPath(currentPath))
			_ = os.Remove(currentPath + ".previous")
			return fmt.Errorf("updater: write update attempt marker: %w", err)
		}
	}
	serviceStopped := false
	if snapshot && WindowsServiceInstall() {
		if err := StopUpdateService(); err != nil {
			if snapshot {
				_ = os.Remove(pendingPath(currentPath))
				_ = os.Remove(currentPath + ".previous")
				_ = os.Remove(updateMarker(dataDir, release.Version(), ".attempt"))
			}
			return fmt.Errorf("updater: stop Windows service before replacement: %w", err)
		}
		serviceStopped = true
	}
	var updateState State
	statePath := StatePath(dataDir)
	if snapshot {
		updateState = LoadState(statePath)
		updateState.PendingPreviousVersion = currentVersion
		updateState.PendingInstalledVersion = release.Version()
		updateState.PendingUpdateKey = release.Key()
		if err := SaveState(statePath, updateState); err != nil {
			_ = os.Remove(pendingPath(currentPath))
			_ = os.Remove(currentPath + ".previous")
			_ = os.Remove(updateMarker(dataDir, release.Version(), ".attempt"))
			if serviceStopped {
				if startErr := StartUpdateService(); startErr != nil {
					return errors.Join(fmt.Errorf("updater: record pending installed version: %w", err), fmt.Errorf("updater: restart Windows service: %w", startErr))
				}
			}
			return fmt.Errorf("updater: record pending installed version: %w", err)
		}
	}
	if err := replaceBinary(currentPath, protectedCopy, lang); err != nil {
		if snapshot {
			updateState.PendingPreviousVersion = ""
			updateState.PendingInstalledVersion = ""
			updateState.PendingUpdateKey = ""
			stateErr := SaveState(statePath, updateState)
			_ = os.Remove(pendingPath(currentPath))
			_ = os.Remove(currentPath + ".previous")
			_ = os.Remove(updateMarker(dataDir, release.Version(), ".attempt"))
			err = errors.Join(err, stateErr)
		}
		if serviceStopped {
			if startErr := StartUpdateService(); startErr != nil {
				return errors.Join(err, fmt.Errorf("updater: restart Windows service after failed replacement: %w", startErr))
			}
		}
		return err
	}
	return nil
}

func createUpdateTempDir() (string, error) {
	tmpRoot := os.Getenv("TMPDIR")
	if tmpRoot == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("updater: resolve home directory for temp files: %w", err)
		}
		tmpRoot = filepath.Join(home, ".local", "tmp")
	}
	runRoot := filepath.Join(tmpRoot, repoOwner, repoName, "runs")
	if err := os.MkdirAll(runRoot, 0o700); err != nil {
		return "", fmt.Errorf("updater: create project temp run root: %w", err)
	}
	info, err := os.Lstat(runRoot)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("updater: project temp run root is missing or unsafe")
	}
	if err := os.Chmod(runRoot, 0o700); err != nil {
		return "", fmt.Errorf("updater: secure project temp run root: %w", err)
	}
	dir, err := os.MkdirTemp(runRoot, repoName+"-")
	if err != nil {
		return "", fmt.Errorf("updater: create temp directory: %w", err)
	}
	return dir, nil
}

// StageUpdate downloads and verifies an update into dataDir/update without
// replacing the running executable. The service account may write this
// directory; root must independently fetch the official checksum before use.
func StageUpdate(ctx context.Context, release *Release, dataDir string) (resultErr error) {
	if HasAnyPendingUpdate() {
		return errors.New("updater: cannot stage a new version while a prior update is pending")
	}
	assetName := BinaryName()
	downloadURL, expectedSize, err := binaryAsset(release, assetName)
	if err != nil {
		return err
	}
	dir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("updater: create staging directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, repoName+".new-*")
	if err != nil {
		return fmt.Errorf("updater: create staged binary: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		if err := os.Remove(tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("updater: remove temporary staged download: %w", err))
		}
	}()
	if err := downloadExpectedSize(ctx, downloadURL, tmp, expectedSize); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("updater: close staged binary: %w", err)
	}
	expected, err := fetchExpectedChecksum(ctx, release, assetName)
	if err != nil {
		return fmt.Errorf("updater: fetch checksum: %w", err)
	}
	if err := verifyChecksum(tmpPath, expected); err != nil {
		return err
	}
	stagedPath := filepath.Join(dir, repoName+".new")
	if err := os.Rename(tmpPath, stagedPath); err != nil {
		return fmt.Errorf("updater: stage binary: %w", err)
	}
	if err := atomicUpdateFile(filepath.Join(dir, repoName+".new.sha256"), []byte(expected+"  "+assetName+"\n"), 0o600); err != nil {
		cleanupErr := removeStagedUpdateFiles(dir)
		return errors.Join(fmt.Errorf("updater: write informational staged checksum: %w", err), cleanupErr)
	}
	metadata, err := json.Marshal(struct {
		TagName string `json:"tag_name"`
	}{release.TagName})
	if err != nil {
		return err
	}
	metadata = append(metadata, '\n')
	if err := atomicUpdateFile(filepath.Join(dir, "release.json"), metadata, 0o600); err != nil {
		cleanupErr := removeStagedUpdateFiles(dir)
		return errors.Join(fmt.Errorf("updater: write staged metadata: %w", err), cleanupErr)
	}
	return nil
}

func removeStagedUpdateFiles(dir string) error {
	var resultErr error
	for _, name := range []string{repoName + ".new", repoName + ".new.sha256", "release.json"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("updater: remove staged %s: %w", name, err))
		}
	}
	entries, err := os.ReadDir(dir)
	if err == nil && len(entries) == 0 {
		if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("updater: remove empty staging directory: %w", err))
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		resultErr = errors.Join(resultErr, fmt.Errorf("updater: inspect staging directory: %w", err))
	}
	return resultErr
}

// ApplyStaged independently resolves the staged tag from the official
// GitHub API, verifies the binary against that release's checksum, replaces
// the current executable, removes writable staging data, and re-executes.
func ApplyStaged(ctx context.Context, dataDir, currentVersion, branch string, buildEpoch int64, outputLanguage ...string) (resultErr error) {
	if HasAnyPendingUpdate() {
		return errors.New("updater: cannot apply a staged update while a previous update is pending")
	}
	lang := i18n.CLILanguage("", "")
	if len(outputLanguage) > 0 {
		lang = i18n.Resolve(outputLanguage[0])
	}
	dir := filepath.Join(dataDir, "update")
	stagedPath := filepath.Join(dir, repoName+".new")
	metadataPath := filepath.Join(dir, "release.json")
	fail := func(err error) error {
		cleanupErr := removeStagedUpdateFiles(dir)
		return errors.Join(err, cleanupErr)
	}
	metadata, err := readStagedMetadata(metadataPath)
	if err != nil {
		return fail(fmt.Errorf("updater: read staged release metadata: %w", err))
	}
	var staged struct {
		TagName string `json:"tag_name"`
	}
	if err := json.Unmarshal(metadata, &staged); err != nil || strings.TrimSpace(staged.TagName) == "" || strings.ContainsAny(staged.TagName, "/\\") {
		return fail(errors.New("updater: staged release metadata is invalid"))
	}
	release, err := fetchReleaseByTag(ctx, staged.TagName)
	if err != nil {
		return fail(fmt.Errorf("updater: verify staged release: %w", err))
	}
	candidate, err := CheckForUpdate(ctx, currentVersion, branch, buildEpoch)
	if err != nil {
		return fail(fmt.Errorf("updater: verify staged version: %w", err))
	}
	if candidate == nil || candidate.TagName != release.TagName {
		return fail(errors.New("updater: staged release is not newer than the running version"))
	}
	checksum, err := fetchExpectedChecksum(ctx, release, BinaryName())
	if err != nil {
		return fail(fmt.Errorf("updater: fetch official checksum: %w", err))
	}
	currentPath, err := os.Executable()
	if err != nil {
		return fail(fmt.Errorf("updater: locate executable: %w", err))
	}
	currentPath, err = filepath.EvalSymlinks(currentPath)
	if err != nil {
		return fail(fmt.Errorf("updater: resolve executable: %w", err))
	}
	_, expectedSize, err := binaryAsset(release, BinaryName())
	if err != nil {
		return fail(err)
	}
	verifiedPath, err := verifiedStagedCopy(stagedPath, filepath.Dir(currentPath), checksum, expectedSize, dataDir)
	if err != nil {
		return fail(err)
	}
	defer func() {
		if err := os.Remove(verifiedPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("updater: remove protected update copy: %w", err))
		}
	}()
	if err := removeStagedUpdateFiles(dir); err != nil {
		return fail(fmt.Errorf("updater: remove staged data: %w", err))
	}
	statePath := StatePath(dataDir)
	state := LoadState(statePath)
	state.PendingInstalledVersion = release.Version()
	state.PendingPreviousVersion = currentVersion
	state.PendingUpdateKey = release.Key()
	if err := SaveState(statePath, state); err != nil {
		return fail(fmt.Errorf("updater: record installed update: %w", err))
	}
	clearPending := func() error {
		state.PendingInstalledVersion = ""
		state.PendingPreviousVersion = ""
		state.PendingUpdateKey = ""
		return SaveState(statePath, state)
	}
	if err := PreparePendingUpdate(currentPath, dataDir, currentVersion, release.Version()); err != nil {
		return errors.Join(fmt.Errorf("updater: prepare pending update: %w", err), clearPending())
	}
	if err := replaceStagedBinary(currentPath, verifiedPath, lang); err != nil {
		stateErr := clearPending()
		_ = os.Remove(pendingPath(currentPath))
		_ = os.Remove(currentPath + ".previous")
		return fail(errors.Join(err, stateErr))
	}
	oldAttempt := os.Getenv(updateAttemptEnvironment())
	if err := os.Setenv(updateAttemptEnvironment(), release.Version()); err != nil {
		return fmt.Errorf("updater: set update attempt marker: %w", err)
	}
	if err := restartStagedBinary(); err != nil {
		if oldAttempt == "" {
			_ = os.Unsetenv(updateAttemptEnvironment())
		} else {
			_ = os.Setenv(updateAttemptEnvironment(), oldAttempt)
		}
		return err
	}
	if oldAttempt == "" {
		_ = os.Unsetenv(updateAttemptEnvironment())
	} else {
		_ = os.Setenv(updateAttemptEnvironment(), oldAttempt)
	}
	return nil
}

func readStagedMetadata(path string) (result []byte, resultErr error) {
	file, err := openStagedFile(path)
	if err != nil {
		return nil, fmt.Errorf("updater: read staged release metadata: %w", err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("updater: close staged release metadata: %w", err))
		}
	}()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxStagedMetadataSize {
		return nil, errors.New("updater: staged release metadata is not a small regular file")
	}
	metadata, err := io.ReadAll(io.LimitReader(file, maxStagedMetadataSize+1))
	if err != nil {
		return nil, fmt.Errorf("updater: read staged release metadata: %w", err)
	}
	if len(metadata) > maxStagedMetadataSize {
		return nil, errors.New("updater: staged release metadata exceeds size limit")
	}
	return metadata, nil
}

func verifiedStagedCopy(stagedPath, destinationDir, expectedChecksum string, expectedSize int64, expectedOwnerDir string) (resultPath string, resultErr error) {
	staged, err := openStagedFile(stagedPath)
	if err != nil {
		return "", fmt.Errorf("updater: open staged binary safely: %w", err)
	}
	defer func() {
		if err := staged.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("updater: close staged binary: %w", err))
			if resultPath != "" {
				resultErr = errors.Join(resultErr, os.Remove(resultPath))
			}
		}
	}()
	info, err := staged.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("updater: staged binary is not a regular file")
	}
	if expectedOwnerDir != "" {
		if err := verifyStagedFileOwner(staged, expectedOwnerDir); err != nil {
			return "", err
		}
	}
	if expectedSize <= 0 || expectedSize > maxUpdateBinarySize {
		return "", errors.New("updater: official release binary size is outside the accepted range")
	}
	if info.Size() != expectedSize {
		return "", fmt.Errorf("updater: staged binary size %d does not match official release size %d", info.Size(), expectedSize)
	}
	tmp, err := os.CreateTemp(destinationDir, repoName+"-verified-update-*")
	if err != nil {
		return "", fmt.Errorf("updater: create privileged update copy: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	written, err := io.Copy(tmp, io.LimitReader(staged, expectedSize+1))
	if err != nil {
		_ = tmp.Close()
		cleanup()
		return "", fmt.Errorf("updater: copy staged binary: %w", err)
	}
	if written != expectedSize {
		_ = tmp.Close()
		cleanup()
		return "", errors.New("updater: staged binary changed size while copying")
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return "", fmt.Errorf("updater: sync privileged update copy: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return "", fmt.Errorf("updater: close privileged update copy: %w", err)
	}
	if err := verifyChecksum(tmpPath, expectedChecksum); err != nil {
		cleanup()
		return "", err
	}
	return tmpPath, nil
}

func binaryAsset(release *Release, name string) (string, int64, error) {
	if release != nil {
		for _, asset := range release.Assets {
			if asset.Name != name {
				continue
			}
			if !validHTTPSURL(asset.BrowserDownloadURL) || asset.Size <= 0 || asset.Size > maxUpdateBinarySize {
				return "", 0, fmt.Errorf("updater: release binary asset has invalid size or URL: %s", name)
			}
			return asset.BrowserDownloadURL, asset.Size, nil
		}
	}
	return "", 0, fmt.Errorf("%w: %s/%s", ErrNoAsset, runtime.GOOS, runtime.GOARCH)
}

func downloadExpectedSize(ctx context.Context, url string, dst io.Writer, expectedSize int64) (resultErr error) {
	if !validHTTPSURL(url) || expectedSize <= 0 || expectedSize > maxUpdateBinarySize {
		return errors.New("updater: release binary size is outside the accepted range")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("updater: close binary response: %w", err))
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("updater: download failed: %d", resp.StatusCode)
	}
	if resp.ContentLength >= 0 && resp.ContentLength != expectedSize {
		return fmt.Errorf("updater: download size %d does not match release size %d", resp.ContentLength, expectedSize)
	}
	written, err := io.Copy(dst, io.LimitReader(resp.Body, expectedSize+1))
	if err != nil {
		return fmt.Errorf("updater: download: %w", err)
	}
	if written != expectedSize {
		return fmt.Errorf("updater: download size %d does not match release size %d", written, expectedSize)
	}
	return nil
}

func fetchReleaseByTag(ctx context.Context, tag string) (*Release, error) {
	url := apiBaseURL + "/repos/" + repoOwner + "/" + repoName + "/releases/tags/" + url.PathEscape(tag)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	resp, err := metadataHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("updater: GitHub release lookup failed: %d", resp.StatusCode)
	}
	var release Release
	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil {
		return nil, err
	}
	return &release, nil
}

// BinaryName returns the release asset name for this platform, matching
// the Makefile's release naming ("{project_name}-{os}-{arch}").
func BinaryName() string {
	name := repoName + "-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// fetchExpectedChecksum downloads the release's sha256.txt asset and
// returns the hash recorded for assetName.
func fetchExpectedChecksum(ctx context.Context, release *Release, assetName string) (result string, resultErr error) {
	var checksumsURL string
	for _, asset := range release.Assets {
		if asset.Name == "sha256.txt" {
			checksumsURL = asset.BrowserDownloadURL
			break
		}
	}
	if checksumsURL == "" {
		return "", errors.New("release has no sha256.txt asset")
	}
	if !validHTTPSURL(checksumsURL) {
		return "", errors.New("updater: checksum URL must use verified HTTPS")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumsURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := checksumHTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("updater: close checksum response: %w", err))
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("updater: checksum download failed: %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxChecksumFileSize+1))
	if err != nil {
		return "", fmt.Errorf("updater: read checksum file: %w", err)
	}
	if len(body) > maxChecksumFileSize {
		return "", errors.New("updater: checksum file exceeds size limit")
	}

	// Each line is "{sha256}  {filename}".
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == assetName {
			return fields[0], nil
		}
	}
	return "", fmt.Errorf("no checksum entry for %s", assetName)
}

func validHTTPSURL(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	if strings.EqualFold(parsed.Scheme, "https") {
		return true
	}
	base, baseErr := url.Parse(apiBaseURL)
	return baseErr == nil && strings.EqualFold(base.Scheme, "http") && strings.EqualFold(parsed.Scheme, "http") && parsed.Host == base.Host
}

func requireHTTPSRedirect(request *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("updater: too many HTTP redirects")
	}
	if !validHTTPSURL(request.URL.String()) {
		return errors.New("updater: update download redirect must use verified HTTPS")
	}
	return nil
}

// verifyChecksum verifies filePath's SHA-256 against expectedHash.
func verifyChecksum(filePath, expectedHash string) (resultErr error) {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer func() {
		if err := f.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("updater: close checksum file: %w", err))
		}
	}()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}

	actualHash := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(actualHash, expectedHash) {
		return fmt.Errorf("updater: checksum mismatch: expected %s, got %s", expectedHash, actualHash)
	}
	return nil
}

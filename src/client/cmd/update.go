package cmd

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/client/api"
	"github.com/apimgr/qurvynex/src/common/display"
	"github.com/apimgr/qurvynex/src/common/i18n"
	"github.com/apimgr/qurvynex/src/common/version"
)

// cachedAutodiscover is the on-disk cache of the server's autodiscover
// document, so the per-invocation update check does not add a round trip to
// every single command.
type cachedAutodiscover struct {
	FetchedAt time.Time        `json:"fetched_at"`
	Server    string           `json:"server"`
	Document  api.Autodiscover `json:"document"`
	Missing   bool             `json:"missing"`
}

// platformKey is this build's os-arch key in an autodiscover response.
func platformKey() string {
	return runtime.GOOS + "-" + runtime.GOARCH
}

// runUpdate handles `--update [check|yes]`. A bare `--update` means `yes`,
// matching the server binary's behavior.
func (r *runner) runUpdate(ctx context.Context) int {
	action := strings.ToLower(strings.TrimSpace(r.flags.Update))
	if action == "" {
		action = "yes"
	}

	switch action {
	case "help", "--help", "-h":
		if _, err := fmt.Fprintln(r.io.Out, i18n.TranslateFormat(r.lang, "client.update.help", map[string]string{"binary": r.binaryName})); err != nil {
			return outputWriteFailure(r.io.Err, err)
		}
		return ExitOK
	case "check", "yes":
	default:
		r.printer.Error("%s", i18n.TranslateFormat(r.lang, "client.update.unknown", map[string]string{"action": action}))
		return ExitUsage
	}

	if err := r.requireServer(); err != nil {
		return r.fail(err)
	}

	doc, err := r.fetchAutodiscover(ctx, true)
	if err != nil {
		if errors.Is(err, api.ErrNotFound) {
			r.printer.Message(i18n.Translate(r.lang, "client.update.unavailable"))
			return ExitOK
		}
		return r.fail(err)
	}

	entry, ok := doc.CLIVersions[platformKey()]
	if !ok {
		r.printer.Message(i18n.TranslateFormat(r.lang, "client.update.no_build", map[string]string{"platform": platformKey()}))
		return ExitOK
	}

	if compareVersions(version.Version, entry.Version) >= 0 {
		r.printer.Message(i18n.TranslateFormat(r.lang, "client.update.current", map[string]string{"binary": r.binaryName, "version": version.Version}))
		return ExitOK
	}

	if action == "check" {
		r.printer.Message(i18n.TranslateFormat(r.lang, "client.update.available", map[string]string{"current": version.Version, "latest": entry.Version, "binary": r.binaryName}))
		return ExitOK
	}

	if err := r.installUpdate(ctx, entry); err != nil {
		return r.fail(err)
	}
	return ExitOK
}

// installUpdate performs steps 3-6 of AI.md PART 32's CLI auto-update flow:
// download, verify SHA-256, atomic swap, re-exec.
func (r *runner) installUpdate(ctx context.Context, entry api.CLIVersion) error {
	currentPath, err := os.Executable()
	if err != nil {
		return err
	}
	currentPath, err = filepath.EvalSymlinks(currentPath)
	if err != nil {
		return err
	}
	if err := checkWritable(currentPath); err != nil {
		return fmt.Errorf("%s", i18n.TranslateFormat(r.lang, "client.update.permission", map[string]string{"path": currentPath}))
	}

	tmpRoot := os.Getenv("TMPDIR")
	if tmpRoot == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		tmpRoot = filepath.Join(home, ".local", "tmp")
	}
	runsDir := filepath.Join(tmpRoot, InternalOrg, InternalName, "runs")
	if err := os.MkdirAll(runsDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(runsDir, 0o700); err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp(runsDir, "run-")
	if err != nil {
		return err
	}
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		_ = os.RemoveAll(tmpDir)
		return err
	}
	defer func() {
		_ = os.RemoveAll(tmpDir)
	}()

	tmpPath := filepath.Join(tmpDir, "cli.update.tmp")
	file, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700)
	if err != nil {
		return err
	}

	r.printer.Message(i18n.TranslateFormat(r.lang, "client.update.downloading", map[string]string{"binary": ProjectName + "-cli", "version": entry.Version}))
	if _, err := r.client.DownloadCLIBinary(ctx, ProjectName, platformKey(), file); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}

	if err := verifyChecksum(tmpPath, entry.SHA256); err != nil {
		if logErr := r.recordUpdateEvent("cli.update_checksum_invalid", "current="+version.Version+" published="+entry.Version+" os_arch="+platformKey()); logErr != nil {
			return logErr
		}
		return err
	}

	if err := replaceBinary(currentPath, tmpPath); err != nil {
		return err
	}
	r.printer.Message(i18n.TranslateFormat(r.lang, "client.update.updated", map[string]string{"binary": r.binaryName, "version": entry.Version}))
	if err := r.recordUpdateEvent("cli.update_completed", "old_version="+version.Version+" new_version="+entry.Version+" os_arch="+platformKey()); err != nil {
		return err
	}

	return reexec(currentPath)
}

// recordUpdateEvent writes the CLI's local audit-format update event to both
// cli.log and stderr. Fields are assembled from version/platform values, never
// from credentials or a request body.
func (r *runner) recordUpdateEvent(event, fields string) error {
	line := time.Now().UTC().Format(time.RFC3339) + " " + event + " " + fields
	if r.logger != nil {
		if err := r.logger.WriteLine(applog.LevelWarn, line+"\n"); err != nil {
			return err
		}
	}
	if r.io.Err == nil {
		return nil
	}
	_, err := fmt.Fprintln(r.io.Err, line)
	return err
}

// verifyChecksum compares a downloaded file against the published SHA-256.
// A mismatch aborts the update, matching the server's PART 22 behavior.
func verifyChecksum(path, expected string) error {
	if expected == "" {
		return errors.New("server published no SHA-256 for this client build; refusing to install")
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() {
		_ = file.Close()
	}()

	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return err
	}
	actual := hex.EncodeToString(digest.Sum(nil))
	if !strings.EqualFold(actual, strings.TrimSpace(expected)) {
		return fmt.Errorf("checksum mismatch: expected %s, got %s", expected, actual)
	}
	return nil
}

// checkWritable reports whether the running binary can be replaced in place.
func checkWritable(path string) error {
	dir := filepath.Dir(path)
	probe, err := os.CreateTemp(dir, ".update-probe-")
	if err != nil {
		return err
	}
	name := probe.Name()
	_ = probe.Close()
	return os.Remove(name)
}

// reexec replaces the current process with the freshly installed binary,
// preserving the original argv so the in-progress command continues.
func reexec(path string) error {
	args := os.Args
	env := os.Environ()
	if err := syscallExec(path, args, env); err != nil {
		return err
	}
	return nil
}

// fetchAutodiscover returns the server's autodiscover document, using the
// on-disk cache unless force is set or the cache has expired.
func (r *runner) fetchAutodiscover(ctx context.Context, force bool) (*api.Autodiscover, error) {
	cachePath := filepath.Join(r.paths.CacheDir, "autodiscover.json")

	if !force && r.cfg.Cache.Enabled {
		if cached, ok := readAutodiscoverCache(cachePath, r.client.BaseURL(), parseDuration(r.cfg.Cache.TTL, 5*time.Minute)); ok {
			if cached.Missing {
				return nil, fmt.Errorf("%w: autodiscover", api.ErrNotFound)
			}
			doc := cached.Document
			return &doc, nil
		}
	}

	doc, err := r.client.Autodiscover(ctx)
	if err != nil {
		if errors.Is(err, api.ErrNotFound) && r.cfg.Cache.Enabled {
			writeAutodiscoverCache(cachePath, cachedAutodiscover{
				FetchedAt: time.Now(),
				Server:    r.client.BaseURL(),
				Missing:   true,
			})
		}
		return nil, err
	}
	if r.cfg.Cache.Enabled {
		writeAutodiscoverCache(cachePath, cachedAutodiscover{
			FetchedAt: time.Now(),
			Server:    r.client.BaseURL(),
			Document:  *doc,
		})
	}
	return doc, nil
}

// readAutodiscoverCache loads a cached autodiscover document if it is still
// fresh and belongs to the configured server.
func readAutodiscoverCache(path, server string, ttl time.Duration) (cachedAutodiscover, bool) {
	var cached cachedAutodiscover
	data, err := os.ReadFile(path)
	if err != nil {
		return cached, false
	}
	if err := json.Unmarshal(data, &cached); err != nil {
		return cached, false
	}
	if cached.Server != server {
		return cached, false
	}
	if time.Since(cached.FetchedAt) > ttl {
		return cached, false
	}
	return cached, true
}

// writeAutodiscoverCache stores an autodiscover result. Cache failures are
// never fatal — the client simply re-fetches next time.
func writeAutodiscoverCache(path string, cached cachedAutodiscover) {
	data, err := json.Marshal(cached)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	_ = os.WriteFile(path, data, 0o600)
}

// updateGate implements step 2 of AI.md PART 32's auto-update flow: notify
// when a newer client exists, and refuse to keep making requests when this
// client is older than the server's cli_min_version. A server that does not
// publish autodiscover, or any transport failure, leaves the gate open —
// an update check must never break an otherwise working command.
func (r *runner) updateGate(ctx context.Context) bool {
	doc, err := r.fetchAutodiscover(ctx, true)
	if err != nil || doc == nil {
		return true
	}

	if doc.CLIMinVersion != "" && compareVersions(version.Version, doc.CLIMinVersion) < 0 {
		if err := r.recordUpdateEvent("cli.update_forced", "current="+version.Version+" minimum="+doc.CLIMinVersion); err != nil {
			r.printer.Error("%s", err.Error())
		}
		r.printer.Error("%s", i18n.TranslateFormat(r.lang, "client.update.too_old", map[string]string{"minimum": doc.CLIMinVersion, "binary": r.binaryName}))
		return false
	}

	entry, ok := doc.CLIVersions[platformKey()]
	if ok && compareVersions(version.Version, entry.Version) < 0 {
		mode := r.displayMode()
		if len(r.flags.Args) > 0 {
			env := display.DetectDisplayEnv()
			mode = "plain"
			if env.IsTerminal && env.TerminalType != "dumb" {
				mode = "tui"
			}
		}
		if r.cfg.Update.Auto && mode == "plain" {
			if err := r.installUpdate(ctx, entry); err != nil {
				r.printer.Warn("%s", i18n.TranslateFormat(r.lang, "client.update.auto_failed", map[string]string{"error": err.Error()}))
			}
			return true
		}
		available := i18n.TranslateFormat(r.lang, "client.update.available", map[string]string{"current": version.Version, "latest": entry.Version, "binary": r.binaryName})
		switch mode {
		case "gui":
			confirmed, supported, err := confirmGUIUpdate(r.lang, version.Version, entry.Version)
			if err != nil {
				r.printer.Warn("%s", err.Error())
			} else if supported && confirmed {
				if err := r.installUpdate(ctx, entry); err != nil {
					r.printer.Warn("%s", i18n.TranslateFormat(r.lang, "client.update.auto_failed", map[string]string{"error": err.Error()}))
				}
			} else {
				r.printer.Warn("%s", available)
			}
		case "tui":
			confirmed, err := r.confirmUpdate()
			if err != nil {
				r.printer.Warn("%s", err.Error())
			} else if confirmed {
				if err := r.installUpdate(ctx, entry); err != nil {
					r.printer.Warn("%s", i18n.TranslateFormat(r.lang, "client.update.auto_failed", map[string]string{"error": err.Error()}))
				}
			} else {
				r.printer.Warn("%s", available)
			}
		default:
			r.printer.Warn("%s", available)
		}
	}
	return true
}

// confirmUpdate asks for consent before installing an update during an
// interactive terminal run. Non-interactive consent comes only from
// update.auto; explicit --update yes is handled separately.
func (r *runner) confirmUpdate() (bool, error) {
	if _, err := fmt.Fprint(r.io.Err, i18n.Translate(r.lang, "client.update.confirm")); err != nil {
		return false, err
	}
	answer, err := bufio.NewReader(r.io.In).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes", "s", "sí", "si", "j", "o", "oui", "ja", "はい", "是", "نعم":
		return true, nil
	default:
		return false, nil
	}
}

var (
	stableVersionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
	betaTimestampPattern = regexp.MustCompile(`^[0-9]{14}-beta$`)
	betaSemVerPattern    = regexp.MustCompile(`^[vV]?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-beta$`)
	develVersionPattern  = regexp.MustCompile(`^[0-9a-fA-F]{7,40}$`)
)

// compareVersions applies AI.md PART 32's format-aware CLI version rules.
// Incomparable formats and different devel commits require the published CLI.
func compareVersions(a, b string) int {
	formatA, formatB := versionFormat(a), versionFormat(b)
	if formatA == "" || formatA != formatB {
		return -1
	}
	switch formatA {
	case "devel":
		if strings.EqualFold(a, b) {
			return 0
		}
		return -1
	case "beta-timestamp":
		if a < b {
			return -1
		}
		if a > b {
			return 1
		}
		return 0
	case "beta-semver":
		return compareSemVer(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(a, "v"), "V"), "-beta"), strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(b, "v"), "V"), "-beta"))
	case "stable":
		return compareSemVer(a, b)
	default:
		return -1
	}
}

func versionFormat(value string) string {
	if betaTimestampPattern.MatchString(value) {
		if _, err := time.Parse("20060102150405-beta", value); err == nil {
			return "beta-timestamp"
		}
	}
	if betaSemVerPattern.MatchString(value) && semverIsValid(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(value, "v"), "V"), "-beta")) {
		return "beta-semver"
	}
	if semverIsValid(value) {
		return "stable"
	}
	if develVersionPattern.MatchString(value) {
		return "devel"
	}
	return ""
}

func versionParts(value string) ([3]int, bool) {
	var parts [3]int
	match := stableVersionPattern.FindStringSubmatch(value)
	if match == nil {
		return parts, false
	}
	for i := range parts {
		part, err := strconv.Atoi(match[i+1])
		if err != nil {
			return [3]int{}, false
		}
		parts[i] = part
	}
	return parts, true
}

func semverIsValid(value string) bool {
	parts := stableVersionPattern.FindStringSubmatch(value)
	if parts == nil {
		return false
	}
	for _, core := range parts[1:4] {
		if _, ok := new(big.Int).SetString(core, 10); !ok {
			return false
		}
	}
	if parts[4] != "" {
		for _, identifier := range strings.Split(parts[4], ".") {
			if decimalIdentifier(identifier) && len(identifier) > 1 && identifier[0] == '0' {
				return false
			}
		}
	}
	return true
}

func compareSemVer(a, b string) int {
	ma, mb := stableVersionPattern.FindStringSubmatch(a), stableVersionPattern.FindStringSubmatch(b)
	for i := 1; i <= 3; i++ {
		na, _ := new(big.Int).SetString(ma[i], 10)
		nb, _ := new(big.Int).SetString(mb[i], 10)
		if cmp := na.Cmp(nb); cmp < 0 {
			return -1
		} else if cmp > 0 {
			return 1
		}
	}
	pa, pb := ma[4], mb[4]
	if pa == pb {
		return 0
	}
	if pa == "" {
		return 1
	}
	if pb == "" {
		return -1
	}
	ia, ib := strings.Split(pa, "."), strings.Split(pb, ".")
	for i := 0; i < len(ia) && i < len(ib); i++ {
		if ia[i] == ib[i] {
			continue
		}
		na, nb := decimalIdentifier(ia[i]), decimalIdentifier(ib[i])
		if na && nb {
			va, _ := new(big.Int).SetString(ia[i], 10)
			vb, _ := new(big.Int).SetString(ib[i], 10)
			if va.Cmp(vb) < 0 {
				return -1
			}
			return 1
		}
		if na {
			return -1
		}
		if nb {
			return 1
		}
		if ia[i] < ib[i] {
			return -1
		}
		return 1
	}
	if len(ia) < len(ib) {
		return -1
	}
	if len(ia) > len(ib) {
		return 1
	}
	return 0
}

func decimalIdentifier(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

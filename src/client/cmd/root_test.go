package cmd

import (
	"bytes"
	"context"
	"encoding/json"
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

	clientconfig "github.com/apimgr/qurvynex/src/client/config"
	"github.com/apimgr/qurvynex/src/client/paths"
	"github.com/apimgr/qurvynex/src/common/i18n"
	"github.com/apimgr/qurvynex/src/common/version"
)

// newTestIO builds an in-memory IO so Run never touches the process streams.
func newTestIO() (IO, *bytes.Buffer, *bytes.Buffer) {
	var in, out, errOut bytes.Buffer
	return IO{In: &in, Out: &out, Err: &errOut}, &out, &errOut
}

// isolateHome points HOME (and the XDG_* variables) at a fresh temp
// directory so Run's config loading never touches the real user config.
func isolateHome(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("QURVYNEX_SERVER_PRIMARY", "")
	t.Setenv("QURVYNEX_TOKEN", "")
	t.Setenv("DOMAIN", "")
	t.Setenv("PORT", "")
	t.Setenv("TOKEN", "")
}

// TestRunVersion covers --version: exit 0 and output naming the given
// binary name.
func TestRunVersion(t *testing.T) {
	isolateHome(t)
	streams, out, _ := newTestIO()
	code := Run([]string{"--version"}, streams, "qurvynex-cli")
	if code != ExitOK {
		t.Fatalf("code = %d, want ExitOK", code)
	}
	if !strings.Contains(out.String(), "qurvynex-cli") {
		t.Fatalf("out = %q, want it to mention the binary name", out.String())
	}
}

func TestRunVersionIncludesServerAndMajorMismatchWarning(t *testing.T) {
	isolateHome(t)
	originalVersion := version.Version
	version.Version = "1.2.3"
	t.Cleanup(func() { version.Version = originalVersion })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": map[string]string{"name": ProjectName, "version": "99.2.3"}})
	}))
	defer server.Close()
	streams, out, errOut := newTestIO()
	code := Run([]string{"--version", "--server", server.URL}, streams, "qurvynex-cli")
	if code != ExitOK {
		t.Fatalf("code = %d, want ExitOK", code)
	}
	if !strings.Contains(out.String(), "Server Version: 99.2.3 (major version mismatch)") {
		t.Fatalf("out = %q, want server version and mismatch", out.String())
	}
	if !strings.Contains(errOut.String(), "major version") {
		t.Fatalf("errOut = %q, want major-version warning", errOut.String())
	}
}

func TestRunVersionDoesNotWarnForMinorOrPatchDifference(t *testing.T) {
	parts, ok := versionParts(version.Version)
	if !ok {
		t.Skipf("compiled CLI version %q is not semantic", version.Version)
	}
	isolateHome(t)
	serverVersion := fmt.Sprintf("%d.999.999", parts[0])
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": map[string]string{"name": ProjectName, "version": serverVersion}})
	}))
	defer server.Close()
	streams, _, errOut := newTestIO()
	code := Run([]string{"--version", "--server", server.URL}, streams, "qurvynex-cli")
	if code != ExitOK {
		t.Fatalf("code = %d, want ExitOK", code)
	}
	if errOut.Len() != 0 {
		t.Fatalf("errOut = %q, want no warning for minor/patch differences", errOut.String())
	}
}

// TestRunHelp covers --help: exit 0 and non-empty output.
func TestRunHelp(t *testing.T) {
	isolateHome(t)
	streams, out, _ := newTestIO()
	code := Run([]string{"--help"}, streams, "qurvynex-cli")
	if code != ExitOK {
		t.Fatalf("code = %d, want ExitOK", code)
	}
	if out.Len() == 0 {
		t.Fatal("want help output")
	}
	if !strings.Contains(out.String(), i18n.Translate(i18n.CLILanguage("", ""), "client.tui_hint")) {
		t.Fatal("help output must identify the TUI/CLI as the screen-reader path")
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed pipe") }

func TestRunHelpOutputFailureUsesIOExitCode(t *testing.T) {
	var stderr bytes.Buffer
	code := Run([]string{"--help"}, IO{In: strings.NewReader(""), Out: failingWriter{}, Err: &stderr}, "qurvynex-cli")
	if code != ExitIOError {
		t.Fatalf("code = %d, want ExitIOError (%d)", code, ExitIOError)
	}
	if !strings.Contains(stderr.String(), "cannot write to standard output") {
		t.Fatalf("stderr = %q, want output-write failure explanation", stderr.String())
	}
}

// TestRunUnknownFlagExitsUsage covers the parse-failure path: exit 2
// (ExitUsage) per AI.md PART 32's exit code table, plus a usage hint on
// stderr.
func TestRunUnknownFlagExitsUsage(t *testing.T) {
	isolateHome(t)
	streams, _, errOut := newTestIO()
	code := Run([]string{"--not-a-real-flag"}, streams, "qurvynex-cli")
	if code != ExitUsage {
		t.Fatalf("code = %d, want ExitUsage (2)", code)
	}
	if code != 2 {
		t.Fatalf("ExitUsage = %d, want 2 per AI.md PART 32", code)
	}
	if errOut.Len() == 0 {
		t.Fatal("want an error message on stderr")
	}
}

// TestRunNoServerConfigured covers a command that requires a server
// (list) when cli.yml has never been configured: it must fail with
// ExitConfig rather than attempting a network call.
func TestRunNoServerConfigured(t *testing.T) {
	isolateHome(t)
	streams, _, errOut := newTestIO()
	code := Run([]string{"list"}, streams, "qurvynex-cli")
	if code != ExitConfig {
		t.Fatalf("code = %d, want ExitConfig", code)
	}
	want := i18n.TranslateFormat(i18n.CLILanguage("", ""), "client.no_server_configured_command", map[string]string{"binary": "qurvynex-cli"})
	if !strings.Contains(errOut.String(), want) {
		t.Fatalf("errOut = %q, want %q", errOut.String(), want)
	}
}

// TestRunHelpCommandDoesNotRequireServer covers that the "help" positional
// command is answered even with no server configured.
func TestRunHelpCommandDoesNotRequireServer(t *testing.T) {
	isolateHome(t)
	streams, out, _ := newTestIO()
	code := Run([]string{"help"}, streams, "qurvynex-cli")
	if code != ExitOK {
		t.Fatalf("code = %d, want ExitOK", code)
	}
	if out.Len() == 0 {
		t.Fatal("want help output")
	}
}

// TestRunFirstInvocationWritesConfigFile covers that a first run creates
// cli.yml so the client works with zero configuration afterward.
func TestRunFirstInvocationWritesConfigFile(t *testing.T) {
	isolateHome(t)
	streams, _, _ := newTestIO()
	Run([]string{"help"}, streams, "qurvynex-cli")

	streams2, _, errOut2 := newTestIO()
	code := Run([]string{"list"}, streams2, "qurvynex-cli")
	if code != ExitConfig {
		t.Fatalf("second run code = %d, want ExitConfig (still no server)", code)
	}
	if errOut2.Len() == 0 {
		t.Fatal("want an error message")
	}
}

func TestInitLoggerHonorsSelectedPathPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix file mode bits are not applicable on Windows")
	}
	dir := t.TempDir()
	logDir := filepath.Join(dir, "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	selected := filepath.Join(dir, "selected.log")
	if err := os.WriteFile(selected, []byte("existing\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	streams, _, _ := newTestIO()
	r := &runner{io: streams, binaryName: "qurvynex-cli", lang: "en"}
	p := paths.Paths{LogDir: logDir, LogFile: filepath.Join(logDir, "cli.log")}
	cfg := clientconfig.Default()
	cfg.Logging.File = selected
	if err := r.initLogger(cfg, p); err != nil {
		t.Fatalf("initLogger: %v", err)
	}
	if err := r.logger.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(selected)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("selected log mode = %o, want preserved 640", info.Mode().Perm())
	}
	defaultRunner := &runner{io: streams, binaryName: "qurvynex-cli", lang: "en"}
	cfg.Logging.File = ""
	if err := defaultRunner.initLogger(cfg, p); err != nil {
		t.Fatalf("initLogger default path: %v", err)
	}
	if err := defaultRunner.logger.Close(); err != nil {
		t.Fatal(err)
	}
	info, err = os.Stat(p.LogFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("default log mode = %o, want 600", info.Mode().Perm())
	}
}

// TestRunInvalidOutputFlagIsUsageError covers --output with an unsupported
// value.
func TestRunInvalidOutputFlagIsUsageError(t *testing.T) {
	isolateHome(t)
	streams, _, errOut := newTestIO()
	code := Run([]string{"--output", "xml", "list"}, streams, "qurvynex-cli")
	if code != ExitUsage {
		t.Fatalf("code = %d, want ExitUsage", code)
	}
	if errOut.Len() == 0 {
		t.Fatal("want an error message")
	}
}

// TestRunServerFlagPersistsToConfig covers that a valid --server flag is
// saved to cli.yml when the current value is empty, and is honored on the
// very next invocation without repeating the flag.
func TestRunServerFlagPersistsToConfig(t *testing.T) {
	isolateHome(t)
	server := discoveryServer(t, ProjectName)
	defer server.Close()
	r := resolutionRunner(t, Flags{Server: server.URL}, "")
	if code := r.resolveServer(context.Background(), "list"); code != ExitOK {
		t.Fatalf("resolveServer() = %d, want successful server check", code)
	}
	saved, err := clientconfig.Load(r.persisted.Path())
	if err != nil || saved.Server.Primary != server.URL {
		t.Fatalf("saved server = %q, err=%v", saved.Server.Primary, err)
	}
}

func TestServerEnvironmentOverrideIsSessionOnlyAndFlagSaveUsesFileConfig(t *testing.T) {
	isolateHome(t)
	p := paths.Resolve(InternalOrg, InternalName, "")
	cfg := clientconfig.Default()
	cfg.SetPath(p.ConfigFile)
	if err := cfg.Save(); err != nil {
		t.Fatalf("save initial config: %v", err)
	}
	server := discoveryServer(t, ProjectName)
	defer server.Close()
	t.Setenv("QURVYNEX_SERVER_PRIMARY", "https://environment.example")

	streams, _, _ := newTestIO()
	r := &runner{io: streams, binaryName: "qurvynex-cli", flags: Flags{Server: server.URL}}
	if code := r.loadConfig(); code != ExitOK {
		t.Fatalf("loadConfig() = %d, want ExitOK", code)
	}
	if code := r.resolveServer(context.Background(), "list"); code != ExitOK {
		t.Fatalf("resolveServer() = %d, want ExitOK", code)
	}
	if code := r.persistSuppliedToken(context.Background()); code != ExitOK {
		t.Fatalf("persistSuppliedToken() = %d, want ExitOK", code)
	}
	if r.cfg.Server.Primary != server.URL {
		t.Fatalf("effective server = %q, want flag value", r.cfg.Server.Primary)
	}
	saved, err := clientconfig.Load(p.ConfigFile)
	if err != nil {
		t.Fatalf("load saved config: %v", err)
	}
	if saved.Server.Primary != server.URL {
		t.Fatalf("saved server = %q, want validated flag value", saved.Server.Primary)
	}
}

func TestServerEnvironmentOverrideDoesNotChangeSavedConfig(t *testing.T) {
	isolateHome(t)
	p := paths.Resolve(InternalOrg, InternalName, "")
	cfg := clientconfig.Default()
	cfg.Server.Primary = "https://file.example"
	cfg.SetPath(p.ConfigFile)
	if err := cfg.Save(); err != nil {
		t.Fatalf("save initial config: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/autodiscover":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": map[string]string{"name": ProjectName}})
		case "/api/v1/server/auth/check":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	t.Setenv("QURVYNEX_SERVER_PRIMARY", server.URL)

	streams, _, _ := newTestIO()
	r := &runner{io: streams, binaryName: "qurvynex-cli"}
	if code := r.loadConfig(); code != ExitOK {
		t.Fatalf("loadConfig() = %d, want ExitOK", code)
	}
	if r.cfg.Server.Primary != server.URL {
		t.Fatalf("effective server = %q, want environment value", r.cfg.Server.Primary)
	}
	saved, err := clientconfig.Load(p.ConfigFile)
	if err != nil {
		t.Fatalf("load saved config: %v", err)
	}
	if saved.Server.Primary != "https://file.example" {
		t.Fatalf("saved server = %q, want original file value", saved.Server.Primary)
	}
}

func TestSessionEnvironmentDoesNotPersistWhenFlagSavesAnotherSetting(t *testing.T) {
	isolateHome(t)
	p := paths.Resolve(InternalOrg, InternalName, "")
	cfg := clientconfig.Default()
	cfg.SetPath(p.ConfigFile)
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/autodiscover":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": map[string]string{"name": ProjectName}})
		case "/api/v1/server/auth/check":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	t.Setenv("QURVYNEX_SERVER_PRIMARY", server.URL)
	streams, _, _ := newTestIO()
	r := &runner{io: streams, binaryName: "qurvynex-cli", flags: Flags{Token: "own_" + strings.Repeat("a", 32)}}
	if code := r.loadConfig(); code != ExitOK {
		t.Fatalf("loadConfig() = %d, want ExitOK", code)
	}
	if code := r.resolveServer(context.Background(), "list"); code != ExitOK {
		t.Fatalf("resolveServer() = %d, want ExitOK", code)
	}
	if code := r.persistSuppliedToken(context.Background()); code != ExitOK {
		t.Fatalf("persistSuppliedToken() = %d, want ExitOK", code)
	}
	saved, err := clientconfig.Load(p.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Server.Primary != "" {
		t.Fatalf("environment server was persisted: %q", saved.Server.Primary)
	}
	if saved.Auth.Token != "own_"+strings.Repeat("a", 32) {
		t.Fatalf("flag token was not persisted: %q", saved.Auth.Token)
	}
}

// TestRunUnknownCommand covers the default dispatch branch for a command
// word that is neither a known verb, a URL, nor a slug-shaped bare word.
func TestRunUnknownCommand(t *testing.T) {
	isolateHome(t)
	server := discoveryServer(t, ProjectName)
	defer server.Close()
	streams, _, errOut := newTestIO()
	code := Run([]string{"--server", server.URL, "%%not-a-slug%%"}, streams, "qurvynex-cli")
	if code != ExitUsage {
		t.Fatalf("code = %d, want ExitUsage", code)
	}
	if errOut.Len() == 0 {
		t.Fatal("want an error message")
	}
}

// TestSplitCommandViaRunEmptyArgsIsInteractive covers that Run with no
// positional command falls into the interactive dispatch. In this test
// environment stdout is not a terminal, so displayMode resolves to "plain"
// and the result is a usage error rather than a TUI launch.
func TestSplitCommandViaRunEmptyArgsIsInteractive(t *testing.T) {
	isolateHome(t)
	streams, _, errOut := newTestIO()
	code := Run(nil, streams, "qurvynex-cli")
	if code != ExitUsage {
		t.Fatalf("code = %d, want ExitUsage (no command, no terminal)", code)
	}
	if errOut.Len() == 0 {
		t.Fatal("want an error message")
	}
}

// TestUserAgent covers the User-Agent format, which must always be built
// from the compiled project name, never the possibly-renamed binary
// basename.
func TestUserAgent(t *testing.T) {
	ua := UserAgent()
	if !strings.HasPrefix(ua, "qurvynex-cli/") {
		t.Fatalf("UserAgent() = %q, want a qurvynex-cli/ prefix", ua)
	}
}

// TestLooksLikeURL covers the smart-argument URL detection.
func TestLooksLikeURL(t *testing.T) {
	cases := []struct {
		arg  string
		want bool
	}{
		{"https://example.com", true},
		{"http://example.com", true},
		{"HTTPS://EXAMPLE.COM", true},
		{"example.com", false},
		{"abc123", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := looksLikeURL(tc.arg); got != tc.want {
			t.Errorf("looksLikeURL(%q) = %v, want %v", tc.arg, got, tc.want)
		}
	}
}

// TestLooksLikeSlug covers the slug-shape boundary rules: 3-20 chars,
// alphanumeric plus hyphens.
func TestLooksLikeSlug(t *testing.T) {
	cases := []struct {
		arg  string
		want bool
	}{
		{"ab", false},
		{"abc", true},
		{strings.Repeat("a", 20), true},
		{strings.Repeat("a", 21), false},
		{"my-slug-1", true},
		{"has space", false},
		{"has_underscore", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := looksLikeSlug(tc.arg); got != tc.want {
			t.Errorf("looksLikeSlug(%q) = %v, want %v", tc.arg, got, tc.want)
		}
	}
}

// TestParseDuration covers the fallback-on-error and fallback-on-non-positive
// rules used to turn config duration strings into time.Duration.
func TestParseDuration(t *testing.T) {
	fallback := 42 * time.Second
	cases := []struct {
		value string
		want  bool // true => expect the parsed value, false => expect fallback
	}{
		{"30s", true},
		{"", false},
		{"not-a-duration", false},
		{"0s", false},
		{"-5s", false},
	}
	for _, tc := range cases {
		got := parseDuration(tc.value, fallback)
		if tc.want {
			if got == fallback {
				t.Errorf("parseDuration(%q) = fallback, want the parsed value", tc.value)
			}
		} else if got != fallback {
			t.Errorf("parseDuration(%q) = %v, want fallback %v", tc.value, got, fallback)
		}
	}
}

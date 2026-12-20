//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apimgr/qurvynex/src/config"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

var (
	// httpBaseURL is how the Go test process reaches the server (always
	// loopback — the server runs in this same container).
	httpBaseURL string
	// browserBaseURL is how the remote browser reaches the server. When the
	// browser lives in a sibling container it must use this container's
	// network name, not 127.0.0.1.
	browserBaseURL string
	// cdpURL is the Chrome DevTools endpoint of the browser container.
	cdpURL string
	// artifactDir receives screenshots and HTML dumps for failing tests. It
	// lives in the OS temp dir, never in the project directory (PART 28).
	artifactDir   string
	operatorToken string

	serverCmd *exec.Cmd
)

// TestMain boots the server binary under test, waits for it to report
// healthy, runs the suite, and always tears the server back down.
func TestMain(m *testing.M) {
	if err := setup(); err != nil {
		fmt.Fprintf(os.Stderr, "e2e setup failed: %v\n", err)
		teardown()
		os.Exit(1)
	}
	code := m.Run()
	teardown()
	os.Exit(code)
}

func setup() error {
	bin := os.Getenv("E2E_BIN")
	if bin == "" {
		return fmt.Errorf("E2E_BIN is not set (run this suite through tests/e2e.sh)")
	}
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("E2E_BIN %q: %w", bin, err)
	}

	cdpURL = os.Getenv("E2E_CDP_URL")
	if cdpURL == "" {
		return fmt.Errorf("E2E_CDP_URL is not set (run this suite through tests/e2e.sh)")
	}

	// PART 28 reserves ports 64000-64999 for end-to-end runs.
	port := envOr("E2E_PORT", "64123")
	httpBaseURL = "http://127.0.0.1:" + port
	browserBaseURL = "http://" + envOr("E2E_SELF_HOST", "127.0.0.1") + ":" + port

	base := filepath.Join(os.TempDir(), envOr("E2E_ORG", "apimgr"))
	if err := os.MkdirAll(base, 0o755); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(base, envOr("E2E_NAME", "qurvynex")+"-e2e-")
	if err != nil {
		return err
	}
	artifactDir = dir
	if err := os.Chmod(artifactDir, 0o711); err != nil {
		return err
	}

	cfgDir := filepath.Join(artifactDir, "config")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		return err
	}
	// E2E creates and rotates several credentials in one run. Raise the
	// temporary server's per-IP ceilings so the suite measures behavior rather
	// than exhausting production defaults; no repository or production config
	// is changed.
	configDropins := filepath.Join(cfgDir, "yaml.d")
	if err := os.MkdirAll(configDropins, 0o700); err != nil {
		return err
	}
	rateLimitConfig := "server:\n  csrf:\n    secure: false\n  privacy:\n    data:\n      sold: true\n  compliance:\n    gdpr: true\n  rate_limit:\n    read:\n      requests: 10000\n      window: 60\n    write:\n      requests: 10000\n      window: 60\n    health:\n      requests: 10000\n      window: 60\n    strict:\n      requests: 10000\n      window: 60\n    auth_failures:\n      requests: 10000\n      window: 60\n    global_burst: 100000\n"
	if err := os.WriteFile(filepath.Join(configDropins, "99-e2e-ratelimits.yml"), []byte(rateLimitConfig), 0o600); err != nil {
		return err
	}

	logFile, err := os.OpenFile(filepath.Join(artifactDir, "server.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}

	serverCmd = exec.Command(bin,
		"--debug",
		"--config", cfgDir,
		"--address", "0.0.0.0",
		"--port", port,
	)
	serverCmd.Stdout = logFile
	serverCmd.Stderr = logFile
	if err := serverCmd.Start(); err != nil {
		return fmt.Errorf("starting server: %w", err)
	}
	if err := waitForHealth(httpBaseURL+"/api/healthz", 60*time.Second); err != nil {
		return err
	}
	cfg, err := config.Load(filepath.Join(cfgDir, "server.yml"), "")
	if err != nil {
		return fmt.Errorf("reading test operator token: %w", err)
	}
	if cfg.Server.Token == "" {
		return fmt.Errorf("test server did not persist its operator token")
	}
	operatorToken = cfg.Server.Token
	return nil
}

func getWithOperator(t *testing.T, path string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, httpBaseURL+path, nil)
	if err != nil {
		t.Fatalf("GET %s request: %v", path, err)
	}
	req.Header.Set("Accept", "text/html")
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64)")
	req.Header.Set("Authorization", "Bearer "+operatorToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	return resp, string(body)
}

func teardown() {
	if serverCmd != nil && serverCmd.Process != nil {
		_ = serverCmd.Process.Kill()
		_, _ = serverCmd.Process.Wait()
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// waitForHealth polls until the health endpoint answers 200 or the
// deadline passes.
func waitForHealth(url string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 2 * time.Second}
	for time.Now().Before(deadline) {
		resp, err := client.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("server never became healthy at %s", url)
}

// browserContext returns a chromedp context attached to the remote browser
// plus a collector of console errors, uncaught exceptions, and failed
// network requests, which Tier 3 asserts is empty.
func browserContext(t *testing.T) (context.Context, *consoleErrors) {
	t.Helper()

	allocCtx, cancelAlloc := chromedp.NewRemoteAllocator(context.Background(), cdpURL)
	ctx, cancelCtx := chromedp.NewContext(allocCtx)
	timeoutCtx, cancelTimeout := context.WithTimeout(ctx, 12*time.Minute)
	t.Cleanup(func() {
		cancelTimeout()
		cancelCtx()
		cancelAlloc()
	})

	errs := &consoleErrors{}
	chromedp.ListenTarget(timeoutCtx, func(ev any) {
		switch e := ev.(type) {
		case *runtime.EventConsoleAPICalled:
			if e.Type == runtime.APITypeError {
				errs.add(joinConsoleArgs(e.Args))
			}
		case *runtime.EventExceptionThrown:
			if e.ExceptionDetails != nil {
				errs.add(e.ExceptionDetails.Error())
			}
		case *network.EventLoadingFailed:
			errs.add(fmt.Sprintf("request %s failed: %s", e.RequestID, e.ErrorText))
		case *network.EventResponseReceived:
			if e.Response.Status >= http.StatusBadRequest {
				errs.add(fmt.Sprintf("request %s returned HTTP %d: %s", e.RequestID, e.Response.Status, e.Response.URL))
			}
		}
	})
	if err := chromedp.Run(timeoutCtx, network.Enable()); err != nil {
		errs.add("enable network monitoring: " + err.Error())
	}
	consent := url.QueryEscape(`{"essential":true,"preferences":true,"analytics":false}`)
	if err := chromedp.Run(timeoutCtx, network.SetCookie("cookie_consent", consent).WithDomain(envOr("E2E_SELF_HOST", "127.0.0.1")).WithPath("/")); err != nil {
		errs.add("set test consent cookie: " + err.Error())
	}
	return timeoutCtx, errs
}

// consoleErrors collects browser console errors seen during a test.
type consoleErrors struct {
	mu       sync.Mutex
	messages []string
}

func (c *consoleErrors) add(msg string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.messages = append(c.messages, msg)
}

func (c *consoleErrors) list() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.messages
}

func joinConsoleArgs(args []*runtime.RemoteObject) string {
	parts := make([]string, 0, len(args))
	for _, arg := range args {
		if arg == nil {
			continue
		}
		parts = append(parts, string(arg.Value))
	}
	return strings.Join(parts, " ")
}

// saveArtifacts writes the page HTML (and a screenshot when one was
// captured) into artifactDir so a CI failure is debuggable after the
// container is gone.
func saveArtifacts(t *testing.T, name, html string, screenshot []byte) {
	t.Helper()
	if artifactDir == "" {
		return
	}
	if html != "" {
		path := filepath.Join(artifactDir, name+".html")
		if err := os.WriteFile(path, []byte(html), 0o644); err == nil {
			t.Logf("saved page HTML to %s", path)
		}
	}
	if len(screenshot) > 0 {
		path := filepath.Join(artifactDir, name+".png")
		if err := os.WriteFile(path, screenshot, 0o644); err == nil {
			t.Logf("saved screenshot to %s", path)
		}
	}
}

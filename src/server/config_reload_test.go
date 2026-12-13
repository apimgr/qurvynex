package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apimgr/shortner/src/applog"
	"github.com/apimgr/shortner/src/config"
	"github.com/apimgr/shortner/src/remotelog"
)

func TestApplyReloadedConfigReconfiguresRemoteLogSink(t *testing.T) {
	received := make(chan struct{}, 1)
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		received <- struct{}{}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer collector.Close()

	initial := config.Default("/db")
	initial.Server.Logs.Remote.Loki.Enabled = false
	remote, err := remotelog.New(initial.Server.Logs.Remote, t.TempDir(), "shortner", nil, nil, nil)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(remote.Close)
	state := newBrandingStateStore(initial)
	serverLog, err := applog.Open(filepath.Join(t.TempDir(), "server.log"), applog.LevelWarn)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	t.Cleanup(func() { _ = serverLog.Close() })
	s := &Server{brandingState: state, runtimeDeps: &deps{remoteLogs: remote, serverLog: serverLog}}

	updated := config.Default("/db")
	updated.Server.Logs.Remote.Loki.Enabled = true
	updated.Server.Logs.Remote.Loki.PushURL = collector.URL + "/loki/api/v1/push"
	updated.Server.Logs.Remote.Loki.BatchSize = 1
	updated.Server.Logs.Remote.Loki.FlushInterval = "100ms"
	s.applyReloadedConfig(updated)
	remote.Forward("server", applog.LevelInfo, "after config reload")
	select {
	case <-received:
	case <-time.After(3 * time.Second):
		t.Fatal("remote sink configuration did not take effect after reload")
	}
}

type testI2PConfigUpdater struct {
	calls int
	last  config.I2P
}

func (u *testI2PConfigUpdater) UpdateConfig(cfg config.I2P) error {
	u.calls++
	u.last = cfg
	return nil
}

func TestApplyReloadedConfigRestartsI2PWhenSettingsChange(t *testing.T) {
	initial := config.Default("/db")
	updater := &testI2PConfigUpdater{}
	s := &Server{brandingState: newBrandingStateStore(initial), i2pConfigUpdater: updater}

	updated := config.Default("/db")
	updated.Server.I2P.Enabled = true
	updated.Server.I2P.EnabledExplicit = true
	s.applyReloadedConfig(updated)

	if updater.calls != 1 {
		t.Fatalf("I2P UpdateConfig calls = %d, want 1", updater.calls)
	}
	if !updater.last.Enabled || !updater.last.EnabledExplicit {
		t.Fatalf("I2P config passed to updater = %+v, want explicit enabled config", updater.last)
	}
}

func TestApplyReloadedConfigUpdatesLiveRateLimitAndRequestLimits(t *testing.T) {
	initial := config.Default("/db")
	initial.Server.RateLimit = testRateLimitConfig()
	limiter := NewRateLimiter(initial.Server.RateLimit)
	active := newActiveRequestLimiter(20)
	bodyLimit := &atomic.Int64{}
	bodyLimit.Store(1024)
	state := newBrandingStateStore(initial)
	s := &Server{
		brandingState:    state,
		activeRequests:   active,
		requestBodyLimit: bodyLimit,
		runtimeDeps:      &deps{rateLimiter: limiter},
	}

	updated := config.Default("/db")
	updated.Server.RateLimit = testRateLimitConfig()
	updated.Server.RateLimit.Read.Requests = 1
	updated.Server.Limits.MaxActiveRequests = 7
	updated.Server.Limits.MaxBodySize = "2048"
	s.applyReloadedConfig(updated)

	if got := limiter.classLimit(rlRead).Requests; got != 1 {
		t.Fatalf("reloaded read request limit = %d, want 1", got)
	}
	if got := active.limit.Load(); got != 7 {
		t.Fatalf("reloaded active-request limit = %d, want 7", got)
	}
	if got := bodyLimit.Load(); got != 2048 {
		t.Fatalf("reloaded body limit = %d, want 2048", got)
	}
	if got := state.load(nil).Config.Server.RateLimit.Read.Requests; got != 1 {
		t.Fatalf("runtime config read limit = %d, want 1", got)
	}
}

func TestApplyReloadedConfigKeepsLastGoodSecretsUntilRepair(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(dir, "secrets.yml")
	brokenSecrets := []byte("server:\n  token: [broken\n")
	if err := os.WriteFile(secretsPath, brokenSecrets, 0o600); err != nil {
		t.Fatal(err)
	}
	lastGood := config.Default("/db")
	lastGood.Server.Token = "adm_" + strings.Repeat("A", 32)
	state := newBrandingStateStore(lastGood)
	health := &healthDeps{degradedReasons: []string{"server_token_invalid"}}
	server := &Server{brandingState: state, healthDeps: health, runtimeDeps: &deps{operatorTok: lastGood.Server.Token}}

	broken, err := config.Load(configPath, "/db")
	if err != nil {
		t.Fatalf("Load() with malformed secrets error = %v", err)
	}
	server.applyReloadedConfig(broken)
	if got := state.load(nil).Config.Server.Token; got != lastGood.Server.Token {
		t.Fatalf("active token = %q, want last good credential retained", got)
	}
	if got := server.runtimeDeps.operatorToken(); got != lastGood.Server.Token {
		t.Fatalf("operator token = %q, want last good credential retained", got)
	}
	if got := strings.Join(health.degradedReasonSnapshot(), ","); got != "server_token_invalid,secrets_unreadable" {
		t.Fatalf("health degraded reasons = %q", got)
	}

	fixedSecrets := []byte("server:\n  token: adm_" + strings.Repeat("B", 32) + "\n")
	if err := os.WriteFile(secretsPath, fixedSecrets, 0o600); err != nil {
		t.Fatal(err)
	}
	repaired, err := config.Load(configPath, "/db")
	if err != nil {
		t.Fatalf("Load() after secrets repair error = %v", err)
	}
	server.applyReloadedConfig(repaired)
	if got := state.load(nil).Config.Server.Token; got != "adm_"+strings.Repeat("B", 32) {
		t.Fatalf("repaired token = %q", got)
	}
	if got := server.runtimeDeps.operatorToken(); got != "adm_"+strings.Repeat("B", 32) {
		t.Fatalf("runtime operator token = %q", got)
	}
	if got := strings.Join(health.degradedReasonSnapshot(), ","); got != "" {
		t.Fatalf("health degraded reasons after repair = %q", got)
	}
}

func TestConfigLogLevelHonorsExplicitInfo(t *testing.T) {
	if got := configLogLevel("info"); got != applog.LevelInfo {
		t.Fatalf("configLogLevel(info) = %v, want info", got)
	}
}

func TestBrandingConfigWatcherAppliesLiveRuntimeSettings(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropDir, 0o700); err != nil {
		t.Fatal(err)
	}
	initial := config.Default("/db")
	initial.Server.RateLimit = testRateLimitConfig()
	limiter := NewRateLimiter(initial.Server.RateLimit)
	state := newBrandingStateStore(initial)
	s := &Server{
		brandingState:  state,
		activeRequests: newActiveRequestLimiter(20),
		runtimeDeps:    &deps{rateLimiter: limiter},
	}
	s.startBrandingConfigWatcher(configPath, "/db")
	t.Cleanup(func() {
		s.brandingWatcherCancel()
		<-s.brandingWatcherDone
	})

	path := filepath.Join(dropDir, "runtime.yml")
	data := []byte("server:\n  rate_limit:\n    read:\n      requests: 1\n  limits:\n    max_active_requests: 7\n")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if limiter.classLimit(rlRead).Requests == 1 && s.activeRequests.limit.Load() == 7 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("runtime settings were not applied: rate=%d active=%d", limiter.classLimit(rlRead).Requests, s.activeRequests.limit.Load())
}

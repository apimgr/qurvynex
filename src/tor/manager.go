package tor

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/qurvynex/src/config"
)

// monitorInterval is how often the manager pings Tor's control connection,
// per AI.md PART 31.1 "Tor Process Monitoring".
const monitorInterval = 30 * time.Second

// Manager owns the Tor process lifecycle for the whole server: start,
// monitored restart, config reload, address regeneration and key import,
// per AI.md PART 31.1 "Tor Process Lifecycle".
//
// Every method is safe for concurrent use, and none of them is ever fatal
// to the server — a Manager whose Tor never started behaves exactly like
// one on a host with no tor binary: it reports an empty address and hands
// out direct HTTP clients.
type Manager struct {
	mu          sync.Mutex
	monitorOnce sync.Once
	service     *Service
	starting    bool
	config      config.Tor
	dirs        Dirs
	ctx         context.Context
	cancel      context.CancelFunc
	// serve is called with each newly started service so the HTTP server
	// can begin serving its backend listener. A restart produces a new
	// listener on a new port, so this fires on every successful start,
	// not only the first.
	serve func(*Service)
	// logf receives lifecycle messages. AI.md PART 31.1 "Tor Logging
	// Levels" makes all of them informational or warnings, never errors.
	logf func(format string, args ...any)
	// lastErr is the most recent start/restart failure, surfaced through
	// Err() so /server/healthz can render AI.md PART 13's
	// "error:{short message}" status vocabulary instead of a bare "error"
	// with no explanation.
	lastErr          error
	vanityMu         sync.Mutex
	vanityCancel     context.CancelFunc
	vanityStatus     VanityStatus
	vanityGeneration uint64
}

// VanityStatus is the live in-process vanity search exposed to the local operator.
type VanityStatus struct {
	State          string   `json:"state"`
	Prefix         string   `json:"prefix,omitempty"`
	Workers        int      `json:"workers,omitempty"`
	Attempts       uint64   `json:"attempts,omitempty"`
	Rate           float64  `json:"rate,omitempty"`
	ElapsedSeconds float64  `json:"elapsed_seconds,omitempty"`
	Candidates     []string `json:"candidates"`
}

// StartVanity runs a search in the server process and stages its result.
func (m *Manager) StartVanity(prefix string, workers int) error {
	if err := ValidVanityPrefix(prefix); err != nil {
		return err
	}
	if workers < 1 || workers > runtime.NumCPU() {
		return fmt.Errorf("workers must be between 1 and %d", runtime.NumCPU())
	}
	m.vanityMu.Lock()
	if m.vanityCancel != nil {
		running := m.vanityStatus.Prefix
		m.vanityMu.Unlock()
		return fmt.Errorf("vanity search already running for %s", running)
	}
	ctx, cancel := context.WithCancel(m.ctx)
	m.vanityCancel = cancel
	m.vanityGeneration++
	generation := m.vanityGeneration
	started := time.Now()
	m.vanityStatus = VanityStatus{State: "running", Prefix: strings.ToLower(prefix), Workers: workers, Candidates: ListVanity(m.dirs.Data)}
	m.vanityMu.Unlock()
	go func() {
		result, err := SearchVanityWithProgress(ctx, prefix, workers, func(attempts uint64) {
			m.vanityMu.Lock()
			defer m.vanityMu.Unlock()
			if m.vanityGeneration != generation {
				return
			}
			elapsed := time.Since(started).Seconds()
			m.vanityStatus.Attempts = attempts
			m.vanityStatus.ElapsedSeconds = elapsed
			if elapsed > 0 {
				m.vanityStatus.Rate = float64(attempts) / elapsed
			}
		})
		if err == nil {
			_, err = SaveVanity(m.dirs.Data, result)
		}
		m.vanityMu.Lock()
		defer m.vanityMu.Unlock()
		if m.vanityGeneration != generation {
			return
		}
		m.vanityCancel = nil
		if err == nil {
			elapsed := time.Since(started).Seconds()
			rate := float64(result.Tried) / elapsed
			m.vanityStatus = VanityStatus{State: "found", Prefix: strings.ToLower(prefix), Workers: workers, Attempts: result.Tried, Rate: rate, ElapsedSeconds: elapsed, Candidates: ListVanity(m.dirs.Data)}
		} else {
			m.vanityStatus = VanityStatus{State: "idle", Candidates: ListVanity(m.dirs.Data)}
		}
	}()
	return nil
}

// StopVanity cancels a running search and retains any already staged candidates.
func (m *Manager) StopVanity() bool {
	m.vanityMu.Lock()
	defer m.vanityMu.Unlock()
	if m.vanityCancel == nil {
		return false
	}
	m.vanityCancel()
	m.vanityCancel = nil
	m.vanityGeneration++
	m.vanityStatus = VanityStatus{State: "idle", Candidates: ListVanity(m.dirs.Data)}
	return true
}

// VanityStatus reports current progress and staged candidates.
func (m *Manager) VanityStatus() VanityStatus {
	m.vanityMu.Lock()
	defer m.vanityMu.Unlock()
	s := m.vanityStatus
	if s.State == "" {
		s.State = "idle"
	}
	s.Candidates = ListVanity(m.dirs.Data)
	if s.State == "idle" && len(s.Candidates) > 0 {
		s.State = "found"
	}
	if s.State == "running" && s.ElapsedSeconds > 0 {
		s.Rate = float64(s.Attempts) / s.ElapsedSeconds
	}
	return s
}

// NewManager creates a Tor manager. serve is invoked for every service
// that starts successfully so the caller can serve its backend listener;
// logf receives lifecycle messages. Both may be nil.
func NewManager(ctx context.Context, cfg config.Tor, dirs Dirs, serve func(*Service), logf func(string, ...any)) *Manager {
	mctx, cancel := context.WithCancel(ctx)
	return &Manager{
		config: cfg,
		dirs:   dirs,
		ctx:    mctx,
		cancel: cancel,
		serve:  serve,
		logf:   logf,
	}
}

// log emits a lifecycle message when a logger was supplied.
func (m *Manager) log(format string, args ...any) {
	if m.logf != nil {
		m.logf(format, args...)
	}
}

// Start brings the hidden service up and begins monitoring it. A missing
// tor binary is reported through the returned error but leaves the manager
// perfectly usable — the caller treats it as INFO and continues.
func (m *Manager) Start() error {
	if m == nil {
		return nil
	}
	m.monitorOnce.Do(func() { go m.monitor() })
	m.mu.Lock()
	enabled := m.config.Enabled
	if !enabled {
		m.lastErr = nil
	}
	m.mu.Unlock()
	if !enabled {
		return nil
	}
	err := m.startUnlocked()
	return err
}

// startUnlocked starts Tor without holding the state lock during process
// startup. Health requests must keep answering while Tor bootstraps.
func (m *Manager) startUnlocked() error {
	m.mu.Lock()
	if !m.config.Enabled {
		m.lastErr = nil
		m.mu.Unlock()
		return nil
	}
	if m.starting {
		m.mu.Unlock()
		return nil
	}
	m.starting = true
	ctx, cfg, dirs := m.ctx, m.config, m.dirs
	m.mu.Unlock()
	service, err := Start(ctx, cfg, dirs)
	m.mu.Lock()
	m.starting = false
	if err != nil {
		m.lastErr = err
		m.mu.Unlock()
		return err
	}
	m.lastErr = nil
	m.service = service
	m.mu.Unlock()
	if m.serve != nil {
		m.serve(service)
	}
	m.log("Tor: %s", service.OnionAddress())
	return nil
}

// startLocked is used by serialized operator lifecycle commands. Initial
// startup uses startUnlocked so public health requests remain responsive.
func (m *Manager) startLocked() error {
	if !m.config.Enabled {
		m.lastErr = nil
		return nil
	}
	service, err := Start(m.ctx, m.config, m.dirs)
	if err != nil {
		m.lastErr = err
		return err
	}
	m.lastErr = nil
	m.service = service
	if m.serve != nil {
		m.serve(service)
	}
	m.log("Tor: %s", service.OnionAddress())
	return nil
}

// stopLocked shuts down the running service, if any. The caller must hold
// m.mu.
func (m *Manager) stopLocked() {
	if m.service != nil {
		_ = m.service.Close()
		m.service = nil
		if m.serve != nil {
			m.serve(nil)
		}
	}
}

// Restart stops and starts Tor with the current configuration. It is the
// recovery path for a crashed or unresponsive process and the operator's
// `tor restart` command.
func (m *Manager) Restart() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.config.Enabled {
		return ErrDisabled
	}
	m.stopLocked()
	return m.startLocked()
}

// UpdateConfig applies new Tor settings and restarts. torrc is regenerated
// from the new config with a freshly allocated backend port as part of the
// start, so nothing needs to be written here.
func (m *Manager) UpdateConfig(cfg config.Tor) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.config = cfg
	m.stopLocked()
	if !cfg.Enabled {
		m.lastErr = nil
		return nil
	}
	return m.startLocked()
}

// RegenerateAddress deletes the hidden service keys and restarts, which
// makes Tor mint a brand new .onion identity. The old address is
// unrecoverable afterwards.
func (m *Manager) RegenerateAddress() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.config.Enabled {
		return "", ErrDisabled
	}
	m.stopLocked()
	if err := os.RemoveAll(m.dirs.SitePath()); err != nil {
		return "", err
	}
	if err := m.startLocked(); err != nil {
		return "", err
	}
	return m.service.OnionAddress(), nil
}

// ApplyKeys installs an existing v3 secret key as the hidden service
// identity and restarts. Any public key or hostname left over from the
// previous identity is removed first so Tor cannot load a mismatched pair.
func (m *Manager) ApplyKeys(secretKey []byte) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.config.Enabled {
		return "", ErrDisabled
	}
	m.stopLocked()

	site := m.dirs.SitePath()
	if err := os.MkdirAll(site, 0700); err != nil {
		return "", err
	}
	for _, stale := range []string{"hs_ed25519_public_key", "hostname"} {
		if err := os.Remove(filepath.Join(site, stale)); err != nil && !os.IsNotExist(err) {
			return "", err
		}
	}
	if err := writeSecret(filepath.Join(site, "hs_ed25519_secret_key"), secretKey); err != nil {
		return "", err
	}
	if err := m.startLocked(); err != nil {
		return "", err
	}
	return m.service.OnionAddress(), nil
}

// OnionAddress returns the live .onion address, or an empty string when
// Tor is not running.
func (m *Manager) OnionAddress() string {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.service.OnionAddress()
}

// Enabled reports whether the operator enabled the hidden service.
func (m *Manager) Enabled() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.config.Enabled
}

// Running reports whether a hidden service is currently published.
func (m *Manager) Running() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.service != nil
}

// Starting reports whether the first hidden-service startup is in progress.
func (m *Manager) Starting() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.starting
}

// State returns the operator-facing lifecycle state without exposing errors.
func (m *Manager) State() string {
	if m == nil {
		return "no_provider"
	}
	m.mu.Lock()
	config := m.config
	if !config.Enabled {
		m.mu.Unlock()
		return "disabled"
	}
	defer m.mu.Unlock()
	if m.starting {
		return "starting"
	}
	if m.service != nil {
		return "running"
	}
	if _, err := ResolveBinary(config); err != nil {
		return "no_provider"
	}
	if m.lastErr != nil {
		return "error"
	}
	return "starting"
}

// Healthy reports whether the Tor control connection still answers. It is
// the probe the tor_health scheduler task uses.
func (m *Manager) Healthy() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	service := m.service
	m.mu.Unlock()
	return service.Healthy()
}

// CircuitEstablished reports the actual Tor circuit state for PART 20
// metrics and the operator status response.
func (m *Manager) CircuitEstablished() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	service := m.service
	m.mu.Unlock()
	return service.CircuitEstablished()
}

// PID reports the embedded Tor child process ID, or zero when it is stopped.
func (m *Manager) PID() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	service := m.service
	m.mu.Unlock()
	return service.PID()
}

// BootstrapPercent reports Tor's current control-port bootstrap progress.
func (m *Manager) BootstrapPercent() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	service := m.service
	m.mu.Unlock()
	return service.BootstrapPercent()
}

// Version reports the installed Tor version without starting another Tor process.
func (m *Manager) Version() string {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	cfg := m.config
	m.mu.Unlock()
	if !cfg.Enabled {
		return ""
	}
	binary, err := ResolveBinary(cfg)
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, binary, "--version").Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(output))
	if len(fields) < 3 || fields[0] != "Tor" || fields[1] != "version" {
		return ""
	}
	return strings.TrimSuffix(fields[2], ".")
}

// Err returns the most recent start/restart failure's message, or an empty
// string when the last attempt succeeded (or none has run yet).
func (m *Manager) Err() string {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lastErr == nil {
		return ""
	}
	return m.lastErr.Error()
}

// VirtualPort returns the port the onion address is published on.
func (m *Manager) VirtualPort() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.service != nil {
		return m.service.VirtualPort()
	}
	return m.config.Normalized().VirtualPort
}

// GetHTTPClient returns an HTTP client, routed through Tor when useTor is
// set and outbound Tor is available. With Tor down it falls back to a
// direct client rather than failing the caller's request.
func (m *Manager) GetHTTPClient(useTor bool) *http.Client {
	if m == nil {
		return &http.Client{Timeout: 30 * time.Second}
	}
	m.mu.Lock()
	service := m.service
	m.mu.Unlock()
	return service.GetHTTPClient(useTor)
}

// Close stops Tor and ends monitoring.
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	m.cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.service != nil {
		err := m.service.Close()
		m.service = nil
		return err
	}
	return nil
}

// monitor pings Tor every 30 seconds and restarts it when the control
// connection stops answering, per AI.md PART 31.1 "Tor Process
// Monitoring". A restart failure is logged and retried on the next tick —
// the loop never gives up while the server is running.
func (m *Manager) monitor() {
	ticker := time.NewTicker(monitorInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-ticker.C:
			m.mu.Lock()
			if !m.config.Enabled {
				m.mu.Unlock()
				continue
			}
			service := m.service
			if service == nil {
				m.mu.Unlock()
				if err := m.startUnlocked(); err != nil {
					m.log("Tor: restart failed: %v", err)
				}
				continue
			}
			m.mu.Unlock()
			if service.Healthy() {
				continue
			}
			m.log("Tor: connection lost, reconnecting")
			m.mu.Lock()
			if m.service == service {
				m.service = nil
			}
			m.mu.Unlock()
			_ = service.Close()
			if err := m.startUnlocked(); err != nil {
				m.log("Tor: restart failed: %v", err)
			}
		}
	}
}

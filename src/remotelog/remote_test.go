package remotelog

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/config"
)

func TestLokiSinkSendsRedactedJSONWithConfiguredHeaders(t *testing.T) {
	type request struct {
		Method        string
		ContentType   string
		Authorization string
		Tenant        string
		Body          []byte
	}
	received := make(chan request, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		received <- request{Method: r.Method, ContentType: r.Header.Get("Content-Type"), Authorization: r.Header.Get("Authorization"), Tenant: r.Header.Get("X-Scope-OrgID"), Body: body}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	cfg := config.RemoteLogs{Loki: config.RemoteLoki{
		Enabled: true, PushURL: server.URL + "/loki/api/v1/push", TenantID: "tenant-a",
		Auth:      config.RemoteLokiAuth{Type: "bearer", BearerToken: "sink-token"},
		Labels:    config.RemoteLogLabels{Service: "qurvynex", Environment: "test"},
		BatchSize: 1, FlushInterval: "100ms", QueueCapacity: 2,
	}}
	remote, err := New(cfg, t.TempDir(), "qurvynex", []string{"configured-secret"}, nil, nil)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	remote.Forward("access", applog.LevelInfo, "configured-secret /safe\n")
	select {
	case got := <-received:
		if got.Method != http.MethodPost || got.ContentType != "application/json" || got.Authorization != "Bearer sink-token" || got.Tenant != "tenant-a" {
			t.Errorf("Loki request headers or method did not match the configured values (authorization present=%t)", got.Authorization != "")
		}
		if strings.Contains(string(got.Body), "configured-secret") || !strings.Contains(string(got.Body), "[redacted]") {
			t.Error("request body did not redact the configured secret")
		}
		var body struct {
			Streams []struct {
				Stream map[string]string `json:"stream"`
				Values [][2]string       `json:"values"`
			} `json:"streams"`
		}
		if err := json.Unmarshal(got.Body, &body); err != nil {
			t.Fatalf("decode Loki body: %v", err)
		}
		if len(body.Streams) != 1 || body.Streams[0].Stream["service"] != "qurvynex" || body.Streams[0].Stream["environment"] != "test" || body.Streams[0].Stream["level"] != "info" {
			t.Errorf("Loki labels = %+v", body.Streams)
		}
		if len(body.Streams[0].Values) != 1 || len(body.Streams[0].Values[0][0]) < 18 {
			t.Errorf("Loki values = %+v", body.Streams[0].Values)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Loki sink did not deliver event")
	}
	remote.Close()
}

func TestLokiStatusTracksDisabledSendingAndSuccessfulDelivery(t *testing.T) {
	started := make(chan struct{})
	finish := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-finish
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	disabled, err := New(config.RemoteLogs{}, t.TempDir(), "qurvynex", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := disabled.LokiStatus(); got.State != "disabled" || got.Enabled || got.QueueDepth != 0 || got.LastSuccessAt != nil || got.LastFailureCode != nil {
		t.Fatalf("disabled status = %+v", got)
	}
	disabled.Close()

	remote, err := New(config.RemoteLogs{Loki: config.RemoteLoki{Enabled: true, PushURL: server.URL + "/loki/api/v1/push", BatchSize: 1}}, t.TempDir(), "qurvynex", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remote.Close)
	remote.Forward("server", applog.LevelInfo, "status test")
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("Loki sink did not start delivery")
	}
	if got := remote.LokiStatus(); !got.Enabled || got.State != "sending" || got.LastSuccessAt != nil || got.LastFailureCode != nil {
		t.Fatalf("sending status = %+v", got)
	}
	close(finish)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		status := remote.LokiStatus()
		if status.State == "idle" && status.LastSuccessAt != nil {
			if status.LastSuccessAt.Location().String() != "UTC" {
				t.Errorf("last success location = %q, want UTC", status.LastSuccessAt.Location())
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("successful delivery status = %+v", remote.LokiStatus())
}

func TestRemoteLogReloadReplacesSinksAndEnablesDebugOnlyExplicitly(t *testing.T) {
	firstEvents := make(chan struct{}, 2)
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		firstEvents <- struct{}{}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer first.Close()
	secondBodies := make(chan []byte, 2)
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		secondBodies <- body
		w.WriteHeader(http.StatusNoContent)
	}))
	defer second.Close()

	cfg := config.RemoteLogs{Loki: config.RemoteLoki{Enabled: true, PushURL: first.URL + "/loki/api/v1/push", BatchSize: 1, FlushInterval: "100ms"}}
	remote, err := New(cfg, t.TempDir(), "qurvynex", nil, nil, nil)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(remote.Close)
	remote.Forward("server", applog.LevelDebug, "filtered before reload")
	select {
	case <-firstEvents:
		t.Fatal("debug event was delivered without explicit opt-in")
	case <-time.After(150 * time.Millisecond):
	}
	remote.Forward("server", applog.LevelInfo, "before reload")
	select {
	case <-firstEvents:
	case <-time.After(3 * time.Second):
		t.Fatal("configured sink did not receive event")
	}

	cfg.Loki.ForwardDebug = true
	cfg.Loki.PushURL = second.URL + "/loki/api/v1/push"
	if err := remote.Reload(cfg, []string{"new-secret"}); err != nil {
		t.Fatalf("Reload() error = %v", err)
	}
	remote.Forward("server", applog.LevelDebug, "enabled after reload new-secret")
	select {
	case body := <-secondBodies:
		if strings.Contains(string(body), "new-secret") || !strings.Contains(string(body), "[redacted]") {
			t.Fatal("reloaded sink did not redact the current configured secret")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reloaded sink did not receive explicitly enabled debug event")
	}
	select {
	case <-firstEvents:
		t.Fatal("event reached the replaced sink after reload")
	default:
	}
}

func TestDebugForwardingIsPerSink(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	for _, tc := range []struct {
		name string
		flag bool
	}{
		{name: "enabled", flag: true},
		{name: "default disabled", flag: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			remote, err := New(config.RemoteLogs{Loki: config.RemoteLoki{
				Enabled: true, PushURL: server.URL + "/loki/api/v1/push", ForwardDebug: tc.flag,
			}}, t.TempDir(), "qurvynex", nil, nil, nil)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			defer remote.Close()
			if len(remote.sinks) != 1 || remote.sinks[0].forwardDebug() != tc.flag {
				t.Fatalf("sink forwardDebug = %v, want %v", len(remote.sinks) == 1 && remote.sinks[0].forwardDebug(), tc.flag)
			}
		})
	}
}

func TestQueueDropsNewestAndRateLimitsWarning(t *testing.T) {
	dropped := 0
	warnings := make(chan string, 1)
	d := newDelivery("loki", 1, func(string) { dropped++ }, func(value string) { warnings <- value })
	d.enqueue(event{Line: "old"})
	d.enqueue(event{Line: "new"})
	if dropped != 1 {
		t.Fatalf("drop count = %d, want 1", dropped)
	}
	select {
	case warning := <-warnings:
		if warning != "remote log queue full; dropped newest event for loki" {
			t.Fatalf("warning = %q", warning)
		}
	case <-time.After(time.Second):
		t.Fatal("queue drop warning was not emitted")
	}
	if got := <-d.queue; got.Line != "old" {
		t.Fatalf("queued event = %q, want oldest event retained", got.Line)
	}
	d.close()
}

func TestFormatSyslogRFC5424(t *testing.T) {
	line := FormatSyslog(event{At: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Kind: `sec\" ]`, Level: applog.LevelWarn, Line: "warning\x00message\n"}, 1, "host", "qurvynex", 42)
	want := `<12>1 2026-01-02T03:04:05Z host qurvynex 42 LOG [meta kind="sec\\\" \]"] warning message` + "\n"
	if line != want {
		t.Fatalf("FormatSyslog() = %q, want %q", line, want)
	}
}

func TestSyslogTCPUsesOctetCounting(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close syslog listener: %v", err)
		}
	})
	result := make(chan string, 1)
	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		reader := bufio.NewReader(conn)
		prefix, readErr := reader.ReadString(' ')
		if readErr != nil {
			serverErr <- readErr
			return
		}
		length, parseErr := strconv.Atoi(strings.TrimSuffix(prefix, " "))
		if parseErr != nil {
			serverErr <- parseErr
			return
		}
		message := make([]byte, length)
		if _, readErr := io.ReadFull(reader, message); readErr != nil {
			serverErr <- readErr
			return
		}
		result <- string(message)
	}()

	cfg := config.RemoteLogs{Syslog: config.RemoteSyslog{Enabled: true, Address: listener.Addr().String(), Transport: "tcp", AppName: "qurvynex", Facility: "user"}}
	remote, err := New(cfg, t.TempDir(), "qurvynex", nil, nil, nil)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	remote.Forward("error", applog.LevelError, "delivery failed\n")
	select {
	case message := <-result:
		if !strings.HasPrefix(message, "<11>1 ") || !strings.Contains(message, " qurvynex ") || !strings.HasSuffix(message, "delivery failed\n") {
			t.Errorf("syslog message = %q", message)
		}
	case err := <-serverErr:
		t.Fatalf("read syslog frame: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("syslog sink did not deliver event")
	}
	remote.Close()
}

func TestSyslogTLSDefaultsToVerifiedTLS12AndConfinesFiles(t *testing.T) {
	configDir := t.TempDir()
	syslog, err := newSyslog(config.RemoteSyslog{Transport: "tls", Address: "collector.example.test:6514"}, configDir, "qurvynex", nil, nil, nil)
	if err != nil {
		t.Fatalf("newSyslog() error = %v", err)
	}
	if syslog.configTLS.MinVersion != tls.VersionTLS12 || syslog.configTLS.InsecureSkipVerify {
		t.Fatalf("TLS defaults = min %d, insecure %t", syslog.configTLS.MinVersion, syslog.configTLS.InsecureSkipVerify)
	}
	syslog.close()
	select {
	case <-syslog.finished():
	case <-time.After(3 * time.Second):
		t.Fatal("syslog worker did not stop")
	}

	if _, err := resolveTLSFile(configDir, "../outside.pem"); err == nil {
		t.Fatal("resolveTLSFile() accepted a path outside config/ssl")
	}
	if _, err := resolveTLSFile(configDir, "."); err == nil {
		t.Fatal("resolveTLSFile() accepted the ssl directory as a file")
	}
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.MkdirAll(sslDir, 0o750); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(sslDir, "ca.pem")
	if err := os.WriteFile(inside, []byte("certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolved, err := resolveTLSFile(configDir, "ca.pem")
	if err != nil || resolved != inside {
		t.Fatalf("resolveTLSFile() = %q, %v; want %q", resolved, err, inside)
	}
	if err := os.WriteFile(filepath.Join(sslDir, "client.crt"), []byte("certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = newSyslog(config.RemoteSyslog{Enabled: true, Transport: "tls", Address: "collector.example.test:6514", TLS: config.RemoteSyslogTLS{ClientCertFile: "client.crt", ClientKeyFile: "."}}, configDir, "qurvynex", nil, nil, nil)
	if err == nil {
		t.Fatal("newSyslog() accepted a directory as the client private key")
	}
	info, err := os.Stat(sslDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o750 {
		t.Errorf("ssl directory mode = %04o after invalid key path, want 0750", got)
	}
}

func TestSyslogUsesDefaultPortForBareIPv6Host(t *testing.T) {
	syslog, err := newSyslog(config.RemoteSyslog{Transport: "udp", Address: "2001:db8::1"}, t.TempDir(), "qurvynex", nil, nil, nil)
	if err != nil {
		t.Fatalf("newSyslog() error = %v", err)
	}
	if syslog.address != "[2001:db8::1]:514" {
		t.Errorf("syslog address = %q, want [2001:db8::1]:514", syslog.address)
	}
	syslog.close()
	select {
	case <-syslog.finished():
	case <-time.After(3 * time.Second):
		t.Fatal("syslog worker did not stop")
	}
}

func TestConfiguredSecretsIncludesCredentialsAndURLPasswords(t *testing.T) {
	cfg := config.Default("")
	cfg.Server.Token = "operator-token"
	cfg.Server.Metrics.Auth.Tokens.Prometheus = "prometheus-token"
	cfg.Server.Logs.Remote.Loki.Auth.Password = "loki-password"
	cfg.Server.Logs.Remote.Loki.Auth.Username = "loki-user"
	cfg.Server.Database.URL = "libsql://dbuser:dbpassword@db.example.test"
	got := ConfiguredSecrets(cfg)
	for _, want := range []string{"operator-token", "prometheus-token", "loki-password", "loki-user", "dbuser", "dbpassword"} {
		found := false
		for _, value := range got {
			if value == want {
				found = true
				break
			}
		}
		if !found {
			t.Error("ConfiguredSecrets() omitted a configured credential")
		}
	}
}

func TestRedactMasksLongestCredentialBeforeOverlappingValues(t *testing.T) {
	if got := redact("abcdef", []string{"abc", "abcdef"}); got != "[redacted]" {
		t.Fatal("redact() did not replace the complete secret")
	}
}

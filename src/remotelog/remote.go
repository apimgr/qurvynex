package remotelog

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/config"
)

type event struct {
	At    time.Time
	Kind  string
	Level applog.Level
	Line  string
}

type sink interface {
	enqueue(event)
	forwardDebug() bool
	close()
	finished() <-chan struct{}
}

type RemoteLogs struct {
	mu          sync.RWMutex
	sinks       []sink
	loki        *lokiSink
	lokiEnabled bool
	lokiFailure string
	closed      bool
	configDir   string
	service     string
	onDrop      func(string)
	warn        func(string)
}

type delivery struct {
	queue         chan event
	stop          chan struct{}
	done          chan struct{}
	mu            sync.Mutex
	closed        bool
	onDrop        func(string)
	warn          func(string)
	name          string
	lastWarning   time.Time
	warningActive bool
	state         string
	lastSuccessAt *time.Time
	lastFailure   *string
}

func newDelivery(name string, capacity int, onDrop func(string), warn func(string)) *delivery {
	if capacity < 1 {
		capacity = 10000
	}
	return &delivery{queue: make(chan event, capacity), stop: make(chan struct{}), done: make(chan struct{}), onDrop: onDrop, warn: warn, name: name, state: "idle"}
}

type DeliveryStatus struct {
	Enabled         bool       `json:"enabled"`
	State           string     `json:"state"`
	QueueDepth      int        `json:"queue_depth"`
	LastSuccessAt   *time.Time `json:"last_success_at"`
	LastFailureCode *string    `json:"last_failure_code"`
}

func (r *RemoteLogs) LokiStatus() DeliveryStatus {
	if r == nil {
		return DeliveryStatus{State: "disabled"}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if !r.lokiEnabled {
		return DeliveryStatus{State: "disabled"}
	}
	if r.loki == nil {
		code := r.lokiFailure
		if code == "" {
			code = "configuration_invalid"
		}
		return DeliveryStatus{Enabled: true, State: "error", LastFailureCode: &code}
	}
	return r.loki.status()
}

func (d *delivery) status() DeliveryStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	return DeliveryStatus{Enabled: true, State: d.state, QueueDepth: len(d.queue), LastSuccessAt: d.lastSuccessAt, LastFailureCode: d.lastFailure}
}

func (d *delivery) sending() {
	d.mu.Lock()
	d.state = "sending"
	d.mu.Unlock()
}

func (d *delivery) succeeded() {
	d.mu.Lock()
	now := time.Now().UTC()
	d.state = "idle"
	d.lastSuccessAt = &now
	d.lastFailure = nil
	d.mu.Unlock()
}

func (d *delivery) failed(code string) {
	d.mu.Lock()
	d.state = "error"
	d.lastFailure = &code
	d.mu.Unlock()
}

func (d *delivery) enqueue(value event) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	select {
	case d.queue <- value:
		d.mu.Unlock()
	default:
		warn := false
		if d.warn != nil && time.Since(d.lastWarning) >= time.Minute {
			d.lastWarning = time.Now()
			if !d.warningActive {
				d.warningActive = true
				warn = true
			}
		}
		d.mu.Unlock()
		if d.onDrop != nil {
			d.onDrop(d.name)
		}
		if warn {
			go func() {
				defer func() {
					d.mu.Lock()
					d.warningActive = false
					d.mu.Unlock()
				}()
				d.warn("remote log queue full; dropped newest event for " + d.name)
			}()
		}
	}
}

func (d *delivery) close() {
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.stop)
	}
	d.mu.Unlock()
}

func (d *delivery) finished() <-chan struct{} { return d.done }

// New configures enabled sinks. Errors disable the misconfigured sink at
// startup and are returned to the caller for a local warning.
func New(cfg config.RemoteLogs, configDir, service string, secrets []string, onDrop func(string), warn func(string)) (*RemoteLogs, error) {
	remote := &RemoteLogs{configDir: configDir, service: service, onDrop: onDrop, warn: warn, lokiEnabled: cfg.Loki.Enabled}
	var failures []error
	if cfg.Loki.Enabled {
		s, err := newLoki(cfg.Loki, service, secrets, onDrop, warn)
		if err != nil {
			remote.lokiFailure = "configuration_invalid"
			failures = append(failures, fmt.Errorf("loki remote log sink: %w", err))
		} else {
			remote.loki = s
			remote.sinks = append(remote.sinks, s)
		}
	}
	if cfg.Syslog.Enabled {
		s, err := newSyslog(cfg.Syslog, configDir, service, secrets, onDrop, warn)
		if err != nil {
			failures = append(failures, fmt.Errorf("syslog remote log sink: %w", err))
		} else {
			remote.sinks = append(remote.sinks, s)
		}
	}
	return remote, errors.Join(failures...)
}

// Reload replaces the configured sinks after a validated configuration reload.
func (r *RemoteLogs) Reload(cfg config.RemoteLogs, secrets []string) error {
	if r == nil {
		return nil
	}
	replacement, err := New(cfg, r.configDir, r.service, secrets, r.onDrop, r.warn)
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		replacement.Close()
		return nil
	}
	previous := r.sinks
	r.sinks = replacement.sinks
	r.loki = replacement.loki
	r.lokiEnabled = replacement.lokiEnabled
	r.lokiFailure = replacement.lokiFailure
	replacement.sinks = nil
	replacement.loki = nil
	r.mu.Unlock()
	closeSinks(previous, 10*time.Second)
	return err
}

func (r *RemoteLogs) Forward(kind string, level applog.Level, line string) {
	if r == nil {
		return
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return
	}
	if kind != "audit" && kind != "security" && level == applog.LevelError {
		kind = "error"
	}
	value := event{At: time.Now().UTC(), Kind: kind, Level: level, Line: line}
	for _, target := range r.sinks {
		if level == applog.LevelDebug && !target.forwardDebug() {
			continue
		}
		target.enqueue(value)
	}
}

func (r *RemoteLogs) Attach(logger *applog.Logger, kind string) {
	if logger == nil {
		return
	}
	logger.SetRemoteForwarder(func(level applog.Level, line string) { r.Forward(kind, level, line) })
}

func (r *RemoteLogs) AttachAudit(logger *applog.AuditLogger) {
	if logger == nil {
		return
	}
	logger.SetRemoteForwarder(func(entry applog.Entry, line string) {
		level := applog.LevelInfo
		switch entry.Severity {
		case applog.SeverityWarn:
			level = applog.LevelWarn
		case applog.SeverityError, applog.SeverityCritical:
			level = applog.LevelError
		}
		kind := "audit"
		if entry.Category == "security" {
			kind = "security"
		}
		r.Forward(kind, level, line)
	})
}

func (r *RemoteLogs) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	for _, target := range r.sinks {
		target.close()
	}
	r.mu.Unlock()
	closeSinks(r.sinks, 10*time.Second)
}

func closeSinks(sinks []sink, timeout time.Duration) {
	for _, target := range sinks {
		target.close()
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for _, target := range sinks {
		select {
		case <-target.finished():
		case <-timer.C:
			return
		}
	}
}

func redact(line string, secrets []string) string {
	ordered := append([]string(nil), secrets...)
	sort.Slice(ordered, func(i, j int) bool { return len(ordered[i]) > len(ordered[j]) })
	for _, secret := range ordered {
		if secret != "" {
			line = strings.ReplaceAll(line, secret, "[redacted]")
		}
	}
	return line
}

type lokiSink struct {
	*delivery
	debug     bool
	url       string
	tenant    string
	labels    map[string]string
	batchSize int
	interval  time.Duration
	auth      config.RemoteLokiAuth
	secrets   []string
	client    *http.Client
}

func (s *lokiSink) forwardDebug() bool { return s.debug }

type lokiPayload struct {
	Streams []lokiStream `json:"streams"`
}

type lokiStream struct {
	Stream map[string]string `json:"stream"`
	Values [][2]string       `json:"values"`
}

func newLoki(cfg config.RemoteLoki, service string, secrets []string, onDrop func(string), warn func(string)) (*lokiSink, error) {
	parsed, err := url.ParseRequestURI(strings.TrimSpace(cfg.PushURL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || !strings.HasSuffix(parsed.Path, "/loki/api/v1/push") {
		return nil, fmt.Errorf("push_url must be an HTTP(S) URL ending in /loki/api/v1/push without URL credentials")
	}
	authType := strings.ToLower(strings.TrimSpace(cfg.Auth.Type))
	if authType == "" {
		authType = "none"
	}
	if authType != "none" && authType != "bearer" && authType != "basic" {
		return nil, fmt.Errorf("unsupported authorization type")
	}
	if authType == "bearer" && cfg.Auth.BearerToken == "" || authType == "basic" && (cfg.Auth.Username == "" || cfg.Auth.Password == "") {
		return nil, fmt.Errorf("configured authorization credentials are incomplete")
	}
	batchSize := cfg.BatchSize
	if batchSize < 1 || batchSize > 10000 {
		batchSize = 1000
	}
	capacity := cfg.QueueCapacity
	if capacity < 1 || capacity > 1000000 {
		capacity = 10000
	}
	interval := time.Second
	if cfg.FlushInterval != "" {
		parsedInterval, parseErr := time.ParseDuration(cfg.FlushInterval)
		if parseErr != nil || parsedInterval < 100*time.Millisecond || parsedInterval > time.Minute {
			return nil, fmt.Errorf("flush_interval must be between 100ms and 1m")
		}
		interval = parsedInterval
	}
	labels := map[string]string{"service": service, "level": ""}
	if strings.TrimSpace(cfg.Labels.Service) != "" {
		labels["service"] = cfg.Labels.Service
	}
	if cfg.Labels.Environment != "" {
		labels["environment"] = cfg.Labels.Environment
	}
	s := &lokiSink{delivery: newDelivery("loki", capacity, onDrop, warn), debug: cfg.ForwardDebug, url: parsed.String(), tenant: cfg.TenantID, labels: labels, batchSize: batchSize, interval: interval, auth: cfg.Auth, secrets: secrets, client: &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	go s.run()
	return s, nil
}

func (s *lokiSink) run() {
	defer close(s.done)
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	batch := make([]event, 0, s.batchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		s.sending()
		if err := s.send(batch); err != nil {
			s.failed("delivery_failed")
			s.report("remote Loki delivery failed after retries")
			if s.onDrop != nil {
				for range batch {
					s.onDrop("loki")
				}
			}
		} else {
			s.succeeded()
		}
		batch = batch[:0]
	}
	for {
		select {
		case value := <-s.queue:
			batch = append(batch, value)
			if len(batch) >= s.batchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-s.stop:
			drain := time.NewTimer(8 * time.Second)
			defer drain.Stop()
			for {
				select {
				case value := <-s.queue:
					batch = append(batch, value)
					if len(batch) >= s.batchSize {
						flush()
					}
				case <-drain.C:
					flush()
					return
				default:
					flush()
					return
				}
			}
		}
	}
}

func (d *delivery) report(message string) {
	d.mu.Lock()
	warn := d.warn != nil && time.Since(d.lastWarning) >= time.Minute
	if warn {
		d.lastWarning = time.Now()
	}
	callback := d.warn
	d.mu.Unlock()
	if warn {
		callback(message)
	}
}

func (s *lokiSink) send(events []event) error {
	streams := make(map[string]*lokiStream)
	for _, value := range events {
		labels := make(map[string]string, len(s.labels))
		for key, label := range s.labels {
			if key != "level" {
				labels[key] = label
			}
		}
		labels["level"] = strings.ToLower(value.Level.String())
		encoded, _ := json.Marshal(labels)
		key := string(encoded)
		stream := streams[key]
		if stream == nil {
			stream = &lokiStream{Stream: labels, Values: make([][2]string, 0, len(events))}
			streams[key] = stream
		}
		stream.Values = append(stream.Values, [2]string{strconv.FormatInt(value.At.UnixNano(), 10), redact(value.Line, s.secrets)})
	}
	payload := lokiPayload{Streams: make([]lokiStream, 0, len(streams))}
	for _, stream := range streams {
		payload.Streams = append(payload.Streams, *stream)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		request, requestErr := http.NewRequest(http.MethodPost, s.url, strings.NewReader(string(body)))
		if requestErr != nil {
			return requestErr
		}
		request.Header.Set("Content-Type", "application/json")
		if s.tenant != "" {
			request.Header.Set("X-Scope-OrgID", s.tenant)
		}
		switch strings.ToLower(s.auth.Type) {
		case "bearer":
			request.Header.Set("Authorization", "Bearer "+s.auth.BearerToken)
		case "basic":
			request.SetBasicAuth(s.auth.Username, s.auth.Password)
		}
		response, requestErr := s.client.Do(request)
		if requestErr == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
			_ = response.Body.Close()
			if response.StatusCode >= 200 && response.StatusCode < 300 {
				return nil
			}
			lastErr = fmt.Errorf("HTTP status %d", response.StatusCode)
			if response.StatusCode < 500 && response.StatusCode != http.StatusTooManyRequests {
				return lastErr
			}
		} else {
			lastErr = requestErr
		}
		if attempt < 4 {
			time.Sleep(time.Duration(1<<attempt) * 100 * time.Millisecond)
		}
	}
	return lastErr
}

type syslogSink struct {
	*delivery
	debug     bool
	address   string
	transport string
	app       string
	facility  int
	configTLS *tls.Config
	host      string
	secrets   []string
}

func (s *syslogSink) forwardDebug() bool { return s.debug }

func newSyslog(cfg config.RemoteSyslog, configDir, service string, secrets []string, onDrop func(string), warn func(string)) (*syslogSink, error) {
	transport := strings.ToLower(strings.TrimSpace(cfg.Transport))
	if transport == "" {
		transport = "udp"
	}
	port := "514"
	if transport == "tls" {
		port = "6514"
	}
	if transport != "udp" && transport != "tcp" && transport != "tls" {
		return nil, fmt.Errorf("transport must be udp, tcp or tls")
	}
	address := strings.TrimSpace(cfg.Address)
	if host, portValue, err := net.SplitHostPort(address); err == nil {
		port, parseErr := strconv.Atoi(portValue)
		if !config.IsValidSyslogHost(host) || parseErr != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("address must contain a valid host and port")
		}
	} else if net.ParseIP(strings.SplitN(address, "%", 2)[0]) != nil {
		address = net.JoinHostPort(address, port)
	} else {
		if strings.Contains(address, ":") || !config.IsValidSyslogHost(address) {
			return nil, fmt.Errorf("address must be host:port")
		}
		address = net.JoinHostPort(address, port)
	}
	facility, ok := syslogFacilities[strings.ToLower(strings.TrimSpace(cfg.Facility))]
	if !ok {
		facility = 1
	}
	app := cleanHeader(cfg.AppName, 48)
	if app == "" {
		app = cleanHeader(service, 48)
	}
	if app == "" {
		return nil, fmt.Errorf("app_name is empty")
	}
	host, _ := os.Hostname()
	host = cleanHeader(host, 255)
	if host == "" {
		host = "-"
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if transport == "tls" && (cfg.TLS.VerifyPeer == nil || *cfg.TLS.VerifyPeer) {
		tlsConfig.ServerName, _, _ = net.SplitHostPort(address)
	} else if transport == "tls" {
		// AI.md permits disabling verification only through explicit configuration.
		tlsConfig.InsecureSkipVerify = true
	}
	if transport == "tls" && cfg.TLS.CAFile != "" {
		ca, err := resolveTLSFile(configDir, cfg.TLS.CAFile)
		if err != nil {
			return nil, err
		}
		data, err := os.ReadFile(ca)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("CA file contains no certificates")
		}
		tlsConfig.RootCAs = pool
	}
	if transport == "tls" && (cfg.TLS.ClientCertFile != "" || cfg.TLS.ClientKeyFile != "") {
		if cfg.TLS.ClientCertFile == "" || cfg.TLS.ClientKeyFile == "" {
			return nil, fmt.Errorf("client certificate and key must both be configured")
		}
		certPath, err := resolveTLSFile(configDir, cfg.TLS.ClientCertFile)
		if err != nil {
			return nil, err
		}
		keyPath, err := resolveTLSFile(configDir, cfg.TLS.ClientKeyFile)
		if err != nil {
			return nil, err
		}
		keyInfo, err := os.Stat(keyPath)
		if err != nil || !keyInfo.Mode().IsRegular() {
			return nil, fmt.Errorf("client private key must be a regular file under config/ssl")
		}
		if err := os.Chmod(keyPath, 0o600); err != nil {
			return nil, fmt.Errorf("secure client private key: %w", err)
		}
		certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("load client certificate: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
	}
	capacity := 10000
	s := &syslogSink{delivery: newDelivery("syslog", capacity, onDrop, warn), debug: cfg.ForwardDebug, address: address, transport: transport, app: app, facility: facility, configTLS: tlsConfig, host: host, secrets: secrets}
	go s.run()
	return s, nil
}

func resolveTLSFile(configDir, name string) (string, error) {
	if filepath.IsAbs(name) {
		return "", fmt.Errorf("TLS file paths must be relative to config/ssl")
	}
	clean := filepath.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("TLS file paths must name a file under config/ssl")
	}
	root := filepath.Join(configDir, "ssl")
	path := filepath.Join(root, clean)
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("TLS file path escapes config/ssl")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve TLS file: %w", err)
	}
	resolvedRel, err := filepath.Rel(root, resolved)
	if err != nil || resolvedRel == ".." || strings.HasPrefix(resolvedRel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("TLS symlink escapes config/ssl")
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("TLS path must resolve to a regular file under config/ssl")
	}
	return resolved, nil
}

func (s *syslogSink) run() {
	defer close(s.done)
	for {
		select {
		case value := <-s.queue:
			if err := s.send(value); err != nil {
				s.report("remote syslog delivery failed after retries")
				if s.onDrop != nil {
					s.onDrop("syslog")
				}
			}
		case <-s.stop:
			drain := time.NewTimer(8 * time.Second)
			defer drain.Stop()
			for {
				select {
				case value := <-s.queue:
					if err := s.send(value); err != nil {
						s.report("remote syslog delivery failed during shutdown")
						if s.onDrop != nil {
							s.onDrop("syslog")
						}
					}
				case <-drain.C:
					return
				default:
					return
				}
			}
		}
	}
}

func (s *syslogSink) send(value event) error {
	line := FormatSyslog(value, s.facility, s.host, s.app, os.Getpid())
	line = redact(line, s.secrets)
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		dialer := &net.Dialer{Timeout: time.Second}
		var conn net.Conn
		var err error
		if s.transport == "tls" {
			conn, err = tls.DialWithDialer(dialer, "tcp", s.address, s.configTLS.Clone())
		} else {
			conn, err = dialer.Dial(s.transport, s.address)
		}
		if err == nil {
			message := []byte(line)
			if s.transport != "udp" {
				message = []byte(strconv.Itoa(len(message)) + " " + line)
			}
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			err = writeAll(conn, message)
			_ = conn.Close()
		}
		if err == nil {
			return nil
		}
		lastErr = err
		if attempt < 4 {
			time.Sleep(time.Duration(1<<attempt) * 100 * time.Millisecond)
		}
	}
	return lastErr
}

func writeAll(writer io.Writer, message []byte) error {
	for len(message) > 0 {
		written, err := writer.Write(message)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		message = message[written:]
	}
	return nil
}

func FormatSyslog(value event, facility int, hostname, app string, pid int) string {
	severity := 6
	switch value.Level {
	case applog.LevelError:
		severity = 3
	case applog.LevelWarn:
		severity = 4
	case applog.LevelDebug:
		severity = 7
	}
	pri := facility*8 + severity
	message := strings.TrimRight(value.Line, "\r\n")
	message = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, message)
	if hostname == "" {
		hostname = "-"
	}
	if app == "" {
		app = "qurvynex"
	}
	structured := "[meta kind=\"" + escapeSD(value.Kind) + "\"]"
	return fmt.Sprintf("<%d>1 %s %s %s %d LOG %s %s\n", pri, value.At.UTC().Format(time.RFC3339Nano), cleanHeader(hostname, 255), cleanHeader(app, 48), pid, structured, message)
}

func escapeSD(value string) string {
	replacer := strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "]", "\\]")
	return replacer.Replace(value)
}

func cleanHeader(value string, limit int) string {
	value = strings.TrimSpace(value)
	var clean strings.Builder
	for _, character := range value {
		if character <= 0x20 || character > 0x7e {
			character = '_'
		}
		if clean.Len() >= limit {
			break
		}
		clean.WriteByte(byte(character))
	}
	return clean.String()
}

var syslogFacilities = map[string]int{
	"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5,
	"lpr": 6, "news": 7, "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11,
	"local0": 16, "local1": 17, "local2": 18, "local3": 19, "local4": 20,
	"local5": 21, "local6": 22, "local7": 23,
}

// ConfiguredSecrets extracts credential values from the loaded configuration
// for outbound log redaction without exposing them through this API.
func ConfiguredSecrets(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	var values []string
	collectSecrets(reflect.ValueOf(cfg), "", &values)
	sort.Strings(values)
	return values
}

func collectSecrets(value reflect.Value, parent string, values *[]string) {
	if !value.IsValid() {
		return
	}
	for value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface {
		if value.IsNil() {
			return
		}
		value = value.Elem()
	}
	switch value.Kind() {
	case reflect.Struct:
		typeOf := value.Type()
		for i := 0; i < value.NumField(); i++ {
			field := typeOf.Field(i)
			if !field.IsExported() {
				continue
			}
			name := strings.Split(field.Tag.Get("yaml"), ",")[0]
			if name == "" || name == "-" {
				name = field.Name
			}
			fieldPath := name
			if parent != "" {
				fieldPath = parent + "." + name
			}
			collectSecrets(value.Field(i), fieldPath, values)
		}
	case reflect.Map:
		secretMap := strings.Contains(strings.ToLower(parent), "credential") || strings.Contains(strings.ToLower(parent), "webhook")
		iter := value.MapRange()
		for iter.Next() {
			if secretMap {
				appendSecretLeaves(iter.Value(), values)
			} else {
				collectSecrets(iter.Value(), parent+"."+fmt.Sprint(iter.Key()), values)
			}
		}
	case reflect.String:
		key := strings.ToLower(parent)
		if strings.Contains(key, "token") || strings.Contains(key, "password") || strings.Contains(key, "secret") || strings.Contains(key, "credential") || strings.Contains(key, "username") || strings.Contains(key, "api_key") || strings.HasSuffix(key, "bind_password") || strings.Contains(key, ".tokens.") {
			appendSecret(value.String(), values)
		}
		if strings.HasSuffix(key, "url") {
			if parsed, err := url.Parse(value.String()); err == nil {
				if parsed.User != nil {
					if username := parsed.User.Username(); username != "" {
						appendSecret(username, values)
					}
					if password, ok := parsed.User.Password(); ok {
						appendSecret(password, values)
					}
				}
				for name, entries := range parsed.Query() {
					lower := strings.ToLower(name)
					if strings.Contains(lower, "token") || strings.Contains(lower, "password") || strings.Contains(lower, "secret") || strings.Contains(lower, "key") || strings.Contains(lower, "credential") {
						for _, entry := range entries {
							appendSecret(entry, values)
						}
					}
				}
			}
		}
	}
}

func appendSecretLeaves(value reflect.Value, values *[]string) {
	for value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface {
		if value.IsNil() {
			return
		}
		value = value.Elem()
	}
	switch value.Kind() {
	case reflect.String:
		appendSecret(value.String(), values)
	case reflect.Map:
		iter := value.MapRange()
		for iter.Next() {
			appendSecretLeaves(iter.Value(), values)
		}
	case reflect.Struct:
		for i := 0; i < value.NumField(); i++ {
			if value.Type().Field(i).IsExported() {
				appendSecretLeaves(value.Field(i), values)
			}
		}
	}
}

func appendSecret(value string, values *[]string) {
	if value == "" {
		return
	}
	for _, existing := range *values {
		if existing == value {
			return
		}
	}
	*values = append(*values, value)
}

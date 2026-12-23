// --status command handling. The local health endpoint is the source of truth
// for service health; process and Windows service state are supplemental.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/qurvynex/src/common/color"
	"github.com/apimgr/qurvynex/src/common/pidfile"
	"github.com/apimgr/qurvynex/src/common/version"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
	"github.com/apimgr/qurvynex/src/i2p"
	"github.com/apimgr/qurvynex/src/paths"
	"github.com/apimgr/qurvynex/src/svcmgr"
	"github.com/apimgr/qurvynex/src/tor"
)

// runStatus checks the PID file and prints/returns the server's running
// state, plus any pending update the last check recorded. Exit 0 when
// healthy (running), 1 when not.
func runStatus(binaryName string, p paths.Paths) int {
	return runStatusWithOptions(binaryName, p, "", "")
}

func runStatusWithOptions(binaryName string, p paths.Paths, addressOverride, portOverride string) int {
	if cfg, err := config.Load(p.ConfigFile, filepath.Join(p.DB, "server.db")); err == nil {
		color.SetEmojiOverride(cfg.Output.Emoji)
		if preference, parseErr := color.ParseFlag(cfg.Output.Color); parseErr == nil {
			color.SetColorOverride(preference)
		}
	} else {
		color.SetEmojiOverride(nil)
		color.SetColorOverride(nil)
	}
	if pidfile.IsContainer() {
		endpoint, endpointErr := statusHealthEndpoint(p, addressOverride, portOverride)
		if endpointErr != nil {
			return runContainerStatusError(binaryName, p, endpointErr)
		}
		return runContainerStatusAt(binaryName, p, endpoint)
	}
	if runtime.GOOS == "windows" {
		return runWindowsStatus(binaryName, p, addressOverride, portOverride)
	}

	running, pid, _ := pidfile.CheckPIDFile(p.PIDFile)
	endpoint, endpointErr := statusHealthEndpoint(p, addressOverride, portOverride)
	if endpointErr != nil {
		return runContainerStatusError(binaryName, p, endpointErr)
	}
	health, healthErr := queryHealth(context.Background(), endpoint)
	health.Port = statusEndpointPort(endpoint)
	status := health.Status

	okIcon, failIcon := "", ""
	if color.EmojiEnabled() {
		okIcon, failIcon = "✅ ", "❌ "
	}

	if running {
		if code := writeCommandOutput(fmt.Sprintln(okIcon + cliTF("cli.running_pid", map[string]string{
			"project_name": binaryName,
			"pid":          strconv.Itoa(pid),
		}))); code != ExitOK {
			return code
		}
	} else if healthErr != nil {
		if code := writeCommandOutput(fmt.Sprintln(failIcon + cliTF("cli.not_running", map[string]string{
			"project_name": binaryName,
		}))); code != ExitOK {
			return code
		}
	}

	if code := printHealthStatus(binaryName, health, healthErr); code != ExitOK {
		return code
	}
	if code := printOverlayStatus(p, health); code != ExitOK {
		return code
	}
	if code := printPendingUpdate(p); code != ExitOK {
		return code
	}
	if healthErr != nil || (status != "healthy" && status != "restart_required") {
		return 1
	}
	return 0
}

func runContainerStatusAt(binaryName string, p paths.Paths, endpoint string) int {
	health, err := queryHealth(context.Background(), endpoint)
	health.Port = statusEndpointPort(endpoint)
	if code := printHealthStatus(binaryName, health, err); code != ExitOK {
		return code
	}
	if code := printOverlayStatus(p, health); code != ExitOK {
		return code
	}
	if code := printPendingUpdate(p); code != ExitOK {
		return code
	}
	if err != nil || (health.Status != "healthy" && health.Status != "restart_required") {
		return 1
	}
	return 0
}

func runContainerStatusError(binaryName string, p paths.Paths, err error) int {
	if code := writeCommandOutput(fmt.Sprintln(cliTF("health.status_value", map[string]string{"value": statusLabel("unhealthy")}))); code != ExitOK {
		return code
	}
	fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
	if code := printOverlayStatus(p, localHealthReport{}); code != ExitOK {
		return code
	}
	if code := printPendingUpdate(p); code != ExitOK {
		return code
	}
	return 1
}

func printHealthStatus(binaryName string, health localHealthReport, err error) int {
	status := health.Status
	if status == "" {
		status = "unhealthy"
	}
	label := statusLabel(status)
	if err == nil {
		if code := writeCommandOutput(fmt.Sprintln(cliT("cli.server_status_running"))); code != ExitOK {
			return code
		}
	} else {
		if code := writeCommandOutput(fmt.Sprintln(cliT("cli.server_status_unavailable"))); code != ExitOK {
			return code
		}
	}
	if health.Port != "" {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.status_port", map[string]string{"port": health.Port}))); code != ExitOK {
			return code
		}
	}
	if health.Mode != "" {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.status_mode", map[string]string{"mode": health.Mode}))); code != ExitOK {
			return code
		}
	}
	if health.Uptime != "" {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.status_uptime", map[string]string{"uptime": health.Uptime}))); code != ExitOK {
			return code
		}
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("health.status_value", map[string]string{"value": label}))); code != ExitOK {
		return code
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
	} else if status != "healthy" && status != "restart_required" {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": label}))
	}
	return 0
}

func statusLabel(status string) string {
	key := "health." + status
	if status == "maintenance" {
		key = "status_values.maintenance"
	}
	label := cliT(key)
	if label != key {
		return label
	}
	return strings.ToUpper(strings.ReplaceAll(status, "_", " "))
}

func queryHealthStatus(ctx context.Context, endpoint string) (string, error) {
	health, err := queryHealth(ctx, endpoint)
	return health.Status, err
}

type localHealthReport struct {
	Status   string `json:"status"`
	Mode     string `json:"mode"`
	Uptime   string `json:"uptime"`
	Port     string `json:"-"`
	Features struct {
		Tor struct {
			State string `json:"state"`
		} `json:"tor"`
		I2P struct {
			State    string `json:"state"`
			Provider string `json:"provider"`
		} `json:"i2p"`
	} `json:"features"`
}

func queryHealth(ctx context.Context, endpoint string) (localHealthReport, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return localHealthReport{}, err
	}
	request.Header.Set("Accept", "application/json")
	transport := &http.Transport{Proxy: nil}
	client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
	if strings.EqualFold(request.URL.Scheme, "https") {
		if !isLocalAddress(request.URL.Hostname()) {
			return localHealthReport{}, fmt.Errorf("health query target is not a local address")
		}
		// This probe is limited to a local interface and sends no credentials.
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // #nosec G402
	}
	defer transport.CloseIdleConnections()
	response, err := client.Do(request)
	if err != nil {
		return localHealthReport{}, fmt.Errorf("health query failed: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	var result localHealthReport
	if err := json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&result); err != nil {
		return localHealthReport{}, fmt.Errorf("health response is invalid: %w", err)
	}
	result.Status = strings.ToLower(strings.TrimSpace(result.Status))
	if result.Status != "healthy" && result.Status != "degraded" && result.Status != "unhealthy" && result.Status != "restart_required" && result.Status != "maintenance" && result.Status != "shutting_down" {
		return localHealthReport{}, fmt.Errorf("health response has invalid status %q", result.Status)
	}
	wantCode := http.StatusOK
	if result.Status == "unhealthy" || result.Status == "maintenance" || result.Status == "shutting_down" {
		wantCode = http.StatusServiceUnavailable
	}
	if response.StatusCode != wantCode {
		return result, fmt.Errorf("health query returned HTTP %d", response.StatusCode)
	}
	return result, nil
}

func statusHealthEndpoint(p paths.Paths, addressOverride, portOverride string) (string, error) {
	address, port, err := config.PeekServerSettings(p.ConfigFile)
	if err != nil {
		return "", fmt.Errorf("read listener settings: %w", err)
	}
	if value := strings.TrimSpace(addressOverride); value != "" {
		address = value
	} else if value := strings.TrimSpace(os.Getenv("LISTEN")); value != "" {
		address = value
	}
	if value := strings.TrimSpace(portOverride); value != "" {
		port = value
	} else if value := strings.TrimSpace(os.Getenv("PORT")); value != "" {
		port = value
	}
	if address == "" {
		address = "[::]"
	}
	if port == "" {
		if pidfile.IsContainer() {
			port = "80"
		} else {
			return "", fmt.Errorf("server listener port is not configured")
		}
	}
	dualPort := strings.Contains(port, ",")
	port = strings.TrimSpace(strings.Split(port, ",")[0])
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return "", fmt.Errorf("server listener port is invalid")
	}
	host := strings.Trim(address, "[]")
	switch host {
	case "", "::", "0.0.0.0", "localhost":
		host = "127.0.0.1"
	default:
		ip := net.ParseIP(host)
		if ip == nil || !isLocalIP(ip) {
			return "", fmt.Errorf("server listener address is not a local IP address")
		}
		if ip.IsUnspecified() {
			host = "127.0.0.1"
		} else {
			host = ip.String()
		}
	}
	scheme := "http"
	if portNumber == 443 || (!dualPort && config.PeekServerTLSEnabled(p.ConfigFile)) {
		scheme = "https"
	}
	path := "/server/healthz"
	if baseURL := strings.Trim(config.PeekServerBaseURL(p.ConfigFile), "/"); baseURL != "" {
		path = "/" + baseURL + path
	}
	return (&url.URL{Scheme: scheme, Host: net.JoinHostPort(host, strconv.Itoa(portNumber)), Path: path}).String(), nil
}

func statusEndpointPort(endpoint string) string {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return ""
	}
	_, port, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		return ""
	}
	return port
}

func isLocalAddress(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && (ip.IsLoopback() || isLocalIP(ip))
}

func isLocalIP(ip net.IP) bool {
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, address := range interfaces {
		interfaceIP, _, err := net.ParseCIDR(address.String())
		if err == nil && interfaceIP.Equal(ip) {
			return true
		}
	}
	return false
}

func runWindowsStatus(binaryName string, p paths.Paths, addressOverride, portOverride string) int {
	manager, err := svcmgr.New(serviceParams(p))
	serviceState := "unknown"
	if err == nil {
		serviceState = manager.Status().State
	}
	stateKey := "cli.service." + serviceState
	if serviceState == "unknown" {
		stateKey = "cli.service.unknown_state"
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.service.state_line", map[string]string{"value": cliT(stateKey)}))); code != ExitOK {
		return code
	}
	endpoint, endpointErr := statusHealthEndpoint(p, addressOverride, portOverride)
	if endpointErr != nil {
		return runContainerStatusError(binaryName, p, endpointErr)
	}
	health, healthErr := queryHealth(context.Background(), endpoint)
	health.Port = statusEndpointPort(endpoint)
	if code := printHealthStatus(binaryName, health, healthErr); code != ExitOK {
		return code
	}
	if code := printOverlayStatus(p, health); code != ExitOK {
		return code
	}
	if code := printPendingUpdate(p); code != ExitOK {
		return code
	}
	if healthErr != nil || (health.Status != "healthy" && health.Status != "restart_required") {
		return 1
	}
	return 0
}

// printOverlayStatus prints the AI.md PART 31 "CLI" status block for both
// overlay networks. --status runs in its own short-lived process, so it
// cannot ask the live managers anything — it reads the addresses the
// providers persisted under {data_dir}, which exist only once a provider
// actually published an address.
func printOverlayStatus(p paths.Paths, health localHealthReport) int {
	torState := health.Features.Tor.State
	if torState == "" {
		torState = "no_provider"
	}
	switch torState {
	case "running":
		if code := writeCommandOutput(fmt.Sprintln(cliT("cli.tor.status_connected"))); code != ExitOK {
			return code
		}
		if onion := tor.ReadOnionAddress(p.Data); onion != "" {
			if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.tor.address", map[string]string{"address": onion}))); code != ExitOK {
				return code
			}
		}
	case "starting", "building":
		if code := writeCommandOutput(fmt.Sprintln(cliT("cli.tor.status_starting"))); code != ExitOK {
			return code
		}
	case "error":
		if code := writeCommandOutput(fmt.Sprintln(cliT("cli.tor.status_error"))); code != ExitOK {
			return code
		}
	default:
		if code := writeCommandOutput(fmt.Sprintln(cliT("cli.tor.status_no_binary"))); code != ExitOK {
			return code
		}
	}

	i2pState := health.Features.I2P.State
	if i2pState == "" {
		i2pState = "disabled"
	}
	if i2pState == "running" {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.i2p.status_running", map[string]string{"provider": health.Features.I2P.Provider}))); code != ExitOK {
			return code
		}
		if address := i2p.ReadEepsiteAddress(p.Data); address != "" {
			if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.i2p.address", map[string]string{"address": address}))); code != ExitOK {
				return code
			}
		}
		return 0
	}
	key := "cli.i2p.status_" + i2pState
	if i2pState == "building" {
		key = "cli.i2p.status_building"
	}
	if code := writeCommandOutput(fmt.Sprintln(cliT(key))); code != ExitOK {
		return code
	}
	return 0
}

// printPendingUpdate surfaces the "update available" notice in --status
// output, per AI.md PART 22 "Surfacing rules". It reads only the cached
// state written by `--update check` and the update_check task — a status
// check never makes a network call — and stays silent when nothing is
// pending, since update status is operator-only information.
func printPendingUpdate(p paths.Paths) int {
	cfg, err := loadUpdateConfig(p)
	if err != nil {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.update.check_unknown", map[string]string{"checked": cliT("stats.never")}))); code != ExitOK {
			return code
		}
		return 0
	}
	store, err := db.OpenAt(cfg.Server.Database.ConnectionURL(), p.DB, db.DefaultPool(), nil, cfg.Server.Database.Token)
	if err != nil {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.update.check_unknown", map[string]string{"checked": cliT("stats.never")}))); code != ExitOK {
			return code
		}
		return 0
	}
	state, readErr := db.GetUpdateCheckState(context.Background(), store)
	task, taskErr := db.GetSchedulerTask(context.Background(), store, "update_check")
	closeErr := store.Close()
	if errors.Is(readErr, db.ErrNotFound) {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.update.check_unknown", map[string]string{"checked": cliT("stats.never")}))); code != ExitOK {
			return code
		}
		if taskErr == nil && task != nil && task.FailCount > 0 && task.LastStatus != "success" {
			if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.update.check_task_failed", map[string]string{"status": task.LastStatus}))); code != ExitOK {
				return code
			}
		}
		return 0
	}
	if readErr != nil || closeErr != nil {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.update.check_unknown", map[string]string{"checked": cliT("cli.never")}))); code != ExitOK {
			return code
		}
		return 0
	}
	if state == nil {
		return 0
	}
	checkedAge := time.Since(state.CheckedAt)
	if checkedAge < 0 || checkedAge > 48*time.Hour || state.CurrentVersion != version.String() {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.update.check_unknown", map[string]string{"checked": state.CheckedAt.Format(time.RFC3339)}))); code != ExitOK {
			return code
		}
	} else if !state.Available || state.LatestVersion == state.CurrentVersion {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.update.check_current", map[string]string{"version": state.CurrentVersion, "branch": state.Channel}))); code != ExitOK {
			return code
		}
		if code := writeCommandOutput(fmt.Sprintln(cliT("cli.update.none"))); code != ExitOK {
			return code
		}
	} else {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.update_available", map[string]string{
			"current": version.String(),
			"latest":  state.LatestVersion,
			"channel": state.Channel,
			"checked": state.CheckedAt.Format("2006-01-02T15:04:05Z"),
		}))); code != ExitOK {
			return code
		}
	}
	if taskErr == nil && task != nil && task.FailCount > 0 && task.LastStatus != "success" {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.update.check_task_failed", map[string]string{"status": task.LastStatus}))); code != ExitOK {
			return code
		}
	}
	return 0
}

// The `tor` subcommand: AI.md PART 31.1 "Tor CLI Commands" — status,
// validate, restart, regenerate, vanity start/stop/apply and import-keys.
// Changes are sent to the server-owned Tor manager through loopback control.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/qurvynex/src/common/pidfile"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/paths"
	"github.com/apimgr/qurvynex/src/tor"
)

// runTor dispatches `tor [COMMAND] [ARGS...]` and returns the process exit
// code: 0 on success, 1 on failure, 2 on a usage error.
func runTor(binaryName string, p paths.Paths, args []string) int {
	assumeYes := false
	filtered := args[:0]
	for _, arg := range args {
		if arg == "--yes" {
			assumeYes = true
		} else {
			filtered = append(filtered, arg)
		}
	}
	args = filtered
	command := ""
	rest := args
	if len(args) > 0 {
		command = args[0]
		rest = args[1:]
	}
	if command != "" && command != "help" && command != "--help" && command != "-h" {
		if err := authorizeMaintenance(binaryName, torOperatorToken(p)); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
	}

	switch command {
	case "", "help", "--help", "-h":
		fmt.Println(cliTF("cli.tor.help", map[string]string{"binary_name": binaryName}))
		return 0
	case "status":
		return runTorStatus(p)
	case "validate":
		return runTorValidate(p)
	case "restart":
		return runTorRestart(binaryName, p)
	case "regenerate":
		return runTorRegenerate(binaryName, p, assumeYes)
	case "vanity":
		return runTorVanity(binaryName, p, rest, assumeYes)
	case "import-keys":
		if len(rest) == 0 {
			fmt.Fprintln(os.Stderr, cliTF("cli.tor.import_path_required", map[string]string{"binary_name": binaryName}))
			return 2
		}
		return runTorImportKeys(binaryName, p, rest[0], assumeYes)
	default:
		fmt.Fprintln(os.Stderr, cliTF("cli.tor.unknown_command", map[string]string{"binary_name": binaryName, "command": command}))
		return 2
	}
}

func torOperatorToken(p paths.Paths) string {
	cfg, err := config.Load(p.ConfigFile, filepath.Join(p.DB, "server.db"))
	if err != nil {
		return ""
	}
	return cfg.Server.Token
}

// torDirs builds the src/tor directory set from the resolved paths.
func torDirs(p paths.Paths) tor.Dirs {
	return tor.Dirs{Config: p.Config, Data: p.Data, Log: p.Logs}
}

// torCLIConfig loads server.yml and returns the Tor section. A missing or
// unreadable config falls back to the defaults so `tor status` still works
// before first run.
func torCLIConfig(p paths.Paths) config.Tor {
	cfg, err := config.Load(p.ConfigFile, filepath.Join(p.DB, "server.db"))
	if err != nil {
		return config.DefaultTor()
	}
	return cfg.Server.Tor
}

// serverRunning reports whether the server process holds the PID file.
func serverRunning(p paths.Paths) bool {
	running, _, err := pidfile.CheckPIDFile(p.PIDFile)
	return err == nil && running
}

// requireStopped enforces the stopped-server gate for the commands that
// rewrite the hidden service identity on disk.
func requireStopped(binaryName string, p paths.Paths, action string) bool {
	if !serverRunning(p) {
		return true
	}
	fmt.Fprintln(os.Stderr, cliTF("cli.tor.cannot_while_running", map[string]string{"binary_name": binaryName, "action": action}))
	fmt.Fprintln(os.Stderr, cliTF("cli.tor.stop_first", map[string]string{"binary_name": binaryName}))
	return false
}

// confirmOverlay asks a destructive-action question and reports whether the
// operator explicitly agreed. Anything other than yes cancels.
func confirmOverlay(prompt string) bool {
	answer, err := promptLine(prompt)
	if err != nil {
		return false
	}
	return isAffirmative(answer)
}

// runTorStatus prints the hidden service state from on-disk data, which is
// what an out-of-process command can observe without an IPC channel.
func runTorStatus(p paths.Paths) int {
	if serverRunning(p) {
		var data map[string]any
		if torControlRequest(p, http.MethodGet, "status", nil, &data) == nil {
			fmt.Println(cliT("cli.tor.status_connected"))
			if address, ok := data["onion_address"].(string); ok && address != "" {
				fmt.Println(cliTF("cli.tor.address", map[string]string{"address": address}))
			}
			if vanity, ok := data["vanity"].(map[string]any); ok {
				if state, _ := vanity["state"].(string); state != "" && state != "idle" {
					fmt.Println(cliTF("cli.tor.vanity_search", map[string]string{"state": state}))
				}
			}
			return 0
		}
	}
	cfg := torCLIConfig(p).Normalized()
	address := tor.ReadOnionAddress(p.Data)
	running := serverRunning(p)

	binary, binErr := tor.ResolveBinary(cfg)
	switch {
	case binErr != nil:
		fmt.Println(cliT("cli.tor.status_no_binary"))
	case address == "" && running:
		fmt.Println(cliT("cli.tor.status_starting"))
	case address == "":
		fmt.Println(cliT("cli.tor.status_not_started"))
	case running:
		fmt.Println(cliT("cli.tor.status_connected"))
	default:
		fmt.Println(cliT("cli.tor.status_stopped"))
	}
	if address != "" {
		fmt.Println(cliTF("cli.tor.address", map[string]string{"address": address}))
		fmt.Println(cliTF("cli.tor.virtual_port", map[string]string{"port": strconv.Itoa(cfg.VirtualPort)}))
	}
	if binErr == nil {
		fmt.Println(cliTF("cli.tor.binary", map[string]string{"binary": binary}))
	}
	fmt.Println(cliTF("cli.tor.torrc", map[string]string{"path": torDirs(p).TorrcPath()}))
	fmt.Println(cliTF("cli.tor.hidden_service_dir", map[string]string{"path": torDirs(p).SitePath()}))
	if staged := tor.ListVanity(p.Data); len(staged) > 0 {
		fmt.Println(cliTF("cli.tor.staged_addresses", map[string]string{"addresses": strings.Join(staged, ", ")}))
	}
	return 0
}

// runTorValidate checks the configuration the server would start Tor with:
// the binary resolves, the settings are in range, and the directories are
// creatable.
func runTorValidate(p paths.Paths) int {
	if serverRunning(p) {
		var data struct {
			Valid  bool `json:"valid"`
			Errors []struct {
				Field   string `json:"field"`
				Message string `json:"message"`
				File    string `json:"file"`
				Line    string `json:"line"`
			} `json:"errors"`
		}
		if err := torControlRequest(p, http.MethodPost, "validate", map[string]any{}, &data); err == nil {
			if data.Valid {
				fmt.Println(cliT("cli.tor.settings_valid"))
				return 0
			}
			for _, e := range data.Errors {
				if strings.HasPrefix(e.Message, "server.tor.") {
					line, _ := strconv.Atoi(e.Line)
					location := config.SettingLocation{File: e.File, Line: line}
					fmt.Println(cliConfigWarning(internalName, e.Message, location))
					continue
				}
				fmt.Println(cliTF("cli.tor.validation_error", map[string]string{"field": e.Field, "message": e.Message}))
			}
			return 1
		}
	}
	loaded, loadErr := config.Load(p.ConfigFile, filepath.Join(p.DB, "server.db"))
	if loadErr != nil {
		loaded = config.Default(filepath.Join(p.DB, "server.db"))
	}
	raw := loaded.Server.Tor
	failed := false

	binary, err := tor.ResolveBinary(raw)
	if err != nil {
		fmt.Println(cliTF("cli.tor.binary_error", map[string]string{"error": err.Error()}))
		failed = true
	} else {
		fmt.Println(cliTF("cli.tor.binary_success", map[string]string{"binary": binary}))
	}

	warnings := config.ValidateTor(raw)
	if len(warnings) == 0 {
		fmt.Println(cliT("cli.tor.settings_valid"))
	}
	for _, w := range warnings {
		if location, ok := config.WarningLocation(loaded, w); ok {
			fmt.Println(cliConfigWarning(internalName, w, location))
		} else {
			fmt.Println(cliConfigWarning(internalName, w))
		}
	}

	if err := tor.EnsureDirs(torDirs(p)); err != nil {
		fmt.Println(cliTF("cli.tor.directory_error", map[string]string{"error": err.Error()}))
		failed = true
	} else {
		fmt.Println(cliTF("cli.tor.directories", map[string]string{"config": filepath.Join(p.Config, "tor"), "data": torDirs(p).DataPath()}))
	}

	if failed {
		return 1
	}
	return 0
}

// runTorRestart reports how to restart the hidden service. Tor is a child
// of the server process and the server ignores SIGHUP by design (see
// src/signal), so there is no signal an external command could send to
// recycle it — restarting the server is the real answer.
func runTorRestart(binaryName string, p paths.Paths) int {
	if !serverRunning(p) {
		return noTorServer(binaryName)
	}
	var data map[string]any
	if err := torControlRequest(p, http.MethodPost, "restart", nil, &data); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	fmt.Println(cliTF("cli.tor.restarted", map[string]string{"address": fmt.Sprint(data["onion_address"])}))
	return 0
}

// runTorRegenerate destroys the current identity so the next server start
// mints a new one. It confirms first, because the old address cannot be
// recovered.
func runTorRegenerate(binaryName string, p paths.Paths, yesOption ...bool) int {
	if !serverRunning(p) {
		return noTorServer(binaryName)
	}
	current := tor.ReadOnionAddress(p.Data)
	if current != "" {
		fmt.Println(cliTF("cli.tor.current_address", map[string]string{"address": current}))
	}
	assumeYes := len(yesOption) > 0 && yesOption[0]
	if !assumeYes && !confirmOverlay(cliT("cli.tor.regenerate_confirmation")) {
		fmt.Println(cliT("cli.tor.cancelled"))
		return 1
	}
	var data map[string]any
	if err := torControlRequest(p, http.MethodPost, "regenerate", map[string]any{"confirm": true}, &data); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	fmt.Println(cliTF("cli.tor.new_address", map[string]string{"address": fmt.Sprint(data["onion_address"])}))
	return 0
}

// runTorVanity dispatches `tor vanity start|apply`.
func runTorVanity(binaryName string, p paths.Paths, args []string, yesOption ...bool) int {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}
	arg := ""
	if len(args) > 1 {
		arg = args[1]
	}
	switch sub {
	case "start":
		if arg == "" {
			fmt.Fprintln(os.Stderr, cliTF("cli.tor.prefix_required", map[string]string{"binary_name": binaryName}))
			return 2
		}
		workers := 0
		for i := 2; i < len(args); i++ {
			if args[i] != "--workers" || i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, cliTF("cli.tor.workers_expected", map[string]string{"binary_name": binaryName}))
				return 2
			}
			var err error
			workers, err = strconv.Atoi(args[i+1])
			if err != nil {
				fmt.Fprintln(os.Stderr, cliTF("cli.tor.workers_integer", map[string]string{"binary_name": binaryName}))
				return 2
			}
			i++
		}
		return runTorVanityStart(binaryName, p, arg, workers)
	case "apply":
		if arg == "" {
			fmt.Fprintln(os.Stderr, cliTF("cli.tor.address_required", map[string]string{"binary_name": binaryName}))
			return 2
		}
		return runTorVanityApply(binaryName, p, arg, yesOption...)
	case "stop":
		if !serverRunning(p) {
			return noTorServer(binaryName)
		}
		var data map[string]any
		if err := torControlRequest(p, http.MethodPost, "vanity/stop", nil, &data); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
		fmt.Println(cliT("cli.tor.vanity_stopped"))
		return 0
	default:
		fmt.Fprintln(os.Stderr, cliTF("cli.tor.unknown_vanity_command", map[string]string{"binary_name": binaryName, "command": sub}))
		return 2
	}
}

// runTorVanityStart searches for an address with the requested prefix and
// stages the result. The search runs happily while the server is up:
// nothing is installed until `vanity apply`.
func runTorVanityStart(binaryName string, p paths.Paths, prefix string, requestedWorkers ...int) int {
	if err := tor.ValidVanityPrefix(prefix); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 2
	}
	if !serverRunning(p) {
		return noTorServer(binaryName)
	}
	workers := 0
	if len(requestedWorkers) > 0 {
		workers = requestedWorkers[0]
	}
	var data map[string]any
	if err := torControlRequest(p, http.MethodPost, "vanity/start", map[string]any{"prefix": strings.ToLower(prefix), "workers": workers}, &data); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	fmt.Println(cliTF("cli.tor.vanity_started", map[string]string{"prefix": strings.ToLower(prefix)}))
	return 0
}

// runTorVanityApply installs a staged vanity identity as the live hidden
// service identity.
func runTorVanityApply(binaryName string, p paths.Paths, address string, yesOption ...bool) int {
	if !serverRunning(p) {
		return noTorServer(binaryName)
	}
	assumeYes := len(yesOption) > 0 && yesOption[0]
	if !assumeYes && !confirmOverlay(cliT("cli.tor.apply_confirmation")) {
		fmt.Println(cliT("cli.tor.cancelled"))
		return 1
	}
	var data map[string]any
	if err := torControlRequest(p, http.MethodPost, "vanity/apply", map[string]any{"address": address, "confirm": true}, &data); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	fmt.Println(cliTF("cli.tor.applied", map[string]string{"address": fmt.Sprint(data["onion_address"])}))
	return 0
}

// runTorImportKeys installs an existing hs_ed25519_secret_key, validating
// it first so a malformed file never leaves Tor unable to start.
func runTorImportKeys(binaryName string, p paths.Paths, path string, yesOption ...bool) int {
	if !serverRunning(p) {
		return noTorServer(binaryName)
	}
	if current := tor.ReadOnionAddress(p.Data); current != "" {
		fmt.Println(cliTF("cli.tor.current_address", map[string]string{"address": current}))
	}
	assumeYes := len(yesOption) > 0 && yesOption[0]
	if !assumeYes && !confirmOverlay(cliT("cli.tor.import_confirmation")) {
		fmt.Println(cliT("cli.tor.cancelled"))
		return 1
	}
	var data map[string]any
	if err := torControlRequest(p, http.MethodPost, "import-keys", map[string]any{"path": path, "confirm": true}, &data); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	fmt.Println(cliTF("cli.tor.keys_imported", map[string]string{"address": fmt.Sprint(data["onion_address"])}))
	return 0
}

func noTorServer(binaryName string) int {
	fmt.Fprintln(os.Stderr, cliT("cli.tor.no_server"))
	return 1
}

func torControlRequest(p paths.Paths, method, endpoint string, body any, result any) (resultErr error) {
	cfg, err := config.Load(p.ConfigFile, filepath.Join(p.DB, "server.db"))
	if err != nil {
		return err
	}
	port := strings.Split(cfg.Server.Port, ",")[0]
	if strings.TrimSpace(port) == "" || port == "0" {
		return fmt.Errorf("configured server port cannot be resolved")
	}
	address := strings.TrimSpace(cfg.Server.Listen)
	if address == "" || address == "0.0.0.0" || address == "::" {
		address = "127.0.0.1"
	}
	if strings.Contains(address, ":") && !strings.HasPrefix(address, "[") {
		address = "[" + address + "]"
	}
	var reader io.Reader
	if body != nil {
		data, e := json.Marshal(body)
		if e != nil {
			return e
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, "http://"+address+":"+port+"/server/tor/"+endpoint, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token := torOperatorToken(p); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept-Language", cliLang)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("no running server detected — start the server first")
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	var envelope struct {
		OK      bool            `json:"ok"`
		Data    json.RawMessage `json:"data"`
		Error   string          `json:"error"`
		Message string          `json:"message"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&envelope); err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || !envelope.OK {
		if envelope.Message != "" {
			return fmt.Errorf("%s: %s", envelope.Error, envelope.Message)
		}
		return fmt.Errorf("tor control request failed with HTTP %d", resp.StatusCode)
	}
	if result != nil {
		return json.Unmarshal(envelope.Data, result)
	}
	return nil
}

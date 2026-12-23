// The `i2p` subcommand: AI.md PART 31.2 states the eepsite is "configured
// via server.yml and CLI only. No REST API for I2P configuration". The
// eepsite runs inside the server process, so — like the tor subcommand —
// these commands read on-disk state and the destructive one requires the
// server to be stopped.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/i2p"
	"github.com/apimgr/qurvynex/src/paths"
)

// runI2P dispatches `i2p [COMMAND]` and returns the process exit code:
// 0 on success, 1 on failure, 2 on a usage error.
func runI2P(binaryName string, p paths.Paths, args []string) int {
	command := ""
	if len(args) > 0 {
		command = args[0]
	}
	switch command {
	case "", "help", "--help", "-h":
		if code := writeCommandOutput(fmt.Sprint(cliTF("cli.i2p.help", map[string]string{"binary_name": binaryName}))); code != ExitOK {
			return code
		}
		return 0
	case "status":
		return runI2PStatus(p)
	case "validate":
		return runI2PValidate(p)
	case "regenerate":
		return runI2PRegenerate(binaryName, p)
	default:
		fmt.Fprintln(os.Stderr, cliTF("cli.i2p.unknown_command", map[string]string{
			"binary_name": binaryName,
			"command":     command,
		}))
		return 2
	}
}

// i2pDirs builds the src/i2p directory set from the resolved paths.
func i2pDirs(p paths.Paths) i2p.Dirs {
	return i2p.Dirs{Config: p.Config, Data: p.Data, Log: p.Logs}
}

// i2pCLIConfig loads server.yml and returns the I2P section, falling back
// to the (disabled) defaults when there is no readable config yet.
func i2pCLIConfig(p paths.Paths) config.I2P {
	cfg, err := config.Load(p.ConfigFile, filepath.Join(p.DB, "server.db"))
	if err != nil {
		return config.DefaultI2P()
	}
	return cfg.Server.I2P
}

// i2pStatusLine renders the AI.md PART 31.2 status value: Running
// (provider) / Disabled / No Provider / Error.
func i2pStatusLine(cfg config.I2P, address string, running bool) string {
	if !cfg.Enabled {
		return cliT("cli.i2p.status_disabled")
	}
	provider, _ := i2p.ResolveProvider(cfg.Normalized())
	if provider == i2p.ProviderNone {
		return cliT("cli.i2p.status_no_provider")
	}
	if !running {
		return cliT("cli.i2p.status_stopped")
	}
	if address == "" {
		return cliT("cli.i2p.status_error")
	}
	return cliTF("cli.i2p.status_running", map[string]string{"provider": provider.Name()})
}

// runI2PStatus prints the eepsite state from on-disk data.
func runI2PStatus(p paths.Paths) int {
	cfg := i2pCLIConfig(p)
	address := i2p.ReadEepsiteAddress(p.Data)
	if code := writeCommandOutput(fmt.Sprintln(i2pStatusLine(cfg, address, serverRunning(p)))); code != ExitOK {
		return code
	}
	if address != "" {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.i2p.address", map[string]string{"address": address}))); code != ExitOK {
			return code
		}
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.i2p.virtual_port", map[string]string{"port": fmt.Sprint(cfg.Normalized().VirtualPort)}))); code != ExitOK {
			return code
		}
	}
	if cfg.Enabled {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.i2p.destination_key", map[string]string{"path": i2pDirs(p).KeysPath()}))); code != ExitOK {
			return code
		}
	}
	return 0
}

// runI2PValidate checks the configuration the server would start the
// eepsite with: opt-in state, a reachable provider, settings in range, and
// creatable directories.
func runI2PValidate(p paths.Paths) int {
	loaded, err := config.Load(p.ConfigFile, filepath.Join(p.DB, "server.db"))
	if err != nil {
		loaded = config.Default(filepath.Join(p.DB, "server.db"))
	}
	raw := loaded.Server.I2P
	if !raw.Enabled {
		if code := writeCommandOutput(fmt.Sprintln(cliT("cli.i2p.disabled_validation"))); code != ExitOK {
			return code
		}
		return 0
	}
	cfg := raw.Normalized()
	failed := false

	switch provider, binary := i2p.ResolveProvider(cfg); provider {
	case i2p.ProviderI2PD:
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.i2p.provider_i2pd", map[string]string{"binary": binary}))); code != ExitOK {
			return code
		}
	case i2p.ProviderSAM:
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.i2p.provider_sam", map[string]string{"address": cfg.SAMAddress}))); code != ExitOK {
			return code
		}
	default:
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.i2p.provider_unavailable", map[string]string{"address": cfg.SAMAddress}))); code != ExitOK {
			return code
		}
		failed = true
	}

	warnings := config.ValidateI2P(raw)
	if len(warnings) == 0 {
		if code := writeCommandOutput(fmt.Sprintln(cliT("cli.i2p.settings_valid"))); code != ExitOK {
			return code
		}
	}
	for _, w := range warnings {
		if location, ok := config.WarningLocation(loaded, w); ok {
			if code := writeCommandOutput(fmt.Sprintln(cliConfigWarning(internalName, w, location))); code != ExitOK {
				return code
			}
		} else {
			if code := writeCommandOutput(fmt.Sprintln(cliConfigWarning(internalName, w))); code != ExitOK {
				return code
			}
		}
	}

	if err := i2p.EnsureDirs(i2pDirs(p)); err != nil {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.i2p.directory_error", map[string]string{"error": err.Error()}))); code != ExitOK {
			return code
		}
		failed = true
	} else {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.i2p.directories", map[string]string{
			"config": i2pDirs(p).ConfigPath(),
			"data":   i2pDirs(p).DataPath(),
		}))); code != ExitOK {
			return code
		}
	}

	if failed {
		return 1
	}
	return 0
}

// runI2PRegenerate destroys the persisted destination so the next server
// start mints a new one. It confirms first, because the old address cannot
// be recovered.
func runI2PRegenerate(binaryName string, p paths.Paths) int {
	if !requireStopped(binaryName, p, "regenerate the .b32.i2p address") {
		return 1
	}
	current := i2p.ReadEepsiteAddress(p.Data)
	if current == "" {
		if code := writeCommandOutput(fmt.Sprintln(cliT("cli.i2p.no_address"))); code != ExitOK {
			return code
		}
		return 0
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.i2p.current_address", map[string]string{"address": current}))); code != ExitOK {
		return code
	}
	if !confirmOverlay(cliT("cli.i2p.regenerate_confirmation")) {
		if code := writeCommandOutput(fmt.Sprintln(cliT("cli.i2p.cancelled"))); code != ExitOK {
			return code
		}
		return 1
	}
	dirs := i2pDirs(p)
	for _, path := range []string{dirs.KeysPath(), dirs.HostnamePath()} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{
				"binary_name": binaryName,
				"error":       err.Error(),
			}))
			return 1
		}
	}
	if code := writeCommandOutput(fmt.Sprintln(cliT("cli.i2p.destination_deleted"))); code != ExitOK {
		return code
	}
	return 0
}

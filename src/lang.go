// CLI output language, per AI.md PART 30 "CLI/Agent/Server Output
// Translation". Every human-facing string the server binary prints goes
// through cliT/cliTF so `--lang`, the config file's default language, and
// the LANG/LC_ALL environment all change the output language.
package main

import (
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/apimgr/qurvynex/src/common/i18n"
	"github.com/apimgr/qurvynex/src/config"
)

// cliLang is the resolved output language for this process. It starts as
// English so any message printed before flag parsing is still valid, and
// is narrowed by setCLILanguage as soon as the flags (and later the
// config file) are known.
var cliLang = i18n.DefaultLanguage

var cliConfigSettingPattern = regexp.MustCompile(`\b((?:server|web|data|cli|limit|output)(?:\.[A-Za-z0-9_-]+)+)\b`)

// setCLILanguage applies AI.md PART 30's priority chain: the --lang flag
// wins, then the config file's language, then LC_ALL/LANG, then English.
// An unsupported value silently resolves to English rather than erroring.
func setCLILanguage(flagLang, configLang string) {
	cliLang = i18n.CLILanguage(flagLang, configLang)
}

func setCLILanguageFromServerConfig(flagLang, configPath string) {
	setCLILanguage(flagLang, config.PeekServerDefaultLanguage(configPath))
}

// cliT returns the translation of key in the process output language.
func cliT(key string) string {
	return i18n.Translate(cliLang, key)
}

// cliTF returns the translation of key with its {token} placeholders
// replaced by args.
func cliTF(key string, args map[string]string) string {
	return i18n.TranslateFormat(cliLang, key, args)
}

func cliWarning(binaryName, warning string) string {
	return cliTF("cli.startup.warning", map[string]string{"binary_name": binaryName, "warning": warning})
}

func cliConfigWarning(binaryName, warning string, locations ...config.SettingLocation) string {
	setting := "configuration"
	if match := cliConfigSettingPattern.FindStringSubmatch(warning); len(match) == 2 {
		setting = match[1]
	}
	key := "cli.startup.config_attention"
	switch {
	case strings.Contains(warning, "omitting"),
		strings.Contains(warning, "omitted"),
		strings.Contains(warning, "ignored"),
		strings.Contains(warning, "removing it"),
		strings.Contains(warning, "will not be offered"),
		strings.Contains(warning, "will not be published"):
		key = "cli.startup.config_ignored"
	case strings.Contains(warning, "using "), strings.Contains(warning, "fallback"):
		key = "cli.startup.config_fallback"
	}
	args := map[string]string{"binary_name": binaryName, "setting": setting}
	if len(locations) > 0 && locations[0].File != "" && locations[0].Line > 0 {
		key += "_located"
		args["file"] = filepath.Base(locations[0].File)
		args["line"] = strconv.Itoa(locations[0].Line)
	}
	return cliTF(key, args)
}

func cliConnectionEnvironmentWarning(binaryName, warning string) string {
	variable := ""
	reasonKey := ""
	switch warning {
	case "DATABASE_URL differs from the saved database connection and was ignored":
		variable, reasonKey = "DATABASE_URL", "cli.startup.environment_saved_ignored"
	case "CACHE_URL differs from the saved cache connection and was ignored":
		variable, reasonKey = "CACHE_URL", "cli.startup.environment_saved_ignored"
	case "DATABASE_DRIVER disagrees with DATABASE_URL scheme; the URL scheme selects the database driver":
		variable, reasonKey = "DATABASE_DRIVER", "cli.startup.environment_driver_scheme"
	case "DATABASE_DRIVER differs from the saved database driver and was ignored":
		variable, reasonKey = "DATABASE_DRIVER", "cli.startup.environment_saved_ignored"
	default:
		return cliWarning(binaryName, warning)
	}
	return cliTF("cli.startup.environment_override", map[string]string{
		"binary_name": binaryName,
		"variable":    variable,
		"reason":      cliT(reasonKey),
	})
}

func cliI2PEnvironmentWarning(binaryName, warning string) string {
	if warning == "invalid I2P_ENABLED value; using server.i2p.enabled" {
		return cliTF("cli.startup.i2p_environment_invalid", map[string]string{"binary_name": binaryName})
	}
	return cliWarning(binaryName, warning)
}

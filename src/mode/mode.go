// Package mode resolves the application's operational mode (production,
// development, or debug) and debug flag. See AI.md PART 6 for the rules.
package mode

import (
	"os"
	"runtime"
	"strings"

	"github.com/apimgr/qurvynex/src/common/color"
	"github.com/apimgr/qurvynex/src/common/i18n"
	"github.com/apimgr/qurvynex/src/config"
)

var (
	currentMode   = AppModeProduction
	debugEnabled  = false
	debugExplicit = false
)

// AppMode is the application's operational mode.
type AppMode int

const (
	// AppModeProduction is the default, hardened runtime mode.
	AppModeProduction AppMode = iota
	// AppModeDevelopment relaxes caching and logging for local work.
	AppModeDevelopment
	// AppModeDebug is the explicit-opt-in diagnostics mode; it behaves as
	// Development but defaults the debug flag on.
	AppModeDebug
)

// String returns the lowercase mode name.
func (m AppMode) String() string {
	switch m {
	case AppModeDevelopment:
		return "development"
	case AppModeDebug:
		return "debug"
	default:
		return "production"
	}
}

// SetAppMode sets the application mode from a raw --mode/MODE value.
// "debug" selects debug mode — explicit opt-in only — and defaults the
// debug flag on; an explicit --debug flag or DEBUG env var applied after
// this still wins.
func SetAppMode(m string) {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case "dev", "devel", "development":
		currentMode = AppModeDevelopment
	case "debug":
		currentMode = AppModeDebug
		setDebugDefault(true)
	default:
		currentMode = AppModeProduction
	}
	updateAppModeProfilingSettings()
}

// SetDebugEnabled explicitly sets the debug flag, overriding the mode default.
func SetDebugEnabled(enabled bool) {
	debugExplicit = true
	debugEnabled = enabled
	updateAppModeProfilingSettings()
}

func setDebugDefault(enabled bool) {
	if !debugExplicit {
		debugEnabled = enabled
		updateAppModeProfilingSettings()
	}
}

// updateAppModeProfilingSettings enables/disables runtime profiling based on
// the debug flag. Debug mode affects verbosity and diagnostics ONLY — it
// never disables authentication or security checks.
func updateAppModeProfilingSettings() {
	if debugEnabled {
		runtime.SetBlockProfileRate(1)
		runtime.SetMutexProfileFraction(1)
	} else {
		runtime.SetBlockProfileRate(0)
		runtime.SetMutexProfileFraction(0)
	}
}

// GetCurrentAppMode returns the current application mode.
func GetCurrentAppMode() AppMode {
	return currentMode
}

// IsAppModeDev returns true in development and debug modes.
func IsAppModeDev() bool {
	return currentMode == AppModeDevelopment || currentMode == AppModeDebug
}

// IsAppModeProd returns true if in production mode.
func IsAppModeProd() bool {
	return currentMode == AppModeProduction
}

// IsDebugEnabled returns true if debug mode is enabled (--debug or DEBUG=true).
func IsDebugEnabled() bool {
	return debugEnabled
}

// GetAppModeString returns the mode string with a debug suffix if enabled.
func GetAppModeString() string {
	s := currentMode.String()
	if debugEnabled {
		s += " [debugging]"
	}
	return s
}

// FromEnv sets mode and debug from environment variables.
// MODE=debug selects debug mode and defaults the debug flag on, but an
// non-empty DEBUG env var (truthy OR falsy) always wins over that
// default — MODE=debug DEBUG=false runs debug mode with debug off.
// The --debug CLI flag (applied after this) wins over both.
func FromEnv() {
	if m := os.Getenv("MODE"); m != "" {
		SetAppMode(m)
	}
	// An empty DEBUG value leaves the mode default unchanged.
	if v, set := os.LookupEnv("DEBUG"); set && v != "" {
		SetDebugEnabled(config.IsTruthy(v))
	}
}

// Banner returns the console startup line for the current state, in the
// given output language (AI.md PART 30 — an empty or unsupported
// language falls back to English). The leading emoji is omitted when
// NO_COLOR or TERM=dumb is set, per AI.md PART 8 "NO_COLOR Support".
func Banner(lang string) string {
	line := i18n.TranslateFormat(lang, "cli.running_in_mode", map[string]string{
		"app_mode": GetAppModeString(),
	})
	if !color.EmojiEnabled() {
		return line
	}
	icon := "🔒"
	if currentMode == AppModeDevelopment || currentMode == AppModeDebug {
		icon = "🔧"
	}
	return icon + " " + line
}

// Package color implements the NO_COLOR standard and the --color flag
// shared by every binary (server, client). See AI.md PART 8 "NO_COLOR
// Support (ALL Binaries)". It builds on src/common/display's terminal/
// TERM=dumb detection instead of duplicating it.
package color

import (
	"fmt"
	"os"
	"strings"
	"sync/atomic"

	"github.com/apimgr/qurvynex/src/common/display"
	"github.com/apimgr/qurvynex/src/config"
)

var emojiOverride atomic.Int32
var colorOverride atomic.Int32

func init() {
	emojiOverride.Store(-1)
	colorOverride.Store(-1)
}

// SetColorOverride sets an explicit output.color preference. A nil value
// restores automatic terminal and NO_COLOR handling.
func SetColorOverride(value *bool) {
	if value == nil {
		colorOverride.Store(-1)
		return
	}
	if *value {
		colorOverride.Store(1)
	} else {
		colorOverride.Store(0)
	}
}

// SetEmojiOverride sets an explicit output.emoji preference. A nil value
// restores automatic terminal and NO_COLOR handling.
func SetEmojiOverride(value *bool) {
	if value == nil {
		emojiOverride.Store(-1)
		return
	}
	if *value {
		emojiOverride.Store(1)
	} else {
		emojiOverride.Store(0)
	}
}

// ParseFlag parses a --color {auto|on|off} value into a *bool suitable for
// Enabled: nil means "auto-detect", non-nil forces color on/off. An empty
// string (flag not given) is treated as "auto".
func ParseFlag(value string) (*bool, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" || value == "auto" {
		return nil, nil
	}
	v, err := config.ParseBool(value, false)
	if err != nil {
		return nil, fmt.Errorf("invalid --color value %q (want auto, on, off, or a truthy/falsey value)", value)
	}
	return &v, nil
}

// Enabled reports whether ANSI color output should be used. Priority
// (highest to lowest): forceColor (the parsed --color flag), NO_COLOR,
// then TTY/TERM auto-detection via display.CanUseANSI. See AI.md PART 8
// "NO_COLOR Support" priority table (config-file override is not yet
// wired — server.yml has no output.color setting until PART 12).
func Enabled(forceColor *bool) bool {
	return enabledFor(display.DetectDisplayEnv(), forceColor)
}

func enabledFor(env display.DisplayEnv, forceColor *bool) bool {
	if !env.IsTerminal {
		return false
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if forceColor != nil && !*forceColor {
		return false
	}
	if env.TerminalType == "dumb" {
		return forceColor != nil && *forceColor
	}
	if forceColor != nil && *forceColor {
		return true
	}
	if value, ok := parsePreference(os.Getenv("QURVYNEX_OUTPUT_COLOR")); ok {
		return value
	}
	if value := colorOverride.Load(); value >= 0 {
		return value == 1
	}
	return display.CanUseANSI(&env)
}

// EmojiEnabled reports whether emoji output should be used. A terminal
// preference can override NO_COLOR, but TERM=dumb and non-terminal output
// always remain plain.
func EmojiEnabled() bool {
	return emojiEnabledFor(display.DetectDisplayEnv())
}

func emojiEnabledFor(env display.DisplayEnv) bool {
	if !env.IsTerminal || env.TerminalType == "dumb" {
		return false
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if value, ok := parsePreference(os.Getenv("QURVYNEX_OUTPUT_EMOJI")); ok {
		return value
	}
	if value := emojiOverride.Load(); value >= 0 {
		return value == 1
	}
	return true
}

func parsePreference(value string) (bool, bool) {
	parsed, err := config.ParseBool(value, false)
	return parsed, err == nil && strings.TrimSpace(value) != ""
}

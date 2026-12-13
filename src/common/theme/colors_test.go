package theme

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestPalettesPopulated ensures every semantic role is set (non-empty) for
// both the web and terminal palettes, in both dark and light variants —
// catching a copy-paste gap that leaves a role rendering as an empty CSS
// custom property or ANSI index.
func TestPalettesPopulated(t *testing.T) {
	themePalettes := map[string]ThemePalette{
		"dark":  ThemePaletteDark,
		"light": ThemePaletteLight,
	}
	for name, p := range themePalettes {
		for field, v := range map[string]string{
			"Background": p.Background, "Foreground": p.Foreground,
			"Primary": p.Primary, "Secondary": p.Secondary, "Accent": p.Accent,
			"Success": p.Success, "Warning": p.Warning, "Error": p.Error,
			"Info": p.Info, "Surface": p.Surface, "SurfaceAlt": p.SurfaceAlt,
			"Border": p.Border, "Muted": p.Muted,
		} {
			if v == "" {
				t.Errorf("ThemePalette%s.%s is empty", name, field)
			}
			if v[0] != '#' {
				t.Errorf("ThemePalette%s.%s = %q, want a #hex color", name, field, v)
			}
		}
	}

	termPalettes := map[string]TerminalPalette{
		"dark":  TerminalPaletteDark,
		"light": TerminalPaletteLight,
	}
	for name, p := range termPalettes {
		for field, v := range map[string]string{
			"Foreground": p.Foreground, "Muted": p.Muted, "Primary": p.Primary,
			"Success": p.Success, "Warning": p.Warning, "Error": p.Error,
			"Info": p.Info, "Border": p.Border,
		} {
			if v == "" {
				t.Errorf("TerminalPalette%s.%s is empty", name, field)
			}
		}
	}
}

// TestThemePaletteDarkIsDracula spot-checks the Dracula-scheme values
// mandated by IDEA.md "Frontend design reference".
func TestThemePaletteDarkIsDracula(t *testing.T) {
	want := map[string]string{
		"Background": "#282a36",
		"Foreground": "#f8f8f2",
		"Primary":    "#e0c7ff",
		"Error":      "#ffb3b3",
		"Success":    "#50fa7b",
	}
	got := map[string]string{
		"Background": ThemePaletteDark.Background,
		"Foreground": ThemePaletteDark.Foreground,
		"Primary":    ThemePaletteDark.Primary,
		"Error":      ThemePaletteDark.Error,
		"Success":    ThemePaletteDark.Success,
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("ThemePaletteDark.%s = %q, want %q", k, got[k], w)
		}
	}
}

func TestThemePaletteMatchesCSSVariables(t *testing.T) {
	css, err := os.ReadFile("../../server/static/css/common.css")
	if err != nil {
		t.Fatal("read common theme CSS failed")
	}
	text := string(css)
	sections := map[string]string{
		"dark":  extractCSSBlock(t, text, `:root\s*,\s*html\.theme-dark\s*,\s*\[data-theme="dark"\]`),
		"light": extractCSSBlock(t, text, `html\.theme-light\s*,\s*\[data-theme="light"\]`),
	}
	palettes := map[string]ThemePalette{"dark": ThemePaletteDark, "light": ThemePaletteLight}
	for name, section := range sections {
		variables := make(map[string]string)
		for _, declaration := range strings.Split(section, ";") {
			name, value, ok := strings.Cut(strings.TrimSpace(declaration), ":")
			if ok && strings.HasPrefix(name, "--") {
				variables[name] = strings.TrimSpace(value)
			}
		}
		palette := palettes[name]
		roles := map[string]string{
			"--color-bg": palette.Background, "--color-text": palette.Foreground,
			"--color-primary": palette.Primary, "--color-secondary": palette.Secondary,
			"--color-accent": palette.Accent, "--color-success": palette.Success,
			"--color-warning": palette.Warning, "--color-error": palette.Error,
			"--color-info": palette.Info, "--color-bg-card": palette.Surface,
			"--color-bg-secondary": palette.SurfaceAlt, "--color-border": palette.Border,
			"--color-muted": palette.Muted,
		}
		for variable, want := range roles {
			if got := variables[variable]; got != want {
				t.Errorf("%s theme CSS %s = %q, want Go palette value %q", name, variable, got, want)
			}
		}
	}
}

func extractCSSBlock(t *testing.T, text, selector string) string {
	t.Helper()
	pattern := regexp.MustCompile(`(?s)` + selector + `\s*\{([^}]*)\}`)
	match := pattern.FindStringSubmatch(text)
	if len(match) != 2 {
		t.Fatalf("CSS block for %s is missing", selector)
	}
	return match[1]
}

// Package banner renders startup banners shared by every project binary.
package banner

import (
	"io"
	"os"
	"strings"

	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/common/color"
	"github.com/apimgr/qurvynex/src/common/terminal"
	"github.com/apimgr/qurvynex/src/common/theme"
	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"
)

// Line contains a plain line and its optional decorated form.
type Line struct {
	Icon  string
	Plain string
	Fancy string
}

func (l Line) fancy() string {
	if l.Fancy != "" {
		return l.Fancy
	}
	if l.Icon != "" {
		return l.Icon + " " + l.Plain
	}
	return l.Plain
}

// Banner groups lines for box dividers. Micro is the under-40-column form;
// After is always printed after the banner and outside any box.
type Banner struct {
	Groups     [][]Line
	Micro      string
	After      []string
	ForceColor *bool
}

// Render chooses the current terminal layout and returns the entire banner.
func Render(b Banner) string {
	fd := int(os.Stdout.Fd())
	width := terminal.GetTerminalSize().Cols
	plain := !term.IsTerminal(fd) || !color.EmojiEnabled()
	return renderWithColor(b, width, plain, color.Enabled(b.ForceColor))
}

func render(b Banner, width int, plain bool) string {
	return renderWithColor(b, width, plain, false)
}

func renderWithColor(b Banner, width int, plain, colorEnabled bool) string {
	var out strings.Builder
	writeLines := func(fancy bool) {
		for _, group := range b.Groups {
			for _, line := range group {
				if fancy {
					out.WriteString(line.fancy())
				} else {
					out.WriteString(line.Plain)
				}
				out.WriteByte('\n')
			}
		}
	}
	switch {
	case plain:
		writeLines(false)
	case width < 40:
		out.WriteString(b.Micro + "\n")
	case width < 60:
		writeLines(false)
	case width < 80:
		writeLines(true)
	default:
		if box, ok := renderBox(b.Groups, width); ok {
			out.WriteString(box)
		} else {
			writeLines(true)
		}
	}
	for _, line := range b.After {
		out.WriteString(line + "\n")
	}
	result := out.String()
	if colorEnabled {
		result = colorize(result)
	}
	return result
}

func colorize(value string) string {
	palette := theme.TerminalPaletteDark
	if !theme.IsSystemDarkTheme() {
		palette = theme.TerminalPaletteLight
	}
	lines := strings.Split(value, "\n")
	var out strings.Builder
	for index, line := range lines {
		if index == len(lines)-1 && line == "" {
			break
		}
		foreground := palette.Foreground
		if strings.HasPrefix(line, "╭") || strings.HasPrefix(line, "├") || strings.HasPrefix(line, "╰") {
			foreground = palette.Border
		}
		out.WriteString("\x1b[38;5;" + foreground + "m" + line + "\x1b[0m")
		if index < len(lines)-1 {
			out.WriteByte('\n')
		}
	}
	return out.String()
}

func renderBox(groups [][]Line, width int) (string, bool) {
	inner := 0
	for _, group := range groups {
		for _, line := range group {
			inner = max(inner, lipgloss.Width(line.fancy()))
		}
	}
	if inner+6 > width {
		return "", false
	}
	bar := strings.Repeat("─", inner+4)
	var out strings.Builder
	out.WriteString("╭" + bar + "╮\n")
	for groupIndex, group := range groups {
		if groupIndex > 0 {
			out.WriteString("├" + bar + "┤\n")
		}
		for _, line := range group {
			fancy := line.fancy()
			out.WriteString("│  " + fancy + strings.Repeat(" ", inner-lipgloss.Width(fancy)) + "  │\n")
		}
	}
	out.WriteString("╰" + bar + "╯\n")
	return out.String(), true
}

// Print writes one complete banner while holding the shared console lock.
func Print(b Banner) error {
	return Write(os.Stdout, b)
}

// Write renders and writes one complete banner while holding the shared
// console lock, returning any failed or short output write.
func Write(w io.Writer, b Banner) error {
	applog.ConsoleMu.Lock()
	defer applog.ConsoleMu.Unlock()
	output := Render(b)
	written, err := io.WriteString(w, output)
	if err != nil {
		return err
	}
	if written != len(output) {
		return io.ErrShortWrite
	}
	return nil
}

package banner

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func sampleBanner() Banner {
	return Banner{
		Groups: [][]Line{
			{{Plain: "Qurvynex · 1.2.3", Fancy: "🚀 Qurvynex · 📦 1.2.3"}},
			{{Icon: "🔒", Plain: "Running in mode: production"}},
			{{Icon: "📡", Plain: "Listening on https://short.example"}},
		},
		Micro: "Qurvynex https://short.example",
		After: []string{"Admin token (shown once): adm_value"},
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed output") }

func TestWriteReturnsOutputFailure(t *testing.T) {
	if err := Write(failingWriter{}, sampleBanner()); err == nil || err.Error() != "closed output" {
		t.Fatalf("Write() error = %v, want closed output", err)
	}
	if err := Write(shortWriter{}, sampleBanner()); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("Write() error = %v, want io.ErrShortWrite", err)
	}
}

type shortWriter struct{}

func (shortWriter) Write(value []byte) (int, error) { return len(value) - 1, nil }

func TestRenderLayouts(t *testing.T) {
	tests := []struct {
		name       string
		width      int
		plain      bool
		contains   []string
		notContain []string
	}{
		{"plain ignores width and decoration", 120, true, []string{"Qurvynex · 1.2.3", "Running in mode: production", "Admin token (shown once): adm_value"}, []string{"🚀", "╭", "Micro"}},
		{"small uses micro", 39, false, []string{"Qurvynex https://short.example", "Admin token (shown once): adm_value"}, []string{"Running in mode", "🚀"}},
		{"medium is plain lines", 59, false, []string{"Qurvynex · 1.2.3", "Running in mode: production"}, []string{"🚀", "╭"}},
		{"large uses icons", 60, false, []string{"🚀 Qurvynex", "🔒 Running in mode", "📡 Listening on"}, []string{"╭"}},
		{"xlarge uses grouped box", 100, false, []string{"╭", "├", "🚀 Qurvynex", "📡 Listening on", "╰", "Admin token (shown once): adm_value"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := render(sampleBanner(), tt.width, tt.plain)
			for _, want := range tt.contains {
				if !strings.Contains(got, want) {
					t.Errorf("output %q missing %q", got, want)
				}
			}
			for _, unwanted := range tt.notContain {
				if strings.Contains(got, unwanted) {
					t.Errorf("output %q unexpectedly contains %q", got, unwanted)
				}
			}
		})
	}
}

func TestRenderBoxFallsBackWhenContentDoesNotFit(t *testing.T) {
	long := Banner{Groups: [][]Line{{{Icon: "📡", Plain: "Listening on https://example.invalid/a/very/long/path/that/exceeds/the/available/banner/width"}}}}
	got := render(long, 80, false)
	if strings.Contains(got, "╭") || !strings.Contains(got, "📡 Listening on") {
		t.Fatalf("render() = %q, want undecorated large layout", got)
	}
}

func TestRenderBoxUsesDisplayWidth(t *testing.T) {
	box, ok := renderBox([][]Line{{{Fancy: "🚀 Ready"}}}, 20)
	if !ok || !strings.Contains(box, "│  🚀 Ready  │") {
		t.Fatalf("renderBox() = (%q, %v), want padded emoji line", box, ok)
	}
}

func TestRenderWithColorStylesLinesAndBoxWithoutChangingLayout(t *testing.T) {
	boxed := renderWithColor(sampleBanner(), 100, false, true)
	if !strings.Contains(boxed, "\x1b[38;5;") || !strings.Contains(boxed, "╭") || !strings.Contains(boxed, "🚀 Qurvynex") {
		t.Fatalf("colored box = %q, want ANSI styling and the existing boxed layout", boxed)
	}
	plain := renderWithColor(sampleBanner(), 59, true, true)
	if !strings.Contains(plain, "\x1b[38;5;") || strings.Contains(plain, "🚀") || strings.Contains(plain, "╭") {
		t.Fatalf("colored plain layout = %q, want ANSI color without icons or box", plain)
	}
	withoutColor := renderWithColor(sampleBanner(), 59, false, false)
	if strings.Contains(withoutColor, "\x1b[") {
		t.Fatalf("uncolored layout = %q, must not contain ANSI escapes", withoutColor)
	}
}

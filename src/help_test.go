package main

import (
	"strings"
	"testing"
)

func TestPrintHelp(t *testing.T) {
	out, _, code := captureOutput(t, func() int {
		if err := printHelp("qurvynex"); err != nil {
			t.Errorf("printHelp() error = %v", err)
			return 1
		}
		return 0
	})
	if code != 0 {
		t.Fatalf("unexpected code %d", code)
	}
	for _, want := range []string{"qurvynex", projectDescription, "Usage:", "--shell", "--service", "--maintenance", "--update"} {
		if !strings.Contains(out, want) {
			t.Errorf("printHelp() output missing %q; got %q", want, out)
		}
	}
}

func TestPrintVersion(t *testing.T) {
	out, _, code := captureOutput(t, func() int {
		if err := printVersion("qurvynex"); err != nil {
			t.Errorf("printVersion() error = %v", err)
			return 1
		}
		return 0
	})
	if code != 0 {
		t.Fatalf("unexpected code %d", code)
	}
	if !strings.HasPrefix(out, "qurvynex ") || !strings.Contains(strings.SplitN(out, "\n", 2)[0], " (") {
		t.Errorf("printVersion() output = %q, want first line name, version, and commit", out)
	}
}

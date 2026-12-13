package scheduler

import (
	"context"
	"testing"
)

type overlayHealthStub struct {
	enabled  bool
	running  bool
	healthy  bool
	state    string
	restarts int
}

func (s *overlayHealthStub) Enabled() bool  { return s.enabled }
func (s *overlayHealthStub) Running() bool  { return s.running }
func (s *overlayHealthStub) Healthy() bool  { return s.healthy }
func (s *overlayHealthStub) Restart() error { s.restarts++; return nil }
func (s *overlayHealthStub) State() string  { return s.state }

func TestOverlayHealthSkipsDisabledAndMissingProvider(t *testing.T) {
	for _, tc := range []struct {
		name string
		stub *overlayHealthStub
	}{
		{name: "disabled", stub: &overlayHealthStub{}},
		{name: "missing provider", stub: &overlayHealthStub{enabled: true, state: "no_provider"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := overlayHealthTask(tc.stub, "tor_health")(context.Background()); err != nil {
				t.Fatalf("overlayHealthTask() error = %v", err)
			}
			if tc.stub.restarts != 0 {
				t.Fatalf("restart calls = %d, want 0", tc.stub.restarts)
			}
		})
	}
}

func TestOverlayHealthRestartsEnabledUnhealthyProvider(t *testing.T) {
	stub := &overlayHealthStub{enabled: true, state: "error"}
	if err := overlayHealthTask(stub, "tor_health")(context.Background()); err != nil {
		t.Fatalf("overlayHealthTask() error = %v", err)
	}
	if stub.restarts != 1 {
		t.Fatalf("restart calls = %d, want 1", stub.restarts)
	}
}

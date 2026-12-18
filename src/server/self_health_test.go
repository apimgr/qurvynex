package server

import (
	"context"
	"net"
	"net/http"
	"testing"
)

func TestSelfHealthCheckUsesBoundListenerAndAcceptsMaintenance(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusServiceUnavailable} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		httpServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/api/v1/server/healthz" {
				t.Errorf("request = %s %s", r.Method, r.URL.Path)
			}
			w.WriteHeader(status)
		})}
		go func() { _ = httpServer.Serve(listener) }()
		server := &Server{
			started:    true,
			healthPath: "/api/v1/server/healthz",
			endpoints: []*httpEndpoint{{
				broker:  &listenerBroker{listener: listener},
				current: httpServer,
			}},
		}
		if err := server.SelfHealthCheck(context.Background()); err != nil {
			t.Errorf("SelfHealthCheck(status %d): %v", status, err)
		}
		_ = httpServer.Close()
	}
}

func TestHealthCheckLoopbackMatchesListenerFamily(t *testing.T) {
	tests := []struct {
		name  string
		bound net.IP
		want  net.IP
	}{
		{name: "nil defaults to IPv4", want: net.IPv4(127, 0, 0, 1)},
		{name: "IPv4 specific address", bound: net.ParseIP("192.0.2.10"), want: net.IPv4(127, 0, 0, 1)},
		{name: "IPv4 wildcard", bound: net.IPv4zero, want: net.IPv4(127, 0, 0, 1)},
		{name: "IPv6 specific address", bound: net.ParseIP("2001:db8::10"), want: net.IPv6loopback},
		{name: "IPv6 wildcard", bound: net.IPv6zero, want: net.IPv6loopback},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := healthCheckLoopbackIP(test.bound); !got.Equal(test.want) {
				t.Fatalf("healthCheckLoopbackIP(%v) = %v, want %v", test.bound, got, test.want)
			}
		})
	}
}

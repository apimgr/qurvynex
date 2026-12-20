package server

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/apimgr/qurvynex/src/config"
)

func TestInternalLoopbackRouteScope(t *testing.T) {
	for path, want := range map[string]bool{
		"/server/healthz":        true,
		"/server/tor/status":     true,
		"/server/tor/unknown":    true,
		"/server/preferences":    false,
		"/api/v1/links":          false,
		"/api/v1/server/healthz": false,
	} {
		if got := isInternalControlPath(path); got != want {
			t.Errorf("isInternalControlPath(%q) = %t, want %t", path, got, want)
		}
	}
}

func TestRequiresInternalLoopback(t *testing.T) {
	for address, want := range map[string]bool{
		"0.0.0.0":     false,
		"::":          false,
		"127.0.0.1":   false,
		"::1":         false,
		"192.0.2.10":  true,
		"2001:db8::1": true,
	} {
		if got := requiresInternalLoopback(address); got != want {
			t.Errorf("requiresInternalLoopback(%q) = %t, want %t", address, got, want)
		}
	}
}

func TestParsePortSetting(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  []string
		bad   bool
	}{
		{name: "single", value: "8090", want: []string{"8090"}},
		{name: "dual", value: " 8090, 8443 ", want: []string{"8090", "8443"}},
		{name: "zero port", value: "0", bad: true},
		{name: "too many", value: "80,443,8080", bad: true},
		{name: "empty", value: "", bad: true},
		{name: "invalid number", value: "http,443", bad: true},
		{name: "out of range", value: "65536", bad: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parsePortSetting(test.value)
			if test.bad {
				if err == nil {
					t.Fatalf("parsePortSetting(%q) succeeded, want error", test.value)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("parsePortSetting(%q) = %v, want %v", test.value, got, test.want)
			}
		})
	}
}

func TestIPv4ListenerFallbackWarningUsesConfiguredLanguage(t *testing.T) {
	warning := ipv4ListenerFallbackWarningText("qurvynex", "es")
	if !strings.Contains(warning, "qurvynex: advertencia:") {
		t.Fatalf("IPv4 fallback warning = %q, want Spanish warning", warning)
	}
}

func TestServeUsesPreboundListener(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := fmt.Fprint(w, "prebound"); err != nil {
			t.Errorf("write prebound response: %v", err)
		}
	})}
	done := make(chan error, 1)
	go func() { done <- serve(server, listener, func() {}) }()

	response, err := http.Get("http://" + listener.Addr().String())
	if err != nil {
		if closeErr := server.Close(); closeErr != nil {
			t.Errorf("http.Server.Close() error = %v", closeErr)
		}
		t.Fatalf("request to prebound listener: %v", err)
	}
	t.Cleanup(func() {
		if err := response.Body.Close(); err != nil {
			t.Errorf("response.Body.Close() error = %v", err)
		}
	})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusOK)
	}
	if err := server.Close(); err != nil {
		t.Errorf("http.Server.Close() error = %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("serve with prebound listener: %v", err)
	}
}

func TestNewDualPortsMountsHTTPChallengeAndHTTPS(t *testing.T) {
	cfg := config.Default("")
	cfg.Server.Port = "8090,8443"
	challengeCalls := 0
	challenge := func(next http.Handler) http.Handler {
		challengeCalls++
		return next
	}
	srv := New(Options{Config: cfg, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}, HTTPChallengeHandler: challenge})
	if srv.portErr != nil {
		t.Fatal(srv.portErr)
	}
	if len(srv.servers) != 2 {
		t.Fatalf("server listeners = %d, want HTTP and HTTPS", len(srv.servers))
	}
	if srv.servers[0].Addr != "[::]:8090" || srv.servers[0].TLSConfig != nil {
		t.Errorf("HTTP listener = addr %q TLS %v", srv.servers[0].Addr, srv.servers[0].TLSConfig)
	}
	if srv.servers[1].Addr != "[::]:8443" || srv.servers[1].TLSConfig == nil {
		t.Errorf("HTTPS listener = addr %q TLS %v", srv.servers[1].Addr, srv.servers[1].TLSConfig)
	}
	if challengeCalls != 1 {
		t.Errorf("HTTP-01 wrapper called %d times, want once for HTTP", challengeCalls)
	}
}

func TestNewRejectsDualPortsWithoutTLS(t *testing.T) {
	cfg := config.Default("")
	cfg.Server.Port = "8090,8443"
	srv := New(Options{Config: cfg})
	if srv.portErr == nil {
		t.Fatal("dual ports without TLS accepted")
	}
}

func TestDualPortRedirectPreservesRequestAndRejectsForgedHost(t *testing.T) {
	t.Setenv("DOMAIN", "short.example.com,alias.example.com")
	called := false
	handler := dualPortRedirectMiddleware("8443", "qurvynex", NewProxyResolver(nil), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodPost, "http://attacker.example/path?q=1", strings.NewReader("body"))
	request.RemoteAddr = "192.0.2.10:1234"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusPermanentRedirect {
		t.Fatalf("status = %d, want 308", response.Code)
	}
	if got, want := response.Header().Get("Location"), "https://short.example.com:8443/path?q=1"; got != want {
		t.Errorf("Location = %q, want %q", got, want)
	}
	if called {
		t.Fatal("redirect passed the request to the application")
	}
}

func TestDualPortRedirectAllowsConfiguredHostAndBypassesACMEAndLoopback(t *testing.T) {
	t.Setenv("DOMAIN", "short.example.com,alias.example.com")
	for _, test := range []struct {
		name, target, remote, wantLocation string
	}{
		{name: "configured host", target: "http://alias.example.com:8080/a", remote: "192.0.2.10:1234", wantLocation: "https://alias.example.com:8443/a"},
		{name: "inferred wildcard host", target: "http://shop.example.com:8080/a", remote: "192.0.2.10:1234", wantLocation: "https://shop.example.com:8443/a"},
		{name: "acme", target: "http://attacker.example/.well-known/acme-challenge/token", remote: "192.0.2.10:1234"},
		{name: "loopback", target: "http://attacker.example/server/healthz", remote: "[::1]:1234"},
		{name: "overlay host", target: "http://service.onion/server/healthz", remote: "192.0.2.10:1234"},
	} {
		t.Run(test.name, func(t *testing.T) {
			called := false
			handler := dualPortRedirectMiddleware("8443", "qurvynex", NewProxyResolver(nil), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusNoContent)
			}))
			request := httptest.NewRequest(http.MethodGet, test.target, nil)
			request.RemoteAddr = test.remote
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if test.wantLocation != "" {
				if response.Code != http.StatusPermanentRedirect || response.Header().Get("Location") != test.wantLocation || called {
					t.Fatalf("response = %d %q, app called=%t", response.Code, response.Header().Get("Location"), called)
				}
				return
			}
			if response.Code != http.StatusNoContent || !called {
				t.Fatalf("bypass response = %d, app called=%t", response.Code, called)
			}
		})
	}
}

func TestDualPortRedirectKeepsDetectedOverlayHTTP(t *testing.T) {
	t.Setenv("DOMAIN", "short.example.com")
	called := false
	handler := dualPortRedirectMiddleware("8443", "qurvynex", NewProxyResolver(nil), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "http://short.example.com/health", nil)
	request.RemoteAddr = "192.0.2.10:1234"
	request = request.WithContext(withOverlayNetwork(request.Context(), OverlayTor))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || !called {
		t.Fatalf("overlay response = %d, app called=%t; want plain HTTP application response", response.Code, called)
	}
}

package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/apimgr/shortner/src/config"
)

func TestProxyResolverIsTrustedPeer(t *testing.T) {
	r := NewProxyResolver(nil)

	tests := []struct {
		name string
		addr string
		want bool
	}{
		{"loopback trusted", "127.0.0.1:1234", true},
		{"private 10/8 trusted", "10.1.2.3:1234", true},
		{"private 192.168/16 trusted", "192.168.1.1:80", true},
		{"public IP not trusted", "8.8.8.8:1234", false},
		{"bare IP no port", "127.0.0.1", true},
		{"garbage rejected", "not-an-ip", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := r.IsTrustedPeer(tt.addr); got != tt.want {
				t.Errorf("IsTrustedPeer(%q) = %v, want %v", tt.addr, got, tt.want)
			}
		})
	}
}

func TestProxyResolverAdditionalTrust(t *testing.T) {
	r := NewProxyResolver([]string{"203.0.113.5", "198.51.100.0/24"})

	if !r.IsTrustedPeer("203.0.113.5:443") {
		t.Error("expected explicit additional IP to be trusted")
	}
	if !r.IsTrustedPeer("198.51.100.42:443") {
		t.Error("expected additional CIDR member to be trusted")
	}
	if r.IsTrustedPeer("203.0.113.6:443") {
		t.Error("expected unrelated public IP to remain untrusted")
	}
}

func TestResolveClientIPUntrustedPeerIgnoresHeaders(t *testing.T) {
	r := NewProxyResolver(nil)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "8.8.8.8:1234"
	req.Header.Set("X-Forwarded-For", "1.2.3.4")

	if got := r.ResolveClientIP(req); got != "8.8.8.8" {
		t.Errorf("ResolveClientIP() = %q, want 8.8.8.8 (untrusted peer headers ignored)", got)
	}
}

func TestResolveClientIPTrustedPeerHonorsHeaders(t *testing.T) {
	r := NewProxyResolver(nil)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "1.2.3.4, 5.6.7.8")

	if got := r.ResolveClientIP(req); got != "1.2.3.4" {
		t.Errorf("ResolveClientIP() = %q, want leftmost X-Forwarded-For entry 1.2.3.4", got)
	}
}

func TestResolveClientIPPriorityHeaders(t *testing.T) {
	r := NewProxyResolver(nil)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "9.9.9.9")
	req.Header.Set("CF-Connecting-IP", "1.1.1.1")

	if got := r.ResolveClientIP(req); got != "1.1.1.1" {
		t.Errorf("ResolveClientIP() = %q, want CF-Connecting-IP to take priority", got)
	}
}

func TestGetURLVarsUntrustedPeerUsesRequestDefaults(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	r := NewProxyResolver(nil)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "8.8.8.8:1234"
	req.Host = "example.com:8080"
	req.Header.Set("X-Forwarded-Proto", "https")

	proto, fqdn, port := r.GetURLVars(req)
	if proto != "http" {
		t.Errorf("proto = %q, want http (untrusted peer's header ignored)", proto)
	}
	if fqdn != "example.com" {
		t.Errorf("fqdn = %q, want example.com", fqdn)
	}
	if port != "8080" {
		t.Errorf("port = %q, want 8080", port)
	}
}

func TestGetURLVarsTrustedPeerHonorsForwardedHeaders(t *testing.T) {
	t.Setenv("DOMAIN", "public.example.com")
	r := NewProxyResolver(nil)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Host = "internal:8080"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "public.example.com")
	req.Header.Set("X-Forwarded-Port", "443")

	proto, fqdn, port := r.GetURLVars(req)
	if proto != "https" {
		t.Errorf("proto = %q, want https", proto)
	}
	if fqdn != "public.example.com" {
		t.Errorf("fqdn = %q, want public.example.com", fqdn)
	}
	if port != "443" {
		t.Errorf("port = %q, want 443", port)
	}
}

func TestGetURLVarsAllowsOnlyOwnIdentityWhenDomainIsUnset(t *testing.T) {
	t.Setenv("DOMAIN", "")
	r := NewProxyResolver(nil)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "8.8.8.8:1234"
	request.Host = "localhost"
	if _, host, _ := r.GetURLVars(request); host != "localhost" {
		t.Fatalf("own loopback hostname resolved as %q, want localhost", host)
	}
	request.Host = "attacker.example.net"
	if _, host, _ := r.GetURLVars(request); host != "" {
		t.Fatalf("untrusted request Host resolved as %q, want no request host", host)
	}
}

func TestBuildURLStripsDefaultPort(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	r := NewProxyResolver(nil)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Host = "example.com"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Port", "443")

	got := r.BuildURL(req, "/abc")
	want := "https://example.com/abc"
	if got != want {
		t.Errorf("BuildURL() = %q, want %q", got, want)
	}
}

func TestBuildURLKeepsNonDefaultPort(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	r := NewProxyResolver(nil)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Host = "example.com:9090"

	got := r.BuildURL(req, "abc")
	want := "http://example.com:9090/abc"
	if got != want {
		t.Errorf("BuildURL() = %q, want %q", got, want)
	}
}

func TestBuildURLUsesRelativePathWhenOriginCannotResolve(t *testing.T) {
	r := NewProxyResolver(nil)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "invalid host"
	if got := r.BuildURL(req, "/server/help"); got != "/server/help" {
		t.Fatalf("BuildURL() = %q, want relative path", got)
	}
	if _, ok := r.BuildAbsoluteURL(req, "/server/help"); ok {
		t.Fatal("BuildAbsoluteURL reported an unresolved origin as absolute")
	}
}

func TestBuildURLAppliesConfiguredBaseURL(t *testing.T) {
	r := NewProxyResolver(nil)
	r.SetStartupOrigin("https", "example.com", "443", "/myproject")
	req := httptest.NewRequest(http.MethodGet, "https://example.com/server/healthz", nil)
	if got, want := r.BuildURL(req, "/server/healthz"), "https://example.com/myproject/server/healthz"; got != want {
		t.Fatalf("BuildURL() = %q, want %q", got, want)
	}
}

func TestResolveBaseURLUsesOnlyTrustedValidProxyPrefix(t *testing.T) {
	r := NewProxyResolver(nil)
	r.SetStartupOrigin("https", "example.com", "443", "/configured")
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-Prefix", "/proxy")
	if got := r.ResolveBaseURL(req); got != "/proxy" {
		t.Fatalf("trusted proxy prefix = %q, want /proxy", got)
	}
	req.Header.Set("X-Forwarded-Prefix", "/../unsafe")
	if got := r.ResolveBaseURL(req); got != "/configured" {
		t.Fatalf("invalid proxy prefix = %q, want /configured", got)
	}
	req.RemoteAddr = "203.0.113.9:1234"
	req.Header.Set("X-Forwarded-Prefix", "/untrusted")
	if got := r.ResolveBaseURL(req); got != "/configured" {
		t.Fatalf("untrusted proxy prefix = %q, want /configured", got)
	}
}

func TestBaseURLMiddlewareStripsConfiguredPrefixForRoutes(t *testing.T) {
	r := NewProxyResolver(nil)
	r.SetStartupOrigin("https", "example.com", "443", "/myproject")
	var got string
	h := baseURLMiddleware(r)(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) { got = req.URL.Path }))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://example.com/myproject/server/healthz", nil))
	if got != "/server/healthz" {
		t.Fatalf("routed path = %q, want /server/healthz", got)
	}
}

func TestBaseURLMiddlewarePrefixesRedirectLocations(t *testing.T) {
	r := NewProxyResolver(nil)
	r.SetStartupOrigin("https", "example.com", "443", "/myproject")
	h := baseURLMiddleware(r)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Redirect(w, httptest.NewRequest(http.MethodGet, "/", nil), "/server/preferences?x=1", http.StatusSeeOther)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/myproject/", nil))
	if got, want := rec.Header().Get("Location"), "/myproject/server/preferences?x=1"; got != want {
		t.Fatalf("Location = %q, want %q", got, want)
	}
}

func TestBuildStartupURLUsesConfiguredOriginOnly(t *testing.T) {
	t.Setenv("DOMAIN", "")
	r := NewProxyResolver(nil)
	if got, ok := r.BuildStartupURL("/healthz"); ok || got != "" {
		t.Fatalf("unconfigured startup URL = %q, %v; want unresolved", got, ok)
	}
	r.SetStartupOrigin("https", "example.com", "443", "/service")
	if got, ok := r.BuildStartupURL("healthz"); !ok || got != "https://example.com/service/healthz" {
		t.Fatalf("configured startup URL = %q, %v", got, ok)
	}
	r.SetStartupOrigin("https", "2001:db8::1", "8443", "/")
	if got, ok := r.BuildStartupURL("/"); !ok || got != "https://[2001:db8::1]:8443/" {
		t.Fatalf("IPv6 startup URL = %q, %v", got, ok)
	}
}

func TestStartupOriginSettingsFollowListenerScheme(t *testing.T) {
	tests := []struct {
		name       string
		port       string
		tlsEnabled bool
		configured string
		wantScheme string
		wantPort   string
	}{
		{name: "plain HTTP", port: "8090", wantScheme: "http", wantPort: "8090"},
		{name: "TLS enabled", port: "8443", tlsEnabled: true, wantScheme: "https", wantPort: "8443"},
		{name: "port 443", port: "443", wantScheme: "https", wantPort: "443"},
		{name: "dual listener chooses HTTPS", port: "8080,8443", wantScheme: "https", wantPort: "8443"},
		{name: "configured HTTPS listener", port: "8443", configured: "https", wantScheme: "https", wantPort: "8443"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default("")
			cfg.Server.Port = tc.port
			cfg.Server.TLS.Enabled = tc.tlsEnabled
			gotScheme, gotPort := startupOriginSettings(cfg, tc.configured)
			if gotScheme != tc.wantScheme || gotPort != tc.wantPort {
				t.Fatalf("startupOriginSettings() = %q, %q; want %q, %q", gotScheme, gotPort, tc.wantScheme, tc.wantPort)
			}
		})
	}
}

func TestGetURLVarsRejectsHostOutsideConfiguredDomain(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	r := NewProxyResolver(nil)
	r.SetStartupOrigin("https", "example.com", "443", "/")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "8.8.8.8:1234"
	req.Host = "attacker.invalid"
	proto, host, port := r.GetURLVars(req)
	if proto != "https" || host != "example.com" || port != "443" {
		t.Fatalf("resolved origin = %q://%s:%s, want configured https://example.com", proto, host, port)
	}
}

func TestValidResolvedHostSeparatesSyntaxFromTrust(t *testing.T) {
	for _, host := range []string{"bad host", "example.com/path", "-bad.example"} {
		if validResolvedHost(host) {
			t.Errorf("validResolvedHost(%q) = true, want false", host)
		}
	}
	for _, host := range []string{"localhost", "127.0.0.1", "example.com", "192.0.2.4", "2001:db8::4"} {
		if !validResolvedHost(host) {
			t.Errorf("validResolvedHost(%q) = false, want true", host)
		}
	}
}

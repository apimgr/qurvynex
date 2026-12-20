package fqdn

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"testing"
)

func TestGetAllDomains(t *testing.T) {
	t.Setenv("DOMAIN", "")
	if got := GetAllDomains(); got != nil {
		t.Fatalf("expected nil for unset DOMAIN, got %v", got)
	}

	t.Setenv("DOMAIN", "example.com")
	if got := GetAllDomains(); len(got) != 1 || got[0] != "example.com" {
		t.Fatalf("single domain: got %v", got)
	}

	t.Setenv("DOMAIN", "myapp.com, www.myapp.com ,api.myapp.com")
	got := GetAllDomains()
	want := []string{"myapp.com", "www.myapp.com", "api.myapp.com"}
	if len(got) != len(want) {
		t.Fatalf("multi domain: got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("multi domain[%d]: got %q want %q", i, got[i], want[i])
		}
	}
}

func TestNormalizeDomainEntry(t *testing.T) {
	cases := map[string]string{
		" https://MyApp.com:8443/path?q=1#top ": "myapp.com",
		"http://api.example.com./v1":            "api.example.com",
		"ftp://example.com/path":                "",
		"https://user:password@example.com":     "",
	}
	for input, want := range cases {
		if got := NormalizeDomainEntry(input); got != want {
			t.Errorf("NormalizeDomainEntry(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestGetAllDomainsNormalizesAndDeduplicates(t *testing.T) {
	t.Setenv("DOMAIN", "https://MyApp.com:8443/path, myapp.com.,ftp://invalid.example")
	got := GetAllDomains()
	if len(got) != 1 || got[0] != "myapp.com" {
		t.Fatalf("GetAllDomains() = %v, want [myapp.com]", got)
	}
}

func TestGetFQDN_DomainEnvTakesPriority(t *testing.T) {
	t.Setenv("DOMAIN", "api.example.com")
	if got := GetFQDN("qurvynex", false); got != "api.example.com" {
		t.Fatalf("got %q, want api.example.com", got)
	}
}

func TestGetHostFromRequestTrustAndHostRules(t *testing.T) {
	t.Setenv("DOMAIN", "api.example.com")
	request := httptest.NewRequest(http.MethodGet, "http://api.example.com/path", nil)
	request.Header.Set("X-Forwarded-Host", "attacker.example.net")
	if got := GetHostFromRequest(request, "qurvynex", false); got != "api.example.com" {
		t.Fatalf("untrusted forwarding header resolved host = %q, want request Host", got)
	}

	trusted := WithTrustedPeer(request)
	if got := GetHostFromRequest(trusted, "qurvynex", false); got != "api.example.com" {
		t.Fatalf("unlearned forwarded host resolved host = %q, want configured DOMAIN fallback", got)
	}

	request = httptest.NewRequest(http.MethodGet, "http://other.example.net/path", nil)
	if got := GetHostFromRequest(request, "qurvynex", false); got == "other.example.net" {
		t.Fatalf("request Host outside DOMAIN was accepted: %q", got)
	}

	t.Setenv("DOMAIN", "www.example.net,api.example.net")
	request = httptest.NewRequest(http.MethodGet, "http://shop.example.net/path", nil)
	if got := GetHostFromRequest(request, "qurvynex", false); got != "shop.example.net" {
		t.Fatalf("request Host matching inferred DOMAIN wildcard = %q, want shop.example.net", got)
	}

	t.Setenv("DOMAIN", "")
	request = httptest.NewRequest(http.MethodGet, "http://attacker.example.net/path", nil)
	if got := GetHostFromRequest(request, "qurvynex", false); got == "attacker.example.net" {
		t.Fatalf("arbitrary request Host with empty DOMAIN was accepted: %q", got)
	}
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodGet, "http://"+hostname+"/path", nil)
	if got := GetHostFromRequest(request, "qurvynex", false); got != hostname {
		t.Fatalf("own system hostname resolved as %q, want %q", got, hostname)
	}
}

func TestGetFQDNFiltersOverlayAndInvalidDomains(t *testing.T) {
	t.Setenv("DOMAIN", "service.onion,not a host,api.example.com")
	if got := GetFQDN("qurvynex", false); got != "api.example.com" {
		t.Fatalf("got %q, want api.example.com", got)
	}
}

func TestGetFQDNAllowsProjectNameInDevelopment(t *testing.T) {
	t.Setenv("DOMAIN", "qurvynex")
	if got := GetFQDN("qurvynex", true); got != "qurvynex" {
		t.Fatalf("got %q, want qurvynex", got)
	}
	if got := GetFQDN("qurvynex", false); got == "qurvynex" {
		t.Fatal("production mode accepted a project-only host")
	}
}

func TestIsValidHost(t *testing.T) {
	cases := []struct {
		host    string
		devMode bool
		project string
		want    bool
	}{
		{"api.example.com", false, "qurvynex", true},
		{"qurvynex", true, "qurvynex", true},
		{"qurvynex", false, "qurvynex", false},
		{"127.0.0.1", false, "qurvynex", false},
		{"8.8.8.8", false, "qurvynex", false},
		{"2001:4860:4860::8888", true, "qurvynex", false},
		{"user@example.com", true, "qurvynex", false},
		{"host.onion", true, "qurvynex", false},
	}
	for _, tc := range cases {
		if got := IsValidHost(tc.host, tc.devMode, tc.project); got != tc.want {
			t.Errorf("IsValidHost(%q, %v, %q) = %v, want %v", tc.host, tc.devMode, tc.project, got, tc.want)
		}
	}
}

func TestFormatURL(t *testing.T) {
	if got := formatURL("[2001:db8::1]", 443, true); got != "https://[2001:db8::1]" {
		t.Fatalf("formatURL() = %q", got)
	}
	if got := formatURL("example.com", 8080, false); got != "http://example.com:8080" {
		t.Fatalf("formatURL() = %q", got)
	}
}

func TestGetFQDN_FallsBackToHostname(t *testing.T) {
	t.Setenv("DOMAIN", "")
	t.Setenv("HOSTNAME", "")
	t.Setenv("DOMAIN", "")
	t.Setenv("HOSTNAME", "")
	got := GetFQDN("qurvynex", false)
	if got == "localhost" {
		t.Fatal("unresolved FQDN must not become localhost")
	}
}

func TestIsLoopback(t *testing.T) {
	cases := map[string]bool{
		"localhost":   true,
		"127.0.0.1":   true,
		"::1":         true,
		"example.com": false,
		"8.8.8.8":     false,
	}
	for host, want := range cases {
		if got := isLoopback(host); got != want {
			t.Errorf("isLoopback(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestIsDevTLD(t *testing.T) {
	cases := []struct {
		host        string
		projectName string
		want        bool
	}{
		{"qurvynex", "qurvynex", true},
		{"app.qurvynex", "qurvynex", true},
		{"foo.local", "qurvynex", true},
		{"foo.test", "qurvynex", true},
		{"foo.internal", "qurvynex", true},
		{"example.com", "qurvynex", false},
		{"api.example.com", "qurvynex", false},
		{"LOCALHOST", "qurvynex", true},
	}
	for _, c := range cases {
		if got := IsDevTLD(c.host, c.projectName); got != c.want {
			t.Errorf("IsDevTLD(%q, %q) = %v, want %v", c.host, c.projectName, got, c.want)
		}
	}
}

func TestLookupPublicIPFallsThroughUntilBareAddressOnHTTP200(t *testing.T) {
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.Path)
		switch r.URL.Path {
		case "/refused":
			w.WriteHeader(http.StatusForbidden)
		case "/invalid":
			_, _ = w.Write([]byte("your address is 8.8.8.8"))
		case "/valid":
			_, _ = w.Write([]byte("8.8.8.8\n"))
		}
	}))
	defer server.Close()

	got, err := lookupPublicIP(context.Background(), "tcp4", []string{server.URL + "/refused", server.URL + "/invalid", server.URL + "/valid"}, server.Client())
	if err != nil {
		t.Fatalf("lookupPublicIP: %v", err)
	}
	if got.String() != "8.8.8.8" {
		t.Fatalf("address = %q, want 8.8.8.8", got)
	}
	if want := []string{"/refused", "/invalid", "/valid"}; !reflect.DeepEqual(requests, want) {
		t.Fatalf("requests = %v, want %v", requests, want)
	}
}

func TestLookupPublicIPRejectsWrongAddressFamily(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wrong-family" {
			_, _ = w.Write([]byte("2606:4700::1111"))
			return
		}
		_, _ = w.Write([]byte("8.8.8.8"))
	}))
	defer server.Close()

	got, err := lookupPublicIP(context.Background(), "tcp4", []string{server.URL + "/wrong-family", server.URL + "/valid"}, server.Client())
	if err != nil || !got.Equal(net.ParseIP("8.8.8.8")) {
		t.Fatalf("lookupPublicIP = %v, %v; want 8.8.8.8", got, err)
	}
}

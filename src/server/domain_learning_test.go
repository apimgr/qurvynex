package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/apimgr/shortner/src/config"
)

func TestDomainLearningRequiresTrustedProxySamples(t *testing.T) {
	t.Setenv("DOMAIN", "")
	r := NewProxyResolver(nil)
	r.ConfigureDomainLearning(config.URLDetection{
		Learning: true, MinSamples: 3, SampleWindow: "5m", LiveReload: true,
	}, false, "shortner", nil)

	for _, host := range []string{"one.example.com", "www.example.com", "api.example.com"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "127.0.0.1:1234"
		req.Host = "internal"
		req.Header.Set("X-Forwarded-Host", host)
		r.GetURLVars(req)
	}
	if !r.domainLearning.AllowsHost("other.example.com", nil) {
		t.Fatal("expected trusted observations to infer the example.com wildcard")
	}
	if !r.IsKnownCORSOrigin("https://other.example.com") {
		t.Fatal("expected inferred wildcard to be added to dynamic CORS origins")
	}

	untrusted := httptest.NewRequest(http.MethodGet, "/", nil)
	untrusted.RemoteAddr = "8.8.8.8:1234"
	untrusted.Header.Set("X-Forwarded-Host", "evil.example.net")
	r.GetURLVars(untrusted)
	if r.domainLearning.AllowsHost("other.example.net", nil) {
		t.Fatal("untrusted proxy headers must not influence domain learning")
	}
}

func TestDomainLearningHonorsExplicitDomainAndWindow(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	r := NewProxyResolver(nil)
	r.ConfigureDomainLearning(config.URLDetection{
		Learning: true, MinSamples: 2, SampleWindow: "1ms", LiveReload: true,
	}, false, "shortner", nil)

	r.observeTrustedURL("api.example.com", "https", "443")
	if !r.domainLearning.AllowsHost("api.example.com", []string{"example.com"}) {
		t.Fatal("expected a valid subdomain of the explicit domain to be learned")
	}
	if r.domainLearning.AllowsHost("other.invalid", []string{"example.com"}) {
		t.Fatal("expected unrelated host to remain disallowed")
	}
	time.Sleep(5 * time.Millisecond)
	if r.domainLearning.AllowsHost("api.example.com", []string{"example.com"}) {
		t.Fatal("expected learned subdomain to expire after the sample window")
	}
}

func TestExplicitDomainsInferWildcardImmediately(t *testing.T) {
	t.Setenv("DOMAIN", "")
	r := NewProxyResolver(nil)
	r.ConfigureDomainLearning(config.URLDetection{
		Learning: true, MinSamples: 100, SampleWindow: "5m", LiveReload: true,
	}, false, "shortner", nil)
	if !r.domainLearning.AllowsHost("other.example.com", []string{"example.com", "api.example.com"}) {
		t.Fatal("expected same-base explicit domains to infer a wildcard without samples")
	}
}

func TestLearnedRequestHostDoesNotChangeStartupOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "")
	r := NewProxyResolver(nil)
	r.ConfigureDomainLearning(config.URLDetection{
		Learning: true, MinSamples: 1, SampleWindow: "5m", LiveReload: true,
	}, false, "shortner", nil)
	r.SetStartupOrigin("https", "configured.example.net", "443", "")
	r.observeTrustedURL("learned.example.com", "https", "443")

	if got, ok := r.BuildStartupURL("/server/security/report"); !ok || got != "https://configured.example.net/server/security/report" {
		t.Fatalf("learned request host changed startup origin: %q, %v", got, ok)
	}
}

func TestDomainLearningBoundsStoredHosts(t *testing.T) {
	t.Setenv("DOMAIN", "")
	r := NewProxyResolver(nil)
	r.ConfigureDomainLearning(config.URLDetection{
		Learning: true, MinSamples: 3, SampleWindow: "5m", LiveReload: true,
	}, false, "shortner", nil)
	for i := 0; i < maxLearnedDomains+1; i++ {
		r.observeTrustedURL(fmt.Sprintf("host%03d.example.com", i), "https", "443")
	}
	if got := len(r.domainLearning.learned); got > maxLearnedDomains {
		t.Fatalf("stored learned hosts = %d, want at most %d", got, maxLearnedDomains)
	}
}

func TestDomainLearningExpiresCountsWithinSampleWindow(t *testing.T) {
	t.Setenv("DOMAIN", "")
	r := NewProxyResolver(nil)
	r.ConfigureDomainLearning(config.URLDetection{
		Learning: true, MinSamples: 3, SampleWindow: "5m", LiveReload: true,
	}, false, "shortner", nil)
	r.observeTrustedURL("one.example.com", "https", "443")
	r.observeTrustedURL("one.example.com", "https", "443")
	r.domainLearning.mu.Lock()
	sample := r.domainLearning.learned["one.example.com"]
	for i := range sample.timestamps {
		sample.timestamps[i] = time.Now().Add(-10 * time.Minute)
	}
	r.domainLearning.learned["one.example.com"] = sample
	r.domainLearning.mu.Unlock()

	r.observeTrustedURL("one.example.com", "https", "443")
	if got := len(r.domainLearning.learned["one.example.com"].timestamps); got != 1 {
		t.Fatalf("in-window sample count = %d, want 1", got)
	}
	if r.domainLearning.wildcard != "" {
		t.Fatalf("stale samples inferred wildcard %q", r.domainLearning.wildcard)
	}
}

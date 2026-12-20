package blocklist

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/qurvynex/src/config"
)

func TestParseIPFeedSkipsUnsafeRanges(t *testing.T) {
	got, skipped, err := parseFeed("# comment\n203.0.113.4\n198.51.100.0/24 note\n10.0.0.0/8\ninvalid\n", "ip")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || skipped != 2 {
		t.Fatalf("entries=%d skipped=%d, want 2 and 2", len(got), skipped)
	}
}

func TestParseIPFeedSkipsConfiguredTrustedProxyNetworks(t *testing.T) {
	got, skipped, err := parseFeed("198.51.100.0/24\n203.0.113.0/24\n", "ip", "198.51.100.12")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || skipped != 1 {
		t.Fatalf("entries=%d skipped=%d, want 1 and 1", len(got), skipped)
	}
}

func TestDomainNormalizationAndWildcardMatching(t *testing.T) {
	feed, skipped, err := parseFeed("example.com\n*.bad.example\n*.com\n192.0.2.1\nok.example/path\n", "domain")
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 3 {
		t.Fatalf("skipped = %d, want 3", skipped)
	}
	m := &Manager{sources: []Source{{ID: "domains", Type: "domain"}}, data: snapshot{entries: map[string][]entry{"domains": feed}}}
	if got := m.MatchDomain("www.bad.example"); got != "domains" {
		t.Fatalf("subdomain match = %q", got)
	}
	if got := m.MatchDomain("bad.example"); got != "" {
		t.Fatalf("wildcard matched apex: %q", got)
	}
	if got := m.MatchDomain("example.com."); got != "domains" {
		t.Fatalf("normalized exact match = %q", got)
	}
}

func TestIPMatchingAndFreshnessStatus(t *testing.T) {
	_, network, _ := net.ParseCIDR("198.51.100.0/24")
	now := time.Now().UTC().Add(-maxAge - time.Minute)
	m := &Manager{sources: []Source{{ID: "feed", Type: "ip"}}, data: snapshot{
		entries: map[string][]entry{"feed": {{network: network}}},
		stats:   map[string]Stats{"feed": {Loaded: 1, Updated: now, Status: "ok"}},
	}}
	if got := m.MatchIP("198.51.100.25"); got != "feed" {
		t.Fatalf("IP match = %q", got)
	}
	if got := m.MatchIP("203.0.113.1"); got != "" {
		t.Fatalf("unexpected IP match = %q", got)
	}
	if got := m.Status()["feed"].Status; got != "degraded" {
		t.Fatalf("status = %q, want degraded", got)
	}
}

func TestSummaryContainsCountsOnly(t *testing.T) {
	manager, err := Open(t.TempDir(), config.Blocklists{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	summary := manager.Summary()
	if len(summary.Sources) != 1 || summary.Sources[0].ID != "firehol_level1" {
		t.Fatalf("sources = %#v, want the configured source summary", summary.Sources)
	}
	if summary.TotalRules != 0 || summary.Sources[0].RuleCount != 0 {
		t.Fatalf("empty-feed rule counts = %#v, want zero", summary)
	}
	encoded, err := json.Marshal(summary)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "entries") || fields["rules"] != nil {
		t.Fatalf("summary exposed rule data: %s", encoded)
	}
}

func TestOpenRetainsBuiltinWhenExtraSourcesDisabled(t *testing.T) {
	falseValue := false
	m, err := Open(t.TempDir(), config.Blocklists{Enabled: true, ExtraSources: []config.BlocklistSource{{ID: "off", Type: "ip", URL: "https://example.test/feed", Enabled: &falseValue}}})
	if err != nil {
		t.Fatal(err)
	}
	sources := m.Sources()
	if len(sources) != 1 || sources[0].ID != "firehol_level1" {
		t.Fatalf("sources = %+v", sources)
	}
}

func TestUpdateAndMatchRequest(t *testing.T) {
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write([]byte("blocked.example\n"))
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	m, err := Open(dir, config.Blocklists{})
	if err != nil {
		t.Fatal(err)
	}
	m.sources = []Source{{ID: "domains", Type: "domain", URL: server.URL, Enabled: true}}
	if err := m.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "domains.last_updated")); err != nil {
		t.Fatalf("per-source update timestamp missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".last_updated")); !os.IsNotExist(err) {
		t.Fatalf("shared update timestamp still exists: %v", err)
	}
	bodyText := "email=user%40blocked.example&url=https%3A%2F%2Fok.example"
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(bodyText))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if got, err := m.MatchRequest(req); err != nil || got != "domains" {
		t.Fatalf("MatchRequest() = %q, %v", got, err)
	}
	body, err := io.ReadAll(req.Body)
	if err != nil || string(body) != bodyText {
		t.Fatalf("request body was not restored: %q, %v", body, err)
	}
	status = http.StatusInternalServerError
	if err := m.Update(context.Background()); err == nil {
		t.Fatal("Update() succeeded after feed server error")
	}
	if got := m.MatchDomain("blocked.example"); got != "domains" {
		t.Fatalf("last known good feed lost after failure: %q", got)
	}
}

func TestLoadCachedUsesPerSourceFreshnessMarkers(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	for _, id := range []string{"fresh", "stale"} {
		if err := os.WriteFile(filepath.Join(dir, id+".txt"), []byte("203.0.113.7\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, ".last_updated"), []byte(now.Format(time.RFC3339)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fresh.last_updated"), []byte(now.Format(time.RFC3339)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stale.last_updated"), []byte(now.Add(-maxAge-time.Minute).Format(time.RFC3339)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Manager{
		dir:     dir,
		sources: []Source{{ID: "fresh", Type: "ip"}, {ID: "stale", Type: "ip"}},
		data:    snapshot{entries: make(map[string][]entry), stats: make(map[string]Stats)},
	}
	m.loadCached()
	if got := m.Status()["fresh"].Status; got != "ok" {
		t.Errorf("fresh source status = %q, want ok", got)
	}
	if got := m.Status()["stale"].Status; got != "degraded" {
		t.Errorf("stale source status = %q, want degraded", got)
	}
}

func TestLoadCachedWithoutPerSourceTimestampIsDegraded(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "feed.txt"), []byte("203.0.113.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Manager{
		dir:     dir,
		sources: []Source{{ID: "feed", Type: "ip"}},
		data:    snapshot{entries: make(map[string][]entry), stats: make(map[string]Stats)},
	}
	m.loadCached()
	stats := m.Status()["feed"]
	if stats.Status != "degraded" || !stats.Updated.IsZero() {
		t.Errorf("source status = %+v, want loaded but degraded without a timestamp", stats)
	}
}

func TestParseHostsFormatUsesOnlyAddressColumn(t *testing.T) {
	got, skipped, err := parseFeedFormat("203.0.113.7 host.example alias.example # note\n127.0.0.1 localhost\n2001:db8::7 host6.example\n", "ip", "hosts")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || skipped != 1 {
		t.Fatalf("parseFeedFormat() entries/skipped = %d/%d, want 2/1", len(got), skipped)
	}
}

func TestParseHostsFormatRejectsDomainSource(t *testing.T) {
	if _, _, err := parseFeedFormat("example.com host", "domain", "hosts"); err == nil {
		t.Fatal("parseFeedFormat(hosts, domain) error = nil, want error")
	}
}

func TestReadFeedBodyEnforcesTransferredAndExpandedLimits(t *testing.T) {
	var encoded bytes.Buffer
	writer := gzip.NewWriter(&encoded)
	if _, err := writer.Write([]byte(strings.Repeat("x", 32))); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := readFeedBody(bytes.NewReader(encoded.Bytes()), "gzip", int64(encoded.Len()), 32); err != nil {
		t.Fatalf("readFeedBody() at limits: %v", err)
	}
	if _, err := readFeedBody(bytes.NewReader(encoded.Bytes()), "gzip", int64(encoded.Len()-1), 32); !errors.Is(err, errFeedTooLarge) {
		t.Fatalf("compressed limit error = %v, want too_large", err)
	}
	if _, err := readFeedBody(bytes.NewReader(encoded.Bytes()), "gzip", int64(encoded.Len()), 31); !errors.Is(err, errFeedTooLarge) {
		t.Fatalf("expanded limit error = %v, want too_large", err)
	}
}

package geoip

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apimgr/shortner/src/config"
	"github.com/apimgr/shortner/src/health"
	"github.com/oschwald/maxminddb-golang"
)

func allDBs() config.GeoIPDatabases {
	return config.GeoIPDatabases{ASN: true, Country: true, City: true}
}

func TestInfoReportsOnlyLoadedMetadata(t *testing.T) {
	manager := Open(t.TempDir(), true, allDBs())
	if got := manager.Info(); len(got.Databases) != 0 {
		t.Fatalf("Info() for empty data directory = %#v, want no database metadata", got)
	}
	if got := (*Manager)(nil).Info(); len(got.Databases) != 0 {
		t.Fatalf("Info() on nil manager = %#v, want empty metadata", got)
	}
}

func TestDatasetStatusDegradesWithoutDataAndOnFailedUpdates(t *testing.T) {
	dir := t.TempDir()
	manager := Open(dir, true, allDBs())
	if got := manager.DatasetStatus("country"); got != "degraded" {
		t.Fatalf("missing dataset status = %q, want degraded", got)
	}
	if got := manager.DatasetStatus("unknown"); got != "error" {
		t.Fatalf("unknown dataset status = %q, want error", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "country.last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(updateFailureMarker(dir, countryFile), []byte("failed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager.mu.Lock()
	manager.country = &maxminddb.Reader{}
	manager.mu.Unlock()
	if got := manager.DatasetStatus("country"); got != "degraded" {
		t.Fatalf("failed update status = %q, want degraded despite fresh timestamp", got)
	}
}

func TestRegisterHealthAddsOnlyConfiguredDatabases(t *testing.T) {
	manager := Open(t.TempDir(), true, config.GeoIPDatabases{City: true})
	registry := health.NewRegistry()
	manager.RegisterHealth(registry)
	checks := registry.Checks()
	if len(checks) != 2 || checks[0].Key != "geoip_city_ipv4" || checks[1].Key != "geoip_city_ipv6" {
		t.Fatalf("registered checks = %+v, want independent configured city databases", checks)
	}
	if checks[0].Status() != "degraded" || checks[1].Status() != "degraded" {
		t.Fatalf("missing GeoIP dataset statuses = %q and %q, want degraded", checks[0].Status(), checks[1].Status())
	}
}

func TestPartialDatasetUpdateDegradesOnlyFailedDataset(t *testing.T) {
	dir := t.TempDir()
	manager := &Manager{
		enabled: true,
		dir:     dir,
		dbs:     config.GeoIPDatabases{ASN: true, Country: true},
		asn:     &maxminddb.Reader{},
		country: &maxminddb.Reader{},
	}

	err := updateDatasets(dir, []string{asnFile, countryFile}, func(name string) error {
		if name == asnFile {
			return nil
		}
		return errors.New("offline test update failure")
	})
	if err == nil {
		t.Fatal("updateDatasets() error = nil, want failed country update")
	}
	updatedData, err := os.ReadFile(filepath.Join(dir, "asn.last_updated"))
	if err != nil {
		t.Fatal(err)
	}
	updated, err := time.Parse(time.RFC3339, strings.TrimSpace(string(updatedData)))
	if err != nil {
		t.Fatalf("updated timestamp parse error = %v", err)
	}
	if time.Since(updated) > 21*24*time.Hour {
		t.Fatalf("ASN timestamp was not refreshed after successful update: %s", updated)
	}
	if got := manager.DatasetStatus("asn"); got != "ok" {
		t.Errorf("successful ASN dataset status = %q, want ok", got)
	}
	if got := manager.DatasetStatus("country"); got != "degraded" {
		t.Errorf("failed country dataset status = %q, want degraded", got)
	}
}

func TestCityDatasetStatusesAreIndependent(t *testing.T) {
	dir := t.TempDir()
	manager := &Manager{
		enabled: true,
		dir:     dir,
		dbs:     config.GeoIPDatabases{City: true},
		cityV4:  &maxminddb.Reader{},
		cityV6:  &maxminddb.Reader{},
	}
	if err := os.WriteFile(filepath.Join(dir, "city_ipv4.last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "city_ipv6.last_updated"), []byte(time.Now().UTC().Add(-22*24*time.Hour).Format(time.RFC3339)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := manager.DatasetStatus("city_ipv4"); got != "ok" {
		t.Errorf("IPv4 city status = %q, want ok", got)
	}
	if got := manager.DatasetStatus("city_ipv6"); got != "degraded" {
		t.Errorf("IPv6 city status = %q, want degraded", got)
	}
}

func TestOpenMissingFilesFailsOpen(t *testing.T) {
	dir := t.TempDir()
	m := Open(dir, true, allDBs())
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("closing GeoIP manager: %v", err)
		}
	})

	ip := net.ParseIP("203.0.113.1")
	result := m.Lookup(ip)
	if result != (Result{}) {
		t.Errorf("Lookup() with no databases on disk = %+v, want zero Result", result)
	}
}

func TestOpenDisabledNeverLooksUp(t *testing.T) {
	dir := t.TempDir()
	m := Open(dir, false, allDBs())
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("closing GeoIP manager: %v", err)
		}
	})

	if got := m.Lookup(net.ParseIP("8.8.8.8")); got != (Result{}) {
		t.Errorf("disabled Manager.Lookup() = %+v, want zero Result", got)
	}
}

func TestLookupSkipsPrivateAndLoopback(t *testing.T) {
	dir := t.TempDir()
	m := Open(dir, true, allDBs())
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("closing GeoIP manager: %v", err)
		}
	})

	for _, addr := range []string{"127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1", "::1", "fc00::1"} {
		ip := net.ParseIP(addr)
		if ip == nil {
			t.Fatalf("net.ParseIP(%q) = nil", addr)
		}
		if got := m.Lookup(ip); got != (Result{}) {
			t.Errorf("Lookup(%s) = %+v, want zero Result (private/loopback must never be looked up)", addr, got)
		}
	}
}

func TestLookupNilIP(t *testing.T) {
	dir := t.TempDir()
	m := Open(dir, true, allDBs())
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})

	if got := m.Lookup(nil); got != (Result{}) {
		t.Errorf("Lookup(nil) = %+v, want zero Result", got)
	}
}

func TestReloadAndClose(t *testing.T) {
	dir := t.TempDir()
	m := Open(dir, true, allDBs())
	m.Reload()
	if err := m.Close(); err != nil {
		t.Errorf("Close() error = %v", err)
	}
	// Reload on a disabled manager is a no-op, not a panic.
	disabled := Open(dir, false, allDBs())
	disabled.Reload()
	_ = disabled.Close()
}

func TestIsBlocked(t *testing.T) {
	tests := []struct {
		name    string
		country string
		deny    []string
		allow   []string
		want    bool
	}{
		{"both empty allows everything", "CN", nil, nil, false},
		{"deny list blocks match", "CN", []string{"CN", "RU"}, nil, true},
		{"deny list allows non-match", "US", []string{"CN", "RU"}, nil, false},
		{"allow list allows match", "US", nil, []string{"US", "CA"}, false},
		{"allow list blocks non-match", "CN", nil, []string{"US", "CA"}, true},
		{"allow wins when both set", "CN", []string{"US"}, []string{"CN"}, false},
		{"allow wins when both set and blocks", "RU", []string{"US"}, []string{"CN"}, true},
		{"case insensitive", "cn", []string{"CN"}, nil, true},
		{"empty country code never blocked", "", []string{"CN"}, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsBlocked(tt.country, tt.deny, tt.allow); got != tt.want {
				t.Errorf("IsBlocked(%q, %v, %v) = %v, want %v", tt.country, tt.deny, tt.allow, got, tt.want)
			}
		})
	}
}

func TestExpectedDatabaseTypes(t *testing.T) {
	tests := map[string]string{
		asnFile: "ASN (compat=GeoLite2-ASN)", countryFile: "Country (compat=GeoLite2-Country)",
		cityV4File: "city ipv4", cityV6File: "city ipv6",
	}
	for name, want := range tests {
		got, ok := expectedDatabaseType(name)
		if !ok || got != want {
			t.Errorf("expectedDatabaseType(%q) = %q, %v; want %q, true", name, got, ok, want)
		}
	}
	if _, ok := expectedDatabaseType("unknown.mmdb"); ok {
		t.Error("expectedDatabaseType accepted an unknown database")
	}
}

func TestValidMetadata(t *testing.T) {
	valid := maxminddb.Metadata{
		DatabaseType: "ASN (compat=GeoLite2-ASN)", BuildEpoch: uint(time.Now().Unix()),
		NodeCount: 1, RecordSize: 24,
	}
	if !validMetadata(valid, "ASN (compat=GeoLite2-ASN)") {
		t.Fatal("valid MMDB metadata was rejected")
	}
	tests := []struct {
		name string
		edit func(*maxminddb.Metadata)
	}{
		{"wrong database type", func(m *maxminddb.Metadata) { m.DatabaseType = "city ipv4" }},
		{"missing build epoch", func(m *maxminddb.Metadata) { m.BuildEpoch = 0 }},
		{"future build epoch", func(m *maxminddb.Metadata) { m.BuildEpoch = uint(time.Now().Add(48 * time.Hour).Unix()) }},
		{"missing node count", func(m *maxminddb.Metadata) { m.NodeCount = 0 }},
		{"invalid record size", func(m *maxminddb.Metadata) { m.RecordSize = 16 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			metadata := valid
			tt.edit(&metadata)
			if validMetadata(metadata, "ASN (compat=GeoLite2-ASN)") {
				t.Error("invalid MMDB metadata was accepted")
			}
		})
	}
}

func TestInstallInvalidMMDBPreservesExistingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, asnFile)
	lastGood := []byte("last known good database")
	if err := os.WriteFile(path, lastGood, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := installMMDB(dir, asnFile, []byte("invalid update")); err == nil {
		t.Fatal("installMMDB() error = nil, want invalid MMDB error")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(lastGood) {
		t.Errorf("existing database = %q, want preserved contents %q", got, lastGood)
	}
}

// TestDownload exercises failure paths without depending on third-party MMDB
// assets. It also verifies downloads do not request upstream checksum files.
func TestDownload(t *testing.T) {
	var mu sync.Mutex
	var requested []string
	mux := http.NewServeMux()
	mux.HandleFunc("/origin-asn.mmdb", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requested = append(requested, r.URL.Path)
		mu.Unlock()
		_, _ = w.Write([]byte("not a real mmdb file"))
	})
	mux.HandleFunc("/missing", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requested = append(requested, r.URL.Path)
		mu.Unlock()
		http.NotFound(w, r)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requested = append(requested, r.URL.Path)
		mu.Unlock()
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	origURLs := downloadURLs
	defer func() { downloadURLs = origURLs }()

	t.Run("invalid MMDB is rejected without checksum request", func(t *testing.T) {
		downloadURLs = map[string]string{asnFile: srv.URL + "/origin-asn.mmdb"}
		dir := t.TempDir()
		err := Download(context.Background(), dir, config.GeoIPDatabases{ASN: true})
		if err == nil {
			t.Fatal("Download() error = nil, want an error for invalid MMDB content")
		}
		if _, statErr := os.Stat(filepath.Join(dir, asnFile)); statErr == nil {
			t.Error("invalid download was installed into dir; want it left absent")
		}
		if _, statErr := os.Stat(updateFailureMarker(dir, asnFile)); statErr != nil {
			t.Errorf("failed-update marker stat error = %v, want marker", statErr)
		}
		mu.Lock()
		got := append([]string(nil), requested...)
		mu.Unlock()
		if len(got) != 1 || got[0] != "/origin-asn.mmdb" {
			t.Errorf("HTTP requests = %v, want one MMDB request without a checksum request", got)
		}
	})

	t.Run("404 propagates as an error", func(t *testing.T) {
		downloadURLs = map[string]string{countryFile: srv.URL + "/missing"}
		dir := t.TempDir()
		err := Download(context.Background(), dir, config.GeoIPDatabases{Country: true})
		if err == nil {
			t.Fatal("Download() error = nil, want an error for 404 response")
		}
	})

	t.Run("no databases enabled is a no-op", func(t *testing.T) {
		dir := t.TempDir()
		if err := Download(context.Background(), dir, config.GeoIPDatabases{}); err != nil {
			t.Errorf("Download() with nothing enabled error = %v, want nil", err)
		}
	})

	t.Run("unknown filename has no URL", func(t *testing.T) {
		downloadURLs = map[string]string{}
		dir := t.TempDir()
		err := Download(context.Background(), dir, config.GeoIPDatabases{ASN: true})
		if err == nil {
			t.Fatal("Download() error = nil, want an error for a filename with no configured URL")
		}
	})
}

// Package geoip provides IP-to-location lookups backed by sapics/ip-location-db
// MMDB files, per AI.md PART 19 "GeoIP". Databases are never embedded in the
// binary — they are downloaded on first run and kept updated by the
// scheduler's geoip_update task (AI.md PART 18).
//
// GeoIP is a risk signal only, never a sole access-control gate (AI.md PART
// 19 "GeoIP Is a Risk Signal"): every lookup fails open — a missing,
// corrupt, or not-yet-downloaded database returns a zero Result instead of
// an error, and callers must never block a request solely because a lookup
// failed.
package geoip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"

	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/health"
)

// Filenames, per AI.md PART 19 "Database Sources (ip-location-db)".
const (
	asnFile     = "origin-asn.mmdb"
	countryFile = "user-country.mmdb"
	cityV4File  = "dbip-city-ipv4.mmdb"
	cityV6File  = "dbip-city-ipv6.mmdb"
)

// downloadURLs maps each on-disk filename to its GitHub release source, per
// AI.md PART 19's "Database Sources" table.
var downloadURLs = map[string]string{
	asnFile:     "https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn.mmdb",
	countryFile: "https://github.com/sapics/ip-location-db/releases/download/latest/user-country.mmdb",
	cityV4File:  "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv4.mmdb",
	cityV6File:  "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv6.mmdb",
}

// Result is a single IP lookup's combined ASN/Country/City data. Every
// field is the zero value when its backing database is unavailable, private
// IPs are never looked up, or the address had no match.
type Result struct {
	CountryCode string
	City        string
	Region      string
	PostalCode  string
	Latitude    float64
	Longitude   float64
	Timezone    string
	ASN         uint
	ASOrg       string
}

// DatabaseMetadata is the public-safe metadata cached for one loaded MMDB.
type DatabaseMetadata struct {
	File         string `json:"file"`
	DatabaseType string `json:"database_type"`
	BuildEpoch   uint   `json:"build_epoch"`
	Size         int64  `json:"size"`
}

// DatabaseInfo is the metadata summary for the currently loaded MMDB files.
type DatabaseInfo struct {
	Databases []DatabaseMetadata `json:"databases"`
}

// countryRecord/cityRecord/asnRecord mirror the ip-location-db field tables
// in AI.md PART 19. Field names/types match the mmdb schema, decoded
// directly by maxminddb (NOT the incompatible geoip2-golang decoder).
type countryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

type cityRecord struct {
	City        string  `maxminddb:"city"`
	CountryCode string  `maxminddb:"country_code"`
	State1      string  `maxminddb:"state1"`
	State2      string  `maxminddb:"state2"`
	Postcode    string  `maxminddb:"postcode"`
	Latitude    float64 `maxminddb:"latitude"`
	Longitude   float64 `maxminddb:"longitude"`
	Timezone    string  `maxminddb:"timezone"`
}

type asnRecord struct {
	ASN   uint   `maxminddb:"autonomous_system_number"`
	ASOrg string `maxminddb:"autonomous_system_organization"`
}

// Manager holds the currently open MMDB readers and serves lookups. All
// methods are safe for concurrent use; Reload swaps readers atomically
// under a write lock so in-flight lookups never see a half-closed reader.
type Manager struct {
	mu      sync.RWMutex
	dir     string
	enabled bool
	dbs     config.GeoIPDatabases

	asn     *maxminddb.Reader
	country *maxminddb.Reader
	cityV4  *maxminddb.Reader
	cityV6  *maxminddb.Reader
}

// Open builds a Manager and loads whichever configured MMDB files already
// exist in dir. Per the fail-open rule, a missing or unreadable file is
// silently skipped (that category's lookups simply return zero values)
// rather than returning an error — the caller should still call Download
// afterward (e.g. on first run) to populate dir.
func Open(dir string, enabled bool, dbs config.GeoIPDatabases) *Manager {
	m := &Manager{dir: dir, enabled: enabled, dbs: dbs}
	if enabled {
		m.loadAll()
	}
	return m
}

// loadAll (re)opens every enabled database file that exists on disk,
// closing any previously open reader first.
func (m *Manager) loadAll() {
	m.mu.Lock()
	defer m.mu.Unlock()

	closeAndClear(&m.asn)
	closeAndClear(&m.country)
	closeAndClear(&m.cityV4)
	closeAndClear(&m.cityV6)

	if m.dbs.ASN {
		m.asn = openIfExists(filepath.Join(m.dir, asnFile))
	}
	if m.dbs.Country {
		m.country = openIfExists(filepath.Join(m.dir, countryFile))
	}
	if m.dbs.City {
		m.cityV4 = openIfExists(filepath.Join(m.dir, cityV4File))
		m.cityV6 = openIfExists(filepath.Join(m.dir, cityV6File))
	}
}

func closeAndClear(r **maxminddb.Reader) {
	if *r != nil {
		_ = (*r).Close()
		*r = nil
	}
}

func openIfExists(path string) *maxminddb.Reader {
	reader, err := openValidatedMMDB(path, filepath.Base(path))
	if err != nil {
		return nil
	}
	return reader
}

// Reload closes and reopens every database file, picking up any datasets
// installed by Download, including successful files from a partial update.
func (m *Manager) Reload() {
	if !m.enabled {
		return
	}
	m.loadAll()
}

// Close releases every open database file. Safe to call on a Manager with
// no databases loaded.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	closeAndClear(&m.asn)
	closeAndClear(&m.country)
	closeAndClear(&m.cityV4)
	closeAndClear(&m.cityV6)
	return nil
}

// DatasetStatus reports whether a configured dataset was loaded and fresh.
func (m *Manager) DatasetStatus(name string) string {
	if m == nil || !m.enabled {
		return ""
	}
	m.mu.RLock()
	loaded := false
	switch name {
	case "asn":
		loaded = !m.dbs.ASN || m.asn != nil
	case "country":
		loaded = !m.dbs.Country || m.country != nil
	case "city_ipv4":
		loaded = !m.dbs.City || m.cityV4 != nil
	case "city_ipv6":
		loaded = !m.dbs.City || m.cityV6 != nil
	default:
		m.mu.RUnlock()
		return "error"
	}
	dir := m.dir
	m.mu.RUnlock()
	if !loaded {
		return "degraded"
	}
	filename, ok := datasetFile(name)
	if !ok {
		return "error"
	}
	if _, err := os.Stat(updateFailureMarker(dir, filename)); err == nil || !errors.Is(err, os.ErrNotExist) {
		return "degraded"
	}
	data, err := os.ReadFile(filepath.Join(dir, name+".last_updated"))
	updated, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
	if errors.Is(err, os.ErrNotExist) {
		return "degraded"
	}
	if err != nil || parseErr != nil || updated.After(time.Now().Add(time.Minute)) {
		return "degraded"
	}
	if time.Since(updated) > 21*24*time.Hour {
		return "degraded"
	}
	return "ok"
}

// Info returns metadata for loaded databases without exposing database data.
func (m *Manager) Info() DatabaseInfo {
	result := DatabaseInfo{Databases: make([]DatabaseMetadata, 0, 4)}
	if m == nil || !m.enabled {
		return result
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, dataset := range []struct {
		file   string
		reader *maxminddb.Reader
	}{{asnFile, m.asn}, {countryFile, m.country}, {cityV4File, m.cityV4}, {cityV6File, m.cityV6}} {
		if dataset.reader == nil {
			continue
		}
		info, err := os.Stat(filepath.Join(m.dir, dataset.file))
		if err != nil {
			continue
		}
		metadata := dataset.reader.Metadata
		result.Databases = append(result.Databases, DatabaseMetadata{
			File: dataset.file, DatabaseType: metadata.DatabaseType,
			BuildEpoch: metadata.BuildEpoch, Size: info.Size(),
		})
	}
	return result
}

// RegisterHealth adds one fail-open check for each enabled GeoIP database.
func (m *Manager) RegisterHealth(registry *health.Registry) {
	if m == nil || registry == nil || !m.enabled {
		return
	}
	m.mu.RLock()
	dbs := m.dbs
	m.mu.RUnlock()
	for _, dataset := range []struct {
		name    string
		enabled bool
	}{{"asn", dbs.ASN}, {"country", dbs.Country}, {"city_ipv4", dbs.City}, {"city_ipv6", dbs.City}} {
		if !dataset.enabled {
			continue
		}
		name := dataset.name
		registry.Register("geoip_"+name, false, func() string { return m.DatasetStatus(name) })
	}
}

// Lookup returns everything known about ip. Private/loopback addresses
// (RFC 1918, RFC 4193, loopback) are never looked up, per AI.md PART 19
// "Private/internal IPs". A nil ip, a disabled Manager, or a missing/
// corrupt database all fail open to a zero Result rather than an error.
func (m *Manager) Lookup(ip net.IP) Result {
	var out Result
	if ip == nil || !m.enabled || ip.IsLoopback() || ip.IsPrivate() {
		return out
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.country != nil {
		var rec countryRecord
		if err := m.country.Lookup(ip, &rec); err == nil {
			out.CountryCode = rec.Country.ISOCode
		}
	}

	cityReader := m.cityReaderFor(ip)
	if cityReader != nil {
		var rec cityRecord
		if err := cityReader.Lookup(ip, &rec); err == nil {
			out.City = rec.City
			out.Region = firstNonEmpty(rec.State1, rec.State2)
			out.PostalCode = rec.Postcode
			out.Latitude = rec.Latitude
			out.Longitude = rec.Longitude
			out.Timezone = rec.Timezone
		}
	}

	if m.asn != nil {
		var rec asnRecord
		if err := m.asn.Lookup(ip, &rec); err == nil {
			out.ASN = rec.ASN
			out.ASOrg = rec.ASOrg
		}
	}

	return out
}

// CountryAvailable reports whether the country MMDB is currently loaded.
func (m *Manager) CountryAvailable() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.country != nil
}

// cityReaderFor picks the IPv4 or IPv6 city database for ip. Must be called
// with m.mu held (read or write).
func (m *Manager) cityReaderFor(ip net.IP) *maxminddb.Reader {
	if ip.To4() != nil {
		return m.cityV4
	}
	return m.cityV6
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// IsBlocked reports whether countryCode should be blocked under the
// deny/allow lists, per AI.md PART 19 "Country blocking behavior":
// allow_countries wins if both are set; an empty countryCode (lookup
// failed/unavailable) is never blocked (fail open).
func IsBlocked(countryCode string, deny, allow []string) bool {
	if countryCode == "" {
		return false
	}
	if len(allow) > 0 {
		return !containsFold(allow, countryCode)
	}
	if len(deny) > 0 {
		return containsFold(deny, countryCode)
	}
	return false
}

func containsFold(list []string, code string) bool {
	for _, c := range list {
		if len(c) == len(code) && equalFold(c, code) {
			return true
		}
	}
	return false
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'a' <= ca && ca <= 'z' {
			ca -= 'a' - 'A'
		}
		if 'a' <= cb && cb <= 'z' {
			cb -= 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// Download fetches every enabled database into dir, per AI.md PART 19
// "Database Sources (ip-location-db)". Each file is written to a temporary
// path in dir and renamed into place atomically only after a fully
// successful download, so a failed/interrupted download never corrupts an
// existing, working database. Returns the first error encountered but still
// attempts every remaining file (a transient failure on one database
// shouldn't block the others from updating).
func Download(ctx context.Context, dir string, dbs config.GeoIPDatabases) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("geoip: create %s: %w", dir, err)
	}

	var files []string
	if dbs.ASN {
		files = append(files, asnFile)
	}
	if dbs.Country {
		files = append(files, countryFile)
	}
	if dbs.City {
		files = append(files, cityV4File, cityV6File)
	}

	return updateDatasets(dir, files, func(name string) error {
		return downloadOne(ctx, dir, name)
	})
}

func updateDatasets(dir string, files []string, update func(name string) error) error {
	var firstErr error
	for _, name := range files {
		if err := update(name); err != nil {
			if markerErr := os.WriteFile(updateFailureMarker(dir, name), []byte("failed\n"), 0o600); markerErr != nil {
				err = errors.Join(err, fmt.Errorf("geoip: record failed update for %s: %w", name, markerErr))
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := os.Remove(updateFailureMarker(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = fmt.Errorf("geoip: clear failed-update marker for %s: %w", name, err)
		}
		id, ok := databaseID(name)
		if !ok {
			if firstErr == nil {
				firstErr = fmt.Errorf("geoip: no database ID for %s", name)
			}
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, id+".last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600); err != nil {
			markerErr := os.WriteFile(updateFailureMarker(dir, name), []byte("failed\n"), 0o600)
			if firstErr == nil {
				firstErr = errors.Join(fmt.Errorf("geoip: write update timestamp for %s: %w", name, err), markerErr)
			}
		}
	}
	return firstErr
}

// downloadClient is a package-level http.Client so tests can point
// downloadURLs at a local httptest.Server without touching global state
// per request.
var downloadClient = &http.Client{Timeout: 5 * time.Minute}

func downloadOne(ctx context.Context, dir, name string) (resultErr error) {
	url, ok := downloadURLs[name]
	if !ok {
		return fmt.Errorf("geoip: no download URL for %s", name)
	}

	var data []byte
	var downloadErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(250 * time.Millisecond):
			}
		}
		candidate, err := downloadBytes(ctx, url)
		if len(candidate) > 0 {
			data = candidate
		}
		downloadErr = err
		if downloadErr == nil {
			break
		}
	}
	if downloadErr != nil {
		return downloadErr
	}
	if err := installMMDB(dir, name, data); err != nil {
		return err
	}
	return nil
}

func expectedDatabaseType(name string) (string, bool) {
	switch name {
	case asnFile:
		return "ASN (compat=GeoLite2-ASN)", true
	case countryFile:
		return "Country (compat=GeoLite2-Country)", true
	case cityV4File:
		return "city ipv4", true
	case cityV6File:
		return "city ipv6", true
	default:
		return "", false
	}
}

func datasetFiles(name string) []string {
	switch name {
	case "asn":
		return []string{asnFile}
	case "country":
		return []string{countryFile}
	case "city_ipv4":
		return []string{cityV4File}
	case "city_ipv6":
		return []string{cityV6File}
	default:
		return nil
	}
}

func datasetFile(name string) (string, bool) {
	files := datasetFiles(name)
	if len(files) != 1 {
		return "", false
	}
	return files[0], true
}

func updateFailureMarker(dir, name string) string {
	return filepath.Join(dir, ".update_failed_"+name)
}

func databaseID(filename string) (string, bool) {
	switch filename {
	case asnFile:
		return "asn", true
	case countryFile:
		return "country", true
	case cityV4File:
		return "city_ipv4", true
	case cityV6File:
		return "city_ipv6", true
	default:
		return "", false
	}
}

func validMetadata(metadata maxminddb.Metadata, expected string) bool {
	return metadata.DatabaseType == expected && metadata.BuildEpoch > 0 &&
		metadata.BuildEpoch <= uint(time.Now().Add(24*time.Hour).Unix()) &&
		metadata.NodeCount > 0 && metadata.RecordSize >= 24 && metadata.RecordSize <= 32
}

func downloadBytes(ctx context.Context, source string) (body []byte, resultErr error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, fmt.Errorf("geoip: build request: %w", err)
	}
	resp, err := downloadClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("geoip: download: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("geoip: close download response: %w", err))
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("geoip: download: unexpected status %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<30))
	if err != nil {
		return nil, fmt.Errorf("geoip: read download: %w", err)
	}
	return data, nil
}

func installMMDB(dir, name string, data []byte) (resultErr error) {
	tmp, err := os.CreateTemp(dir, name+".download-*")
	if err != nil {
		return fmt.Errorf("geoip: create temp file for %s: %w", name, err)
	}
	tmpPath := tmp.Name()
	defer func() {
		if err := os.Remove(tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("geoip: remove temporary %s: %w", name, err))
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("geoip: write %s: %w", name, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("geoip: close %s: %w", name, err)
	}

	_, ok := expectedDatabaseType(name)
	if !ok {
		return fmt.Errorf("geoip: no expected database type for %s", name)
	}
	// Validate type and structural metadata, then exercise a known public IP
	// lookup before replacing the existing database.
	r, err := openValidatedMMDB(tmpPath, name)
	if err != nil {
		return fmt.Errorf("geoip: downloaded %s validation failed: %w", name, err)
	}
	if err := r.Close(); err != nil {
		return fmt.Errorf("geoip: close validated %s: %w", name, err)
	}

	if err := os.Rename(tmpPath, filepath.Join(dir, name)); err != nil {
		return fmt.Errorf("geoip: install %s: %w", name, err)
	}
	return nil
}

func openValidatedMMDB(path, name string) (*maxminddb.Reader, error) {
	expected, ok := expectedDatabaseType(name)
	if !ok {
		return nil, fmt.Errorf("geoip: no expected database type for %s", name)
	}
	r, err := maxminddb.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open MMDB: %w", err)
	}
	if !validMetadata(r.Metadata, expected) {
		_ = r.Close()
		return nil, fmt.Errorf("invalid MMDB metadata (database_type=%q)", r.Metadata.DatabaseType)
	}
	knownIP := net.ParseIP("8.8.8.8")
	if name == cityV6File {
		knownIP = net.ParseIP("2001:4860:4860::8888")
	}
	var record map[string]interface{}
	if err := r.Lookup(knownIP, &record); err != nil {
		_ = r.Close()
		return nil, fmt.Errorf("known-address lookup failed: %w", err)
	}
	return r, nil
}

package applog

import (
	"strings"
	"testing"
	"time"
)

func TestFormatNginxAndAccessJSON(t *testing.T) {
	stamp := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	entry := AccessLogEntry{
		IP:        "192.0.2.1",
		Time:      stamp,
		Method:    "GET",
		Path:      "/safe\nforged",
		Status:    200,
		Size:      17,
		UserAgent: "client\"name",
		RequestID: "6ba7b810-9dad-41d1-80b4-00c04fd430c8",
		Custom:    "{method} {path} {request_id}",
	}

	nginx := FormatNginx(entry)
	for _, want := range []string{"192.0.2.1", "GET /safe forged HTTP/1.1", "200 17"} {
		if !strings.Contains(nginx, want) {
			t.Errorf("FormatNginx() missing %q in %q", want, nginx)
		}
	}

	accessJSON := FormatAccessJSON(entry)
	for _, want := range []string{`"time":"2026-01-02T03:04:05Z"`, `"path":"/safe\nforged"`, `"ua":"client\"name"`, `"request_id":"6ba7b810-9dad-41d1-80b4-00c04fd430c8"`} {
		if !strings.Contains(accessJSON, want) {
			t.Errorf("FormatAccessJSON() missing %q in %q", want, accessJSON)
		}
	}
	for name, output := range map[string]string{
		"apache": FormatApache(entry), "nginx": FormatNginx(entry),
		"custom": FormatAccessCustom(entry),
	} {
		if !strings.Contains(output, entry.RequestID) {
			t.Errorf("%s access format omitted request ID: %q", name, output)
		}
	}
}

func TestFormatAccessCustomSupportsEveryConfiguredVariable(t *testing.T) {
	entry := AccessLogEntry{
		IP: "192.0.2.10", Time: time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
		Method: "GET", Path: "/search", Query: "q=term", Protocol: "HTTP/2.0",
		Status: 200, Size: 64, Latency: "12ms", LatencyMS: "12.000",
		UserAgent: "test-agent", Referer: "https://example.test/", FQDN: "example.test",
		RequestID: "550e8400-e29b-41d4-a716-446655440000", TLSVersion: "TLS 1.3",
		Country: "US", ASN: "64500",
		Custom: "{time} {date} {datetime} {remote_ip} {method} {path} {query} {status} {bytes} {latency} {latency_ms} {user_agent} {referer} {request_id} {fqdn} {protocol} {tls_version} {country} {asn}",
	}
	got := FormatAccessCustom(entry)
	for _, want := range []string{"q=term", "12ms", "12.000", "example.test", "TLS 1.3", "US", "64500", entry.RequestID} {
		if !strings.Contains(got, want) {
			t.Errorf("FormatAccessCustom() = %q; missing %q", got, want)
		}
	}
}

func TestLevelString(t *testing.T) {
	for level, want := range map[Level]string{
		LevelDebug: "DEBUG",
		LevelInfo:  "INFO",
		LevelWarn:  "WARN",
		LevelError: "ERROR",
		Level(99):  "UNKNOWN",
	} {
		if got := level.String(); got != want {
			t.Errorf("Level(%d).String() = %q, want %q", level, got, want)
		}
	}
}

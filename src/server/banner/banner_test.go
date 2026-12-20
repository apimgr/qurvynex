package banner

import (
	"strings"
	"testing"
	"time"
)

func TestServerBannerMapsSpecificationLines(t *testing.T) {
	banner := serverBanner(ServerBannerInfo{
		AppName:         "Qurvynex",
		Version:         "1.2.3",
		AppMode:         "debug [debugging]",
		StartupDatetime: "December 04, 2026 at 18:19:15 EST",
		URLs:            []string{"https://short.example"},
		OnionURL:        "http://abc.onion",
		I2PURL:          "http://abc.b32.i2p",
		SMTPAddress:     "127.0.0.1:2525",
		AdminToken:      "adm_value",
		Lang:            "en",
	})
	if banner.Micro != "Qurvynex https://short.example" {
		t.Fatalf("micro = %q", banner.Micro)
	}
	if len(banner.Groups) != 4 || len(banner.Groups[2]) != 3 || len(banner.Groups[3]) != 2 {
		t.Fatalf("groups = %#v, want four ordered groups", banner.Groups)
	}
	plain := []string{}
	for _, group := range banner.Groups {
		for _, line := range group {
			plain = append(plain, line.Plain)
		}
	}
	want := []string{
		"Qurvynex · 1.2.3",
		"Running in mode: debug [debugging]",
		"Tor: http://abc.onion",
		"I2P: http://abc.b32.i2p",
		"SMTP: 127.0.0.1:2525",
		"Listening on https://short.example",
		"Server started on December 04, 2026 at 18:19:15 EST",
	}
	if strings.Join(plain, "\n") != strings.Join(want, "\n") {
		t.Fatalf("plain lines = %#v, want %#v", plain, want)
	}
	if len(banner.After) != 1 || banner.After[0] != "Admin token (shown once): adm_value" {
		t.Fatalf("after = %#v", banner.After)
	}
}

func TestFormatStartupDateTime(t *testing.T) {
	t.Setenv("TZ", "UTC")
	got := FormatStartupDateTime(time.Date(2026, time.December, 4, 18, 19, 15, 0, time.UTC))
	if got != "December 04, 2026 at 18:19:15 UTC" {
		t.Fatalf("FormatStartupDateTime() = %q", got)
	}
}

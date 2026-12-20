package cmd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/qurvynex/src/client/api"
	clientconfig "github.com/apimgr/qurvynex/src/client/config"
	"github.com/apimgr/qurvynex/src/client/paths"
	"github.com/apimgr/qurvynex/src/common/version"
)

func TestDomainServerURL(t *testing.T) {
	tests := []struct {
		name, domain, port, want string
	}{
		{"empty", "", "80", ""},
		{"host defaults to https", "short.example", "", "https://short.example"},
		{"port 80 uses http", "short.example", "80", "http://short.example:80"},
		{"other port uses https", "short.example", "8443", "https://short.example:8443"},
		{"URL ignores port", "http://short.example/base", "8443", "http://short.example/base"},
		{"bracketed IPv6", "2001:db8::1", "8090", "https://[2001:db8::1]:8090"},
		{"invalid port", "short.example", "70000", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := domainServerURL(tt.domain, tt.port); got != tt.want {
				t.Fatalf("domainServerURL() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestResolveServerChecksCandidatesInPriorityOrder(t *testing.T) {
	isolateHome(t)
	first := discoveryServer(t, ProjectName)
	defer first.Close()
	second := discoveryServer(t, ProjectName)
	defer second.Close()
	t.Setenv("QURVYNEX_SERVER_PRIMARY", first.URL)
	t.Setenv("DOMAIN", "domain.example")
	originalOfficial := version.OfficialSite
	version.OfficialSite = second.URL
	t.Cleanup(func() { version.OfficialSite = originalOfficial })
	r := resolutionRunner(t, Flags{}, "")
	if code := r.resolveServer(context.Background(), "list"); code != ExitOK {
		t.Fatalf("resolveServer() = %d, want success", code)
	}
	if got := r.client.BaseURL(); got != first.URL {
		t.Fatalf("selected server = %q, want higher-priority environment server %q", got, first.URL)
	}
}

func TestResolveServerSkipsWrongProjectAndUsesOfficialSite(t *testing.T) {
	isolateHome(t)
	wrong := discoveryServer(t, "another-project")
	defer wrong.Close()
	valid := discoveryServer(t, ProjectName)
	defer valid.Close()
	t.Setenv("QURVYNEX_SERVER_PRIMARY", "")
	t.Setenv("DOMAIN", "")
	originalOfficial := version.OfficialSite
	version.OfficialSite = valid.URL
	t.Cleanup(func() { version.OfficialSite = originalOfficial })
	r := resolutionRunner(t, Flags{}, wrong.URL)
	if code := r.resolveServer(context.Background(), "list"); code != ExitOK {
		t.Fatalf("resolveServer() = %d, want success", code)
	}
	if got := r.client.BaseURL(); got != valid.URL {
		t.Fatalf("selected server = %q, want OfficialSite %q", got, valid.URL)
	}
}

func TestResolveServerExplicitFailureNamesURLAndDoesNotFallBack(t *testing.T) {
	isolateHome(t)
	fallback := discoveryServer(t, ProjectName)
	defer fallback.Close()
	originalOfficial := version.OfficialSite
	version.OfficialSite = fallback.URL
	t.Cleanup(func() { version.OfficialSite = originalOfficial })
	streams, _, errOut := newTestIO()
	r := resolutionRunner(t, Flags{Server: "http://127.0.0.1:1"}, "")
	r.io = streams
	r.printer = NewPrinter(streams.Out, streams.Err, "table", false, false)
	if code := r.resolveServer(context.Background(), "list"); code != ExitError {
		t.Fatalf("resolveServer() = %d, want explicit-source error", code)
	}
	if !strings.Contains(errOut.String(), "http://127.0.0.1:1") {
		t.Fatalf("error %q does not name the explicit URL", errOut.String())
	}
}

func resolutionRunner(t *testing.T, flags Flags, savedServer string) *runner {
	t.Helper()
	p := paths.Resolve(InternalOrg, InternalName, "")
	cfg := clientconfig.Default()
	cfg.SetPath(p.ConfigFile)
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	persisted := cfg
	persisted.Server.Primary = savedServer
	if savedServer != "" {
		if err := persisted.Save(); err != nil {
			t.Fatal(err)
		}
	}
	return &runner{
		io: newTestIOValue(), binaryName: "qurvynex-cli", flags: flags,
		cfg: cfg, persisted: persisted, savedServer: savedServer, paths: p,
		client: api.New(api.Options{}), printer: NewPrinter(nilWriter{}, nilWriter{}, "table", false, false), lang: "en",
	}
}

func newTestIOValue() IO {
	return IO{In: strings.NewReader(""), Out: nilWriter{}, Err: nilWriter{}}
}

type nilWriter struct{}

func (nilWriter) Write(data []byte) (int, error) { return len(data), nil }

func discoveryServer(t *testing.T, name string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": map[string]string{"name": name, "version": "1.0.0"}})
	}))
}

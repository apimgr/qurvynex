package cmd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/qurvynex/src/client/api"
	clientconfig "github.com/apimgr/qurvynex/src/client/config"
	"github.com/apimgr/qurvynex/src/client/paths"
)

func TestTwoCreationsReusePersistedOwnerToken(t *testing.T) {
	isolateHome(t)
	const ownerToken = "own_abcdefghijklmnopqrstuvwxyz123456"
	var requests int
	var secondAuthorization string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/links" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		requests++
		if requests == 2 {
			secondAuthorization = r.Header.Get("Authorization")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		response := map[string]string{
			"short_code": "abc123", "short_url": "https://s.example/abc123",
			"destination_url": "https://example.org",
		}
		if requests == 1 {
			response["owner_token"] = ownerToken
		}
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	p := paths.Resolve(InternalOrg, InternalName, "")
	cfg := clientconfig.Default()
	cfg.SetPath(p.ConfigFile)
	cfg.Server.Primary = server.URL
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	streams, out, errOut := newTestIO()
	r := &runner{
		io: streams, binaryName: "qurvynex-cli", lang: "en",
		cfg: cfg, persisted: cfg, savedServer: server.URL, paths: p,
		client:  api.New(api.Options{BaseURL: server.URL, APIVersion: "v1", UserAgent: UserAgent()}),
		printer: NewPrinter(out, errOut, "table", false, false),
	}
	for range 2 {
		if code := r.runShorten(context.Background(), []string{"https://example.org"}); code != ExitOK {
			t.Fatalf("runShorten() = %d, want success", code)
		}
	}
	if requests != 2 || secondAuthorization != "Bearer "+ownerToken {
		t.Fatalf("requests=%d second authorization=%q", requests, secondAuthorization)
	}
	if !strings.Contains(out.String(), "Saved owner token") {
		t.Fatalf("creation output does not label the saved token: %q", out.String())
	}
	if !strings.Contains(errOut.String(), "Saved your owner token to "+cfg.Path()) || strings.Count(errOut.String(), "Saved your owner token") != 1 {
		t.Fatalf("owner token save notice = %q", errOut.String())
	}
	saved, err := clientconfig.Load(cfg.Path())
	if err != nil || saved.Auth.Token != ownerToken {
		t.Fatalf("saved owner token = %q, err=%v", saved.Auth.Token, err)
	}
	info, err := os.Stat(cfg.Path())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("cli.yml mode = %o, want 600", info.Mode().Perm())
	}
	if filepath.Dir(cfg.Path()) != p.ConfigDir {
		t.Fatalf("config path %q is outside resolved config dir %q", cfg.Path(), p.ConfigDir)
	}
}

func TestSuppliedTokenReplacementRequiresConfirmed401And200(t *testing.T) {
	const currentToken = "own_currenttoken123456789012345678"
	const suppliedToken = "own_suppliedtoken123456789012345678"
	tests := []struct {
		name           string
		currentStatus  int
		suppliedStatus int
		wantToken      string
	}{
		{"valid existing token is retained", http.StatusOK, http.StatusOK, currentToken},
		{"indeterminate existing check is retained", http.StatusServiceUnavailable, http.StatusOK, currentToken},
		{"forbidden is not treated as invalid", http.StatusForbidden, http.StatusOK, currentToken},
		{"confirmed invalid token is replaced", http.StatusUnauthorized, http.StatusOK, suppliedToken},
		{"replacement must also be valid", http.StatusUnauthorized, http.StatusUnauthorized, currentToken},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolateHome(t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/autodiscover":
					_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": map[string]string{"name": ProjectName}})
				case "/api/v1/server/auth/check":
					status := tt.suppliedStatus
					if r.Header.Get("Authorization") == "Bearer "+currentToken {
						status = tt.currentStatus
					}
					w.WriteHeader(status)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			p := paths.Resolve(InternalOrg, InternalName, "")
			cfg := clientconfig.Default()
			cfg.Server.Primary = server.URL
			cfg.Auth.Token = currentToken
			cfg.SetPath(p.ConfigFile)
			if err := cfg.Save(); err != nil {
				t.Fatal(err)
			}
			streams, _, _ := newTestIO()
			r := &runner{io: streams, binaryName: "qurvynex-cli", flags: Flags{Token: suppliedToken}}
			if code := r.loadConfig(); code != ExitOK {
				t.Fatalf("loadConfig() = %d", code)
			}
			if code := r.resolveServer(context.Background(), "list"); code != ExitOK {
				t.Fatalf("resolveServer() = %d", code)
			}
			if code := r.persistSuppliedToken(context.Background()); code != ExitOK {
				t.Fatalf("persistSuppliedToken() = %d", code)
			}
			saved, err := clientconfig.Load(p.ConfigFile)
			if err != nil || saved.Auth.Token != tt.wantToken {
				t.Fatalf("saved token = %q, err=%v, want %q", saved.Auth.Token, err, tt.wantToken)
			}
		})
	}
}

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/tor"
	"github.com/go-chi/chi/v5"
)

func TestTorControlRoutesLoopbackOnlyAndInternal(t *testing.T) {
	dirs := tor.Dirs{Config: t.TempDir(), Data: t.TempDir(), Log: t.TempDir()}
	manager := tor.NewManager(context.Background(), config.DefaultTor(), dirs, nil, nil)
	cfg := config.Default("/db")
	cfg.Server.Token = "adm_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
	router := chi.NewRouter()
	registerTorControlRoutes(router, manager, newBrandingStateStore(cfg), dirs)

	remote := httptest.NewRequest(http.MethodGet, "/server/tor/status", nil)
	remote.RemoteAddr = "192.0.2.4:52300"
	remoteResult := httptest.NewRecorder()
	router.ServeHTTP(remoteResult, remote)
	if remoteResult.Code != http.StatusNotFound {
		t.Fatalf("non-loopback status = %d, want 404", remoteResult.Code)
	}

	local := httptest.NewRequest(http.MethodGet, "/server/tor/status", nil)
	local.RemoteAddr = "[::1]:52300"
	local.Header.Set("Authorization", "Bearer "+cfg.Server.Token)
	localResult := httptest.NewRecorder()
	router.ServeHTTP(localResult, local)
	if localResult.Code != http.StatusOK {
		t.Fatalf("loopback status = %d, want 200: %s", localResult.Code, localResult.Body.String())
	}
	var envelope struct {
		OK   bool                       `json:"ok"`
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(localResult.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if !envelope.OK || envelope.Data["running"] == nil || envelope.Data["vanity"] == nil {
		t.Fatalf("unexpected status envelope: %s", localResult.Body.String())
	}
}

func TestTorControlRoutesRejectMethodMismatchAndUnknownJSON(t *testing.T) {
	dirs := tor.Dirs{Config: t.TempDir(), Data: t.TempDir(), Log: t.TempDir()}
	manager := tor.NewManager(context.Background(), config.DefaultTor(), dirs, nil, nil)
	cfg := config.Default("/db")
	cfg.Server.Token = "adm_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
	router := chi.NewRouter()
	registerTorControlRoutes(router, manager, newBrandingStateStore(cfg), dirs)

	method := httptest.NewRequest(http.MethodDelete, "/server/tor/status", nil)
	method.RemoteAddr = "127.0.0.1:52300"
	method.Header.Set("Authorization", "Bearer "+cfg.Server.Token)
	methodResult := httptest.NewRecorder()
	router.ServeHTTP(methodResult, method)
	if methodResult.Code != http.StatusNotFound {
		t.Fatalf("method mismatch = %d, want 404", methodResult.Code)
	}

	unknown := httptest.NewRequest(http.MethodPost, "/server/tor/regenerate", strings.NewReader(`{"confirm":true,"unexpected":1}`))
	unknown.RemoteAddr = "127.0.0.1:52300"
	unknown.Header.Set("Authorization", "Bearer "+cfg.Server.Token)
	unknown.Header.Set("Content-Type", "application/json")
	unknownResult := httptest.NewRecorder()
	router.ServeHTTP(unknownResult, unknown)
	if unknownResult.Code != http.StatusBadRequest {
		t.Fatalf("unknown field = %d, want 400: %s", unknownResult.Code, unknownResult.Body.String())
	}
}

func TestTorControlConcealsInvalidOperatorToken(t *testing.T) {
	dirs := tor.Dirs{Config: t.TempDir(), Data: t.TempDir(), Log: t.TempDir()}
	manager := tor.NewManager(context.Background(), config.DefaultTor(), dirs, nil, nil)
	cfg := config.Default("/db")
	cfg.Server.Token = "adm_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
	router := chi.NewRouter()
	registerTorControlRoutes(router, manager, newBrandingStateStore(cfg), dirs)

	request := httptest.NewRequest(http.MethodGet, "/server/tor/status", nil)
	request.RemoteAddr = "127.0.0.1:52300"
	request.Header.Set("Authorization", "Bearer adm_DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD")
	result := httptest.NewRecorder()
	router.ServeHTTP(result, request)
	if result.Code != http.StatusNotFound {
		t.Fatalf("wrong operator token status = %d, want concealed 404", result.Code)
	}
}

func TestTorControlUnknownVanityAddressIsValidationError(t *testing.T) {
	dirs := tor.Dirs{Config: t.TempDir(), Data: t.TempDir(), Log: t.TempDir()}
	manager := tor.NewManager(context.Background(), config.DefaultTor(), dirs, nil, nil)
	cfg := config.Default("/db")
	cfg.Server.Token = "adm_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
	router := chi.NewRouter()
	registerTorControlRoutes(router, manager, newBrandingStateStore(cfg), dirs)

	request := httptest.NewRequest(http.MethodPost, "/server/tor/vanity/apply", strings.NewReader(`{"confirm":true,"address":"missing"}`))
	request.RemoteAddr = "127.0.0.1:52300"
	request.Header.Set("Authorization", "Bearer "+cfg.Server.Token)
	request.Header.Set("Content-Type", "application/json")
	result := httptest.NewRecorder()
	router.ServeHTTP(result, request)
	if result.Code == http.StatusNotFound {
		t.Fatalf("unknown vanity address returned concealed 404: %s", result.Body.String())
	}
	var envelope struct {
		Error   string         `json:"error"`
		Details map[string]any `json:"details"`
	}
	if err := json.Unmarshal(result.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode unknown vanity address response: %v", err)
	}
	if envelope.Error != "VALIDATION_FAILED" || envelope.Details["field"] != "address" {
		t.Fatalf("unknown vanity address response = %+v, want VALIDATION_FAILED field=address", envelope)
	}
}

func TestTorControlValidationIncludesWinningConfigLocation(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  tor:\n    max_circuits: 10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  token: adm_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(configDir, "server.db")
	cfg, err := config.Load(configPath, dbPath)
	if err != nil {
		t.Fatalf("config.Load() error = %v", err)
	}
	cfg.Server.Token = "adm_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
	dirs := tor.Dirs{Config: configDir, Data: t.TempDir(), Log: t.TempDir()}
	manager := tor.NewManager(context.Background(), cfg.Server.Tor, dirs, nil, nil)
	state := newBrandingStateStore(cfg)
	router := chi.NewRouter()
	registerTorControlRoutes(router, manager, state, dirs)
	server := &Server{brandingState: state}

	validate := func() []struct {
		Field   string `json:"field"`
		File    string `json:"file"`
		Line    string `json:"line"`
		Message string `json:"message"`
	} {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/server/tor/validate", nil)
		request.RemoteAddr = "127.0.0.1:52300"
		request.Header.Set("Authorization", "Bearer "+cfg.Server.Token)
		result := httptest.NewRecorder()
		router.ServeHTTP(result, request)
		if result.Code != http.StatusOK {
			t.Fatalf("validation status = %d, want 200: %s", result.Code, result.Body.String())
		}
		var envelope struct {
			Data struct {
				Errors []struct {
					Field   string `json:"field"`
					File    string `json:"file"`
					Line    string `json:"line"`
					Message string `json:"message"`
				} `json:"errors"`
			} `json:"data"`
		}
		if err := json.Unmarshal(result.Body.Bytes(), &envelope); err != nil {
			t.Fatalf("validation response JSON: %v", err)
		}
		return envelope.Data.Errors
	}

	for _, validationError := range validate() {
		if validationError.Field == "server.tor.max_circuits" {
			t.Fatal("valid startup config unexpectedly reported max_circuits invalid")
		}
	}
	dropDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dropDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dropPath := filepath.Join(dropDir, "80-tor.yml")
	if err := os.WriteFile(dropPath, []byte("server:\n  tor:\n    max_circuits: 129\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	updated, err := config.Load(configPath, dbPath)
	if err != nil {
		t.Fatalf("reloaded config.Load() error = %v", err)
	}
	server.applyReloadedConfig(updated)

	for _, validationError := range validate() {
		if validationError.Field != "server.tor.max_circuits" {
			continue
		}
		if validationError.File != "80-tor.yml" || validationError.Line != "3" {
			t.Fatalf("reloaded validation source = %s:%s, want 80-tor.yml:3", validationError.File, validationError.Line)
		}
		return
	}
	t.Fatal("validation response omitted the reloaded max_circuits warning")
}

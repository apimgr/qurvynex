package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/apimgr/shortner/src/config"
	"github.com/apimgr/shortner/src/metrics"
)

func testMetricsConfig(prom, grafana string, allowUnauth bool) config.Metrics {
	cfg := config.Default("").Server.Metrics
	cfg.Auth.AllowUnauthenticated = allowUnauth
	cfg.Auth.Tokens.Prometheus = prom
	cfg.Auth.Tokens.Grafana = grafana
	return cfg
}

func TestMetricsAuthEmptyTokenIs403(t *testing.T) {
	cfg := testMetricsConfig("", "", false)
	h := metricsAuth(cfg, cfg.Auth.Tokens.Prometheus, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/server/metrics", nil))

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("body = %q, want empty (AI.md PART 20: empty token = 403 empty body)", rec.Body.String())
	}
}

func TestMetricsAuthWrongTokenIs401(t *testing.T) {
	cfg := testMetricsConfig("secret", "", false)
	h := metricsAuth(cfg, cfg.Auth.Tokens.Prometheus, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/server/metrics", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	rec := httptest.NewRecorder()
	h(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

func TestMetricsAuthCorrectTokenPasses(t *testing.T) {
	cfg := testMetricsConfig("secret", "", false)
	called := false
	h := metricsAuth(cfg, cfg.Auth.Tokens.Prometheus, func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/server/metrics", nil)
	req.Header.Set("Authorization", "Bearer secret")
	rec := httptest.NewRecorder()
	h(rec, req)

	if rec.Code != http.StatusOK || !called {
		t.Errorf("status = %d, called = %v, want 200 and true", rec.Code, called)
	}
}

func TestMetricsAuthQueryStringTokenRejected(t *testing.T) {
	cfg := testMetricsConfig("secret", "", false)
	h := metricsAuth(cfg, cfg.Auth.Tokens.Prometheus, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/server/metrics?token=secret", nil)
	rec := httptest.NewRecorder()
	h(rec, req)

	// Only the Authorization header is checked; a `?token=` query string is
	// never accepted (AI.md PART 20 "query-string tokens are FORBIDDEN"),
	// so this behaves like a missing/wrong header: 401.
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 (query-string tokens are never accepted)", rec.Code)
	}
}

func TestMetricsAuthAllowUnauthenticatedSkipsCheck(t *testing.T) {
	cfg := testMetricsConfig("", "", true)
	called := false
	h := metricsAuth(cfg, cfg.Auth.Tokens.Prometheus, func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/server/metrics", nil))

	if rec.Code != http.StatusOK || !called {
		t.Errorf("status = %d, called = %v, want 200 and true with allow_unauthenticated", rec.Code, called)
	}
}

func TestMetricsRoutesApplyFirewalledExceptionToEveryService(t *testing.T) {
	paths := []string{"/server/metrics/prometheus", "/server/metrics/grafana"}
	metricsSet := metrics.New(config.Default("").Server.Metrics)

	openCfg := testMetricsConfig("", "", true)
	openRouter := chi.NewRouter()
	RegisterMetricsRoutes(openRouter, openCfg, metricsSet, nil)
	for _, path := range paths {
		rec := httptest.NewRecorder()
		openRouter.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("allow_unauthenticated %s status = %d, want 200", path, rec.Code)
		}
	}

	closedCfg := testMetricsConfig("prom-token", "grafana-token", false)
	closedRouter := chi.NewRouter()
	RegisterMetricsRoutes(closedRouter, closedCfg, metricsSet, nil)
	for _, path := range paths {
		rec := httptest.NewRecorder()
		closedRouter.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("default auth %s status = %d, want 401 without a bearer token", path, rec.Code)
		}
	}
}

func TestGrafanaDashboardHandler(t *testing.T) {
	rec := httptest.NewRecorder()
	grafanaDashboardHandler()(rec, httptest.NewRequest(http.MethodGet, "/server/metrics/grafana", nil))

	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if !strings.Contains(rec.Body.String(), metricsProjectName+"_http_requests_total") {
		t.Errorf("dashboard body missing expected metric expression: %s", rec.Body.String())
	}
	var dashboard struct {
		SchemaVersion int `json:"schemaVersion"`
		Templating    struct {
			List []struct {
				Name string `json:"name"`
				Type string `json:"type"`
			} `json:"list"`
		} `json:"templating"`
		Panels []struct {
			Type       string          `json:"type"`
			Datasource json.RawMessage `json:"datasource"`
		} `json:"panels"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &dashboard); err != nil {
		t.Fatalf("decode Grafana dashboard: %v", err)
	}
	if dashboard.SchemaVersion != 42 {
		t.Errorf("schemaVersion = %d, want Grafana 12 schema 42", dashboard.SchemaVersion)
	}
	hasDatasourceVariable := false
	for _, variable := range dashboard.Templating.List {
		if variable.Name == "datasource" && variable.Type == "datasource" {
			hasDatasourceVariable = true
		}
	}
	if !hasDatasourceVariable {
		t.Error("dashboard is missing its Prometheus datasource template variable")
	}
	panelTypes := make(map[string]bool)
	for _, panel := range dashboard.Panels {
		panelTypes[panel.Type] = true
		if len(panel.Datasource) == 0 || string(panel.Datasource) == "null" {
			t.Errorf("panel type %q has no datasource template reference", panel.Type)
		}
	}
	for _, kind := range []string{"timeseries", "stat", "gauge"} {
		if !panelTypes[kind] {
			t.Errorf("dashboard is missing required %q panel type", kind)
		}
	}
	for _, marker := range []string{
		metricsProjectName + "_scheduler_tasks_total",
		metricsProjectName + "_scheduler_task_duration_seconds_bucket",
		metricsProjectName + "_scheduler_tasks_running",
		metricsProjectName + "_scheduler_last_run_timestamp",
		metricsProjectName + "_links_total",
		metricsProjectName + "_links_created_24h",
		metricsProjectName + "_links_clicked_24h",
		metricsProjectName + "_api_tokens_active",
		metricsProjectName + "_remote_log_dropped_events_total",
	} {
		if !strings.Contains(rec.Body.String(), marker) {
			t.Errorf("dashboard body missing required panel metric %q", marker)
		}
	}
}

func TestRegisterMetricsRoutesNilMetricsMountsNothing(t *testing.T) {
	r := chi.NewRouter()
	RegisterMetricsRoutes(r, testMetricsConfig("t", "t", false), nil, nil)

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/server/metrics", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 when metrics disabled (m == nil)", rec.Code)
	}
}

func TestRegisterMetricsRoutesMountsAliases(t *testing.T) {
	cfg := testMetricsConfig("prom-token", "graf-token", false)
	cfg.Auth.Tokens.Loki = "loki-token"
	m := metrics.New(cfg)
	r := chi.NewRouter()
	RegisterMetricsRoutes(r, cfg, m, nil)

	paths := []string{"/server/metrics", "/server/metrics/prometheus", "/api/metrics", "/metrics"}
	for _, p := range paths {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.Header.Set("Authorization", "Bearer prom-token")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", p, rec.Code)
		}
	}
	for _, path := range []string{"/server/metrics/loki", "/api/metrics/loki", "/metrics/loki"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer loki-token")
		status := httptest.NewRecorder()
		r.ServeHTTP(status, req)
		if status.Code != http.StatusOK {
			t.Errorf("Loki delivery status %s = %d, want 200", path, status.Code)
		}
		if got := status.Header().Get("Content-Type"); got != "application/json" {
			t.Errorf("Loki status content type = %q, want application/json", got)
		}
		if !strings.Contains(status.Body.String(), `"state": "disabled"`) {
			t.Errorf("Loki status body = %s, want disabled state", status.Body.String())
		}
		var payload map[string]json.RawMessage
		if err := json.Unmarshal(status.Body.Bytes(), &payload); err != nil {
			t.Errorf("decode Loki status body: %v", err)
		} else if len(payload) != 5 {
			t.Errorf("Loki status fields = %v, want exactly five fields", payload)
		}
	}
}

func TestRegisterMetricsRoutesRootDisabledSkipsRootAlias(t *testing.T) {
	cfg := testMetricsConfig("prom-token", "", false)
	cfg.Root.Enabled = false
	m := metrics.New(cfg)
	r := chi.NewRouter()
	RegisterMetricsRoutes(r, cfg, m, nil)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer prom-token")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 when root.enabled = false", rec.Code)
	}
}

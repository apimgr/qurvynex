// The PART 20 metrics endpoints: /server/metrics[/{service}] and its
// /api/{api_version}, /api, and /metrics (root) aliases. Every route is
// mandatory-bearer-token-gated per service (prometheus, grafana, loki) —
// see AI.md PART 20 "Authentication". Metrics stay internal-only: never
// advertised, never in healthz FeaturesInfo.
package server

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/apimgr/shortner/src/applog"
	"github.com/apimgr/shortner/src/config"
	"github.com/apimgr/shortner/src/metrics"
	"github.com/apimgr/shortner/src/remotelog"
)

// metricsProjectName is the metric-name prefix and Grafana dashboard
// title, per AI.md PART 20 "Metric Naming Conventions" -> "Prefix":
// "{project_name}_" -> this project's frozen name.
const metricsProjectName = "shortner"

// metricsAuth wraps a service handler with the mandatory per-service
// bearer-token check, per AI.md PART 20 "Authentication": header-only
// `Authorization: Bearer {token}` (query-string tokens are forbidden),
// constant-time comparison, empty configured token -> 403 with an empty
// body, and the `allow_unauthenticated` firewalled escape hatch.
func metricsAuth(cfg config.Metrics, token string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg.Auth.AllowUnauthenticated {
			h(w, r)
			return
		}
		if token == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		auth := r.Header.Get("Authorization")
		want := "Bearer " + token
		if len(auth) != len(want) || subtle.ConstantTimeCompare([]byte(auth), []byte(want)) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		h(w, r)
	}
}

func lokiStatusHandler(remote *remotelog.RemoteLogs) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		_ = encoder.Encode(remote.LokiStatus())
	}
}

// grafanaDashboard is the importable dashboard JSON served by
// /server/metrics/grafana, per AI.md PART 20 "Grafana Dashboard" —
// panels covering every exported metric category with {project_name}
// substituted for this project's frozen name.
func grafanaDashboardHandler() http.HandlerFunc {
	p := metricsProjectName
	dashboard := map[string]any{
		"title":         p + " Metrics",
		"uid":           p + "-metrics",
		"schemaVersion": 42,
		"version":       1,
		"editable":      true,
		"timezone":      "browser",
		"templating": map[string]any{"list": []map[string]any{{
			"name": "datasource", "type": "datasource", "query": "prometheus",
			"label": "Prometheus", "current": map[string]any{"selected": false, "text": "", "value": ""},
			"refresh": 1, "options": []any{}, "hide": 0,
		}}},
		"panels": []map[string]any{
			{"title": "Request Rate", "type": "timeseries", "targets": []map[string]string{
				{"expr": fmt.Sprintf("sum(rate(%s_http_requests_total[5m]))", p)},
			}},
			{"title": "Error Rate", "type": "timeseries", "targets": []map[string]string{
				{"expr": fmt.Sprintf(`sum(rate(%s_http_requests_total{status=~"5.."}[5m])) / sum(rate(%s_http_requests_total[5m]))`, p, p)},
			}},
			{"title": "Latency (p50, p95, p99)", "type": "timeseries", "targets": []map[string]string{
				{"expr": fmt.Sprintf("histogram_quantile(0.50, rate(%s_http_request_duration_seconds_bucket[5m]))", p), "legendFormat": "p50"},
				{"expr": fmt.Sprintf("histogram_quantile(0.95, rate(%s_http_request_duration_seconds_bucket[5m]))", p), "legendFormat": "p95"},
				{"expr": fmt.Sprintf("histogram_quantile(0.99, rate(%s_http_request_duration_seconds_bucket[5m]))", p), "legendFormat": "p99"},
			}},
			{"title": "Active Requests", "type": "stat", "targets": []map[string]string{
				{"expr": p + "_http_active_requests"},
			}},
			{"title": "Database Connections", "type": "timeseries", "targets": []map[string]string{
				{"expr": p + "_db_connections_open", "legendFormat": "open"},
				{"expr": p + "_db_connections_in_use", "legendFormat": "in_use"},
			}},
			{"title": "Cache Hit Rate", "type": "timeseries", "targets": []map[string]string{
				{"expr": fmt.Sprintf("sum(rate(%s_cache_hits_total[5m])) / (sum(rate(%s_cache_hits_total[5m])) + sum(rate(%s_cache_misses_total[5m])))", p, p, p)},
			}},
			{"title": "Memory Usage", "type": "gauge", "targets": []map[string]string{
				{"expr": p + "_system_memory_usage_percent"},
			}},
			{"title": "Goroutines", "type": "timeseries", "targets": []map[string]string{
				{"expr": p + "_go_goroutines"},
			}},
			{"title": "Uptime", "type": "stat", "targets": []map[string]string{
				{"expr": p + "_app_uptime_seconds"},
			}},
			{"title": "Scheduler Task Runs", "type": "timeseries", "targets": []map[string]string{
				{"expr": fmt.Sprintf("sum by (task, status) (rate(%s_scheduler_tasks_total[5m]))", p), "legendFormat": "{{task}} {{status}}"},
			}},
			{"title": "Scheduler Task Duration (p95)", "type": "timeseries", "targets": []map[string]string{
				{"expr": fmt.Sprintf("histogram_quantile(0.95, sum by (task, le) (rate(%s_scheduler_task_duration_seconds_bucket[1h])))", p), "legendFormat": "{{task}}"},
			}},
			{"title": "Scheduler Tasks Running", "type": "stat", "targets": []map[string]string{
				{"expr": fmt.Sprintf("sum(%s_scheduler_tasks_running)", p)},
			}},
			{"title": "Seconds Since Last Task Run", "type": "timeseries", "targets": []map[string]string{
				{"expr": fmt.Sprintf("time() - %s_scheduler_last_run_timestamp", p), "legendFormat": "{{task}}"},
			}},
			{"title": "Links and Click Analytics", "type": "timeseries", "targets": []map[string]string{
				{"expr": p + "_links_total", "legendFormat": "total links"},
				{"expr": p + "_links_created_24h", "legendFormat": "links created (24h)"},
				{"expr": p + "_links_clicked_24h", "legendFormat": "clicks (24h)"},
				{"expr": p + "_api_tokens_active", "legendFormat": "active API tokens"},
			}},
			{"title": "Remote Log Delivery Drops", "type": "timeseries", "targets": []map[string]string{
				{"expr": fmt.Sprintf("sum by (sink) (rate(%s_remote_log_dropped_events_total[5m]))", p), "legendFormat": "{{sink}}"},
			}},
		},
	}
	for _, panel := range dashboard["panels"].([]map[string]any) {
		panel["datasource"] = map[string]string{"type": "prometheus", "uid": "${datasource}"}
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		_ = encoder.Encode(dashboard)
	}
}

// RegisterMetricsRoutes mounts /server/metrics[/{service}] and its
// /api/{api_version}, /api, and /metrics (root, gated on
// cfg.Root.Enabled) aliases onto r, per AI.md PART 20 "Endpoints" — all
// aliases invoke the SAME handlers, never a redirect. m is nil when
// server.metrics.enabled is false, in which case no routes are mounted.
// Disabled-service (empty token) reasons are logged once here, to log
// files only, per AI.md PART 20 "Empty token = service disabled".
func RegisterMetricsRoutes(r chi.Router, cfg config.Metrics, m *metrics.Metrics, log *applog.Logger, remoteLogs ...*remotelog.RemoteLogs) {
	if m == nil {
		return
	}

	if !cfg.Auth.AllowUnauthenticated && log != nil {
		for name, tok := range map[string]string{
			"prometheus": cfg.Auth.Tokens.Prometheus,
			"grafana":    cfg.Auth.Tokens.Grafana,
			"loki":       cfg.Auth.Tokens.Loki,
		} {
			if tok == "" {
				_ = log.WriteLine(applog.LevelWarn, fmt.Sprintf("metrics: %s service disabled (no token configured)\n", name))
			}
		}
	}

	prom := metricsAuth(cfg, cfg.Auth.Tokens.Prometheus, promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{}).ServeHTTP)
	grafana := metricsAuth(cfg, cfg.Auth.Tokens.Grafana, grafanaDashboardHandler())
	var remote *remotelog.RemoteLogs
	if len(remoteLogs) > 0 {
		remote = remoteLogs[0]
	}
	loki := metricsAuth(cfg, cfg.Auth.Tokens.Loki, lokiStatusHandler(remote))

	mount := func(reg func(pattern string, h http.HandlerFunc), prefix string) {
		reg(prefix, prom)
		reg(prefix+"/prometheus", prom)
		reg(prefix+"/grafana", grafana)
		reg(prefix+"/loki", loki)
	}

	mount(r.Get, "/server/metrics")
	mount(r.Get, "/api/metrics")

	if cfg.Root.Enabled {
		mount(r.Get, "/metrics")
	}
}

// RegisterVersionedMetricsRoutes mounts /server/metrics[/{service}] onto
// v, the router already scoped to "/api/{api_version}" (AI.md PART 20
// "Versioned API path — same handlers"). Call alongside
// RegisterMetricsRoutes, which covers the other three alias groups.
func RegisterVersionedMetricsRoutes(v chi.Router, cfg config.Metrics, m *metrics.Metrics, log *applog.Logger, remoteLogs ...*remotelog.RemoteLogs) {
	if m == nil {
		return
	}
	prom := metricsAuth(cfg, cfg.Auth.Tokens.Prometheus, promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{}).ServeHTTP)
	grafana := metricsAuth(cfg, cfg.Auth.Tokens.Grafana, grafanaDashboardHandler())
	var remote *remotelog.RemoteLogs
	if len(remoteLogs) > 0 {
		remote = remoteLogs[0]
	}

	v.Get("/server/metrics", prom)
	v.Get("/server/metrics/prometheus", prom)
	v.Get("/server/metrics/grafana", grafana)
	v.Get("/server/metrics/loki", metricsAuth(cfg, cfg.Auth.Tokens.Loki, lokiStatusHandler(remote)))
}

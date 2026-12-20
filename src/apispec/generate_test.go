package apispec

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/qurvynex/src/routecontract"
)

func TestWriteCandidateReplacesHardLinkWithoutChangingSource(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source.json")
	candidate := filepath.Join(dir, "generated-api", "openapi.json")
	if err := os.MkdirAll(filepath.Dir(candidate), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte("source snapshot"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(source, candidate); err != nil {
		t.Skipf("hard links are unavailable: %v", err)
	}

	if err := writeCandidate(candidate, []byte("candidate document")); err != nil {
		t.Fatalf("writeCandidate() error = %v", err)
	}

	sourceContent, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if string(sourceContent) != "source snapshot" {
		t.Fatalf("source snapshot changed to %q", sourceContent)
	}
	candidateContent, err := os.ReadFile(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if string(candidateContent) != "candidate document" {
		t.Fatalf("candidate content = %q", candidateContent)
	}
}

func TestParseRouteInventoryRowsUsesHeadersAndExpandsOptionalSegments(t *testing.T) {
	contents := "# API routes\n" +
		"| Purpose | Methods | Endpoint |\n" +
		"|---|---|---|\n" +
		"| example | GET, POST | `/metrics[/{service}]` |\n"
	routes, err := parseRouteInventoryRows(contents, "AI.md")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"GET /metrics", "POST /metrics", "GET /metrics/{service}", "POST /metrics/{service}"}
	got := make([]string, 0, len(routes))
	for _, route := range routes {
		got = append(got, route.Method+" "+route.Path)
	}
	if len(got) != len(want) {
		t.Fatalf("routes = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("routes = %v, want %v", got, want)
		}
	}
}

func TestParseRouteInventoryRowsRejectsMalformedRowsWithLocation(t *testing.T) {
	for _, tc := range []struct{ name, row, cell string }{
		{name: "path", row: "| GET | `/one` and `/two` |", cell: "Path"},
		{name: "method", row: "| HEAD | `/one` |", cell: "Method"},
		{name: "missing method", row: "|  | `/one` |", cell: "Method"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			contents := "| Method | Path |\n|---|---|\n" + tc.row + "\n"
			_, err := parseRouteInventoryRows(contents, "AI.md")
			if err == nil || !strings.Contains(err.Error(), "AI.md:3") || !strings.Contains(err.Error(), tc.cell) {
				t.Fatalf("error = %v, want AI.md:3 malformed %s cell", err, tc.cell)
			}
		})
	}
}

func TestParseRouteInventoryRowsIgnoresMethodlessTablesAndFencedExamples(t *testing.T) {
	contents := "| Path | Purpose |\n|---|---|\n| `/descriptive` | no method |\n" +
		"```md\n| Method | Path |\n|---|---|\n| invalid | not-a-path |\n```\n"
	routes, err := parseRouteInventoryRows(contents, "AI.md")
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 0 {
		t.Fatalf("routes = %+v, want none", routes)
	}
}

func TestParseRouteInventoryRowsAllowsOnlyAllPrefixes(t *testing.T) {
	for _, row := range []string{"| ALL | `/admin/*` |", "| ALL | `/admin` |"} {
		contents := "| Method | Path |\n|---|---|\n" + row + "\n"
		_, err := parseRouteInventoryRows(contents, "AI.md")
		if strings.Contains(row, "/*") && err != nil {
			t.Fatalf("prefix row rejected: %v", err)
		}
		if !strings.Contains(row, "/*") && err == nil {
			t.Fatalf("non-prefix ALL row accepted")
		}
	}
}

func TestCompareRouteInventoriesChecksRegistryAndOpenAPISuperset(t *testing.T) {
	registry := routecontract.New()
	if err := registry.Add(routecontract.Route{Method: "GET", Path: "/api/v1/items", OperationID: "listItems", Summary: "List items", MountCondition: "features.items.enabled", Listed: true}); err != nil {
		t.Fatal(err)
	}
	rows := []inventoryRoute{{Method: "GET", Path: "/api/v1/items", Class: "API", File: "AI.md", Line: 12}}
	document := []byte(`{"paths":{"/api/v1/items":{"get":{"x-mounted-when":"features.items.enabled"}}}}`)
	if err := compareRouteInventories(rows, nil, registry, document, nil); err != nil {
		t.Fatalf("compareRouteInventories() error = %v", err)
	}
	missingOperation := []byte(`{"paths":{}}`)
	if err := compareRouteInventories(rows, nil, registry, missingOperation, nil); err == nil || !strings.Contains(err.Error(), "OpenAPI superset") {
		t.Fatalf("compareRouteInventories() error = %v, want missing OpenAPI operation", err)
	}
}

func TestCompareRouteInventoriesRejectsOpenAPIRouteAbsentFromInventory(t *testing.T) {
	registry := routecontract.New()
	if err := registry.Add(routecontract.Route{Method: "GET", Path: "/api/v1/items", OperationID: "listItems", Summary: "List items"}); err != nil {
		t.Fatal(err)
	}
	document := []byte(`{"paths":{"/api/v1/items":{"get":{}}}}`)
	err := compareRouteInventories(nil, nil, registry, document, nil)
	if err == nil || !strings.Contains(err.Error(), "GET /api/v1/items") || !strings.Contains(err.Error(), "route inventories") {
		t.Fatalf("compareRouteInventories() error = %v, want inventory drift", err)
	}
}

func TestCompareRouteInventoriesRespectsListedVisibility(t *testing.T) {
	registry := routecontract.New()
	if err := registry.Add(routecontract.Route{Method: "GET", Path: "/api/v1/admin", OperationID: "getAdmin", Summary: "Get admin", Listed: false}); err != nil {
		t.Fatal(err)
	}
	rows := []inventoryRoute{{Method: "GET", Path: "/api/v1/admin", Class: "API", File: "AI.md", Line: 14}}
	if err := compareRouteInventories(rows, nil, registry, []byte(`{"paths":{}}`), nil); err != nil {
		t.Fatalf("unlisted route should not be required in OpenAPI: %v", err)
	}
	listedDocument := []byte(`{"paths":{"/api/v1/admin":{"get":{}}}}`)
	if err := compareRouteInventories(rows, nil, registry, listedDocument, nil); err != nil {
		t.Fatalf("generated operation should still match the inventory and registry: %v", err)
	}
}

func TestCompareRouteInventoriesExpandsMetricsServiceDomain(t *testing.T) {
	registry := routecontract.New()
	for _, service := range []string{"prometheus", "grafana", "loki"} {
		if err := registry.Add(routecontract.Route{
			Method: http.MethodGet, Path: "/api/metrics/" + service,
			OperationID: "getMetrics" + strings.ToUpper(service[:1]) + service[1:],
			Summary:     "Get metrics", Internal: true,
		}); err != nil {
			t.Fatal(err)
		}
	}
	rows := []inventoryRoute{
		{Method: "GET", Path: "/api/metrics/{service}", Class: "INTERNAL", File: "AI.md", Line: 22371},
	}
	if err := compareRouteInventories(rows, nil, registry, []byte(`{"paths":{}}`), nil); err != nil {
		t.Fatalf("metrics service inventory should cover all PART 20 services: %v", err)
	}
	registryMissingLoki := routecontract.New()
	for _, service := range []string{"prometheus", "grafana"} {
		if err := registryMissingLoki.Add(routecontract.Route{
			Method: http.MethodGet, Path: "/api/metrics/" + service,
			OperationID: "getMetrics" + strings.ToUpper(service[:1]) + service[1:],
			Summary:     "Get metrics", Internal: true,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := compareRouteInventories(rows, nil, registryMissingLoki, []byte(`{"paths":{}}`), nil); err == nil || !strings.Contains(err.Error(), "GET /api/metrics/loki") {
		t.Fatalf("missing service route error = %v, want Loki route drift", err)
	}
}

// TestRuntimeInternalDebugInventoryDoesNotRequireRoutecontractOrEnterOpenAPI leaves runtime mount assertions to server registered-route tests.
func TestRuntimeInternalDebugInventoryDoesNotRequireRoutecontractOrEnterOpenAPI(t *testing.T) {
	registry := routecontract.New()
	rows := []inventoryRoute{{Method: "GET", Path: "/debug/vars", Class: "INTERNAL", File: "AI.md", Line: 10029}}
	emptyDocument := []byte(`{"paths":{}}`)
	if err := compareRouteInventories(rows, nil, registry, emptyDocument, nil); err != nil {
		t.Fatalf("runtime-only INTERNAL route should be checked by server router tests, got %v", err)
	}
	debugDocument := []byte(`{"paths":{"/debug/vars":{"get":{}}}}`)
	if err := compareRouteInventories(rows, nil, registry, debugDocument, nil); err == nil || !strings.Contains(err.Error(), "INTERNAL and must not be documented") {
		t.Fatalf("INTERNAL debug route error = %v, want explicit OpenAPI exclusion", err)
	}
}

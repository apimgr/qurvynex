package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/apimgr/shortner/src/config"
	"github.com/apimgr/shortner/src/metrics"
	"github.com/apimgr/shortner/src/swagger"
)

func TestRegisteredAPIRoutesMatchGeneratedContract(t *testing.T) {
	cfg := config.Default("unused")
	server := New(Options{Config: cfg, Metrics: metrics.New(cfg.Server.Metrics)})
	registered := make(map[string]struct{}, len(server.apiRoutes))
	for _, route := range server.apiRoutes {
		registered[route.Method+" "+normalizedRoutePath(route.Path)] = struct{}{}
	}
	annotated := make(map[string]struct{})
	registeredSet := registeredRouteSet(t)
	for _, route := range swagger.RouteAnnotations() {
		key := strings.ToLower(route.Method) + " " + route.Path
		if _, registered := registeredSet[key]; registered &&
			(isPublicAPIRoute(route.Path) || route.Path == "/{slug}" || route.Path == "/{slug}/stats") {
			annotated[key] = struct{}{}
		}
	}
	for route := range registered {
		if _, ok := annotated[route]; !ok {
			t.Errorf("registered API route %q is missing from generated API annotations", route)
		}
	}
	for route := range annotated {
		if _, ok := registered[route]; !ok {
			t.Errorf("generated API annotation %q has no router registration", route)
		}
	}
}

func TestVersionedAPIRootAndTrailingSlashRedirect(t *testing.T) {
	cfg := config.Default("unused")
	server := New(Options{Config: cfg, Metrics: metrics.New(cfg.Server.Metrics)})
	root := httptest.NewRecorder()
	rootRequest := httptest.NewRequest(http.MethodGet, "/api/v1", nil)
	rootRequest.Header.Set("Accept", "application/json")
	server.httpServer.Handler.ServeHTTP(root, rootRequest)
	if root.Code != http.StatusOK {
		t.Fatalf("versioned API root status = %d, want %d: %s", root.Code, http.StatusOK, root.Body.String())
	}
	if !strings.Contains(root.Body.String(), `"ok": true`) || !strings.Contains(root.Body.String(), `"api"`) {
		t.Fatalf("versioned API root response = %s, want discovery envelope", root.Body.String())
	}
	trailing := httptest.NewRecorder()
	server.httpServer.Handler.ServeHTTP(trailing, httptest.NewRequest(http.MethodGet, "/api/v1/", nil))
	if trailing.Code != http.StatusMovedPermanently || trailing.Header().Get("Location") != "/api/v1" {
		t.Fatalf("trailing slash response = %d, Location %q; want 301 to /api/v1", trailing.Code, trailing.Header().Get("Location"))
	}
}

func TestUnversionedAPIAliasesUseCanonicalHandlers(t *testing.T) {
	cfg := config.Default("unused")
	server := New(Options{Config: cfg, Metrics: metrics.New(cfg.Server.Metrics)})

	request := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		recorder := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Accept", "application/json")
		server.httpServer.Handler.ServeHTTP(recorder, req)
		return recorder
	}

	canonicalSwagger := request("/api/v1/server/swagger")
	aliasSwagger := request("/api/swagger")
	if canonicalSwagger.Code != http.StatusOK || aliasSwagger.Code != canonicalSwagger.Code {
		t.Fatalf("Swagger statuses: canonical=%d alias=%d", canonicalSwagger.Code, aliasSwagger.Code)
	}
	if canonicalSwagger.Header().Get("Content-Type") != aliasSwagger.Header().Get("Content-Type") || canonicalSwagger.Body.String() != aliasSwagger.Body.String() {
		t.Fatal("/api/swagger does not match /api/{api_version}/server/swagger")
	}
	var document struct {
		OpenAPI string                     `json:"openapi"`
		Paths   map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(aliasSwagger.Body.Bytes(), &document); err != nil {
		t.Fatalf("decoding OpenAPI alias response: %v", err)
	}
	if document.OpenAPI == "" || len(document.Paths) == 0 {
		t.Fatalf("/api/swagger returned no OpenAPI paths: %s", aliasSwagger.Body.String())
	}

	canonicalHealth := request("/api/v1/server/healthz")
	textHealth := request("/api/v1/server/healthz.txt")
	aliasHealth := request("/api/healthz")
	if aliasHealth.Code != canonicalHealth.Code {
		t.Fatalf("health statuses: canonical=%d alias=%d", canonicalHealth.Code, aliasHealth.Code)
	}
	if !strings.Contains(aliasHealth.Body.String(), `"project"`) || !strings.Contains(aliasHealth.Body.String(), `"checks"`) || strings.Contains(aliasHealth.Body.String(), `"cli_versions"`) {
		t.Fatalf("/api/healthz did not return the health payload: %s", aliasHealth.Body.String())
	}
	if textHealth.Code != canonicalHealth.Code || !strings.HasPrefix(textHealth.Header().Get("Content-Type"), "text/plain") || !strings.Contains(textHealth.Body.String(), "status: ") || strings.Contains(textHealth.Body.String(), `"project"`) {
		t.Fatalf("/api/v1/server/healthz.txt did not return plain health text: status=%d content-type=%q body=%s", textHealth.Code, textHealth.Header().Get("Content-Type"), textHealth.Body.String())
	}
	graphqlRequest := func(path string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"query":"{ versionedAPIRoot(apiVersion: \"v1\") { name } }"}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Accept", "application/json")
		server.httpServer.Handler.ServeHTTP(recorder, request)
		return recorder
	}
	canonicalGraphQL := graphqlRequest("/api/v1/server/graphql")
	graphqlAlias := graphqlRequest("/api/graphql")
	if canonicalGraphQL.Code != graphqlAlias.Code || canonicalGraphQL.Header().Get("Content-Type") != graphqlAlias.Header().Get("Content-Type") || canonicalGraphQL.Body.String() != graphqlAlias.Body.String() {
		t.Fatalf("GraphQL alias differs from canonical route: canonical=%d %q %s alias=%d %q %s", canonicalGraphQL.Code, canonicalGraphQL.Header().Get("Content-Type"), canonicalGraphQL.Body.String(), graphqlAlias.Code, graphqlAlias.Header().Get("Content-Type"), graphqlAlias.Body.String())
	}
}

func TestIDEAAPIRoutesExistInGeneratedContract(t *testing.T) {
	data, err := os.ReadFile("../../IDEA.md")
	if err != nil {
		t.Fatal(err)
	}
	contract, err := routesFromDocument(string(data), true)
	if err != nil {
		t.Fatal(err)
	}
	annotated := make(map[string]struct{})
	for _, route := range swagger.RouteAnnotations() {
		annotated[strings.ToLower(route.Method)+" "+route.Path] = struct{}{}
	}
	if len(contract) == 0 {
		t.Fatal("IDEA.md defines no API route contracts")
	}
	for route := range contract {
		if _, ok := annotated[route]; !ok {
			t.Errorf("IDEA.md API contract %q is missing from generated API annotations", route)
		}
		if _, ok := registeredRouteSet(t)[route]; !ok {
			t.Errorf("IDEA.md API contract %q has no router registration", route)
		}
	}
}

func TestTemplateAndIDEARoutesMatchRouterAndOpenAPI(t *testing.T) {
	aiData, err := os.ReadFile("../../AI.md")
	if err != nil {
		t.Fatal(err)
	}
	ideaData, err := os.ReadFile("../../IDEA.md")
	if err != nil {
		t.Fatal(err)
	}
	templateRoutes, err := routesFromDocument(string(aiData), false)
	if err != nil {
		t.Fatal(err)
	}
	projectRoutes, err := routesFromDocument(string(ideaData), true)
	if err != nil {
		t.Fatal(err)
	}
	projectPageRoutes, err := pageRoutesFromDocument(string(ideaData))
	if err != nil {
		t.Fatal(err)
	}
	expected := make(map[string]struct{}, len(templateRoutes)+len(projectRoutes)+len(projectPageRoutes))
	for route := range templateRoutes {
		expected[route] = struct{}{}
	}
	for route := range projectRoutes {
		expected[route] = struct{}{}
	}
	for route := range projectPageRoutes {
		expected[route] = struct{}{}
	}
	registered := registeredRouteSet(t)
	annotated := make(map[string]struct{})
	for _, route := range swagger.RouteAnnotations() {
		key := strings.ToLower(route.Method) + " " + route.Path
		if _, exists := registered[key]; exists &&
			(isPublicAPIRoute(route.Path) || route.Path == "/{slug}" || route.Path == "/{slug}/stats") {
			annotated[key] = struct{}{}
		}
	}
	for route := range expected {
		if _, ok := registered[route]; !ok {
			t.Errorf("contract route %q is missing from router registrations (matching routes: %v)", route, matchingRouteKeys(registered, "/api/"))
		}
		parts := strings.Fields(route)
		path := ""
		if len(parts) == 2 {
			path = parts[1]
		}
		if isPublicAPIRoute(path) || path == "/{slug}" || path == "/{slug}/stats" {
			if _, ok := annotated[route]; !ok {
				t.Errorf("contract route %q is missing from generated OpenAPI annotations", route)
			}
		}
	}
	for route := range annotated {
		if _, ok := registered[route]; !ok {
			t.Errorf("OpenAPI route %q has no router registration", route)
		}
	}
	documentBytes, err := swagger.Document("/")
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(documentBytes, &document); err != nil {
		t.Fatal(err)
	}
	var documentPaths map[string]map[string]json.RawMessage
	if err := json.Unmarshal(document["paths"], &documentPaths); err != nil {
		t.Fatal(err)
	}
	openAPIRoutes := make(map[string]struct{})
	for path, operations := range documentPaths {
		for method := range operations {
			openAPIRoutes[method+" "+path] = struct{}{}
		}
	}
	for route := range expected {
		_, path, _ := strings.Cut(route, " ")
		if !strings.HasPrefix(path, "/api/") && path != "/mcp" {
			continue
		}
		_, inOpenAPI := openAPIRoutes[route]
		if isInternalAPIRoute(path) && inOpenAPI {
			t.Errorf("internal route %q must not appear in OpenAPI", route)
		} else if !isInternalAPIRoute(path) && !inOpenAPI {
			t.Errorf("API route %q is missing from OpenAPI", route)
		}
	}
	for route := range openAPIRoutes {
		if _, documented := expected[route]; !documented {
			t.Errorf("OpenAPI route %q is missing from the AI.md and IDEA.md inventories", route)
		}
	}
	for prefix := range prefixesFromDocument(string(aiData)) {
		prefixBase := strings.TrimSuffix(prefix, "*")
		registeredUnderPrefix := 0
		for route := range registered {
			method, path, ok := strings.Cut(route, " ")
			if !ok || !strings.HasPrefix(path, prefixBase) {
				continue
			}
			registeredUnderPrefix++
			if _, documented := expected[method+" "+path]; !documented {
				t.Errorf("registered route %q under prefix %q is missing an explicit inventory row", route, prefix)
			}
		}
		if registeredUnderPrefix == 0 {
			t.Errorf("route prefix %q has no registered concrete routes", prefix)
		}
	}
}

func TestTemplatePageRoutesMatchRouterAndPageRegistry(t *testing.T) {
	aiData, err := os.ReadFile("../../AI.md")
	if err != nil {
		t.Fatal(err)
	}
	templateRoutes, err := templateRoutesInSection(string(aiData), "## Root-Level Endpoints")
	if err != nil {
		t.Fatal(err)
	}
	ideaData, err := os.ReadFile("../../IDEA.md")
	if err != nil {
		t.Fatal(err)
	}
	projectPageRoutes, err := pageRoutesFromDocument(string(ideaData))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default("unused")
	cfg.Server.Healthz.Root.Enabled = true
	cfg.Server.Privacy.Data.Sold = true
	cfg.Server.Compliance.GDPR = true
	server := New(Options{Config: cfg, Metrics: metrics.New(cfg.Server.Metrics)})
	registered := make(map[string]struct{}, len(server.registeredRoutes))
	for _, route := range server.registeredRoutes {
		registered[strings.ToLower(route.Method)+" "+normalizedRoutePath(route.Path)] = struct{}{}
	}
	pageRoutes := make(map[string]struct{})
	for route := range templateRoutes {
		_, path, ok := strings.Cut(route, " ")
		if !ok || !isTemplatePagePath(path) {
			continue
		}
		pageRoutes[route] = struct{}{}
		if _, ok := registered[route]; !ok {
			t.Errorf("template page route %q has no router registration", route)
		}
	}
	for route := range projectPageRoutes {
		pageRoutes[route] = struct{}{}
		if _, ok := registered[route]; !ok {
			t.Errorf("IDEA.md page route %q has no router registration", route)
		}
	}
	fd := &frontendDeps{cfg: cfg}
	pageRegistry := make(map[string]struct{})
	for _, path := range pageConformanceRoutePatterns(fd) {
		pageRegistry["get "+path] = struct{}{}
	}
	for route := range pageRoutes {
		method, path, _ := strings.Cut(route, " ")
		if method != "get" || path == "/server/preferences/sync/import" || path == "/{slug}" {
			continue
		}
		if _, isPage := pageRegistry[route]; !isPage {
			t.Errorf("rendered template page %q is missing from the page conformance registry", route)
		}
	}
	for route := range registered {
		method, path, ok := strings.Cut(route, " ")
		if !ok || method != "get" || !isTemplatePagePath(path) || path == "/server/preferences/sync/import" {
			continue
		}
		if _, listed := pageRegistry[route]; !listed {
			t.Errorf("registered rendered page %q is missing from the page conformance registry", route)
		}
	}
	for route := range pageRegistry {
		if _, exists := registered[route]; !exists {
			t.Errorf("page conformance registry route %q has no router registration", route)
		}
	}
}

func templateRoutesInSection(document, heading string) (map[string]struct{}, error) {
	lines := strings.Split(document, "\n")
	start := -1
	for index, line := range lines {
		if strings.TrimSpace(line) == heading {
			start = index + 1
			break
		}
	}
	if start < 0 {
		return nil, fmt.Errorf("document has no %q section", heading)
	}
	routes := make(map[string]struct{})
	pathIndex, methodIndex := -1, -1
	inFence := false
	for _, line := range lines[start:] {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			break
		}
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence || !strings.HasPrefix(trimmed, "|") {
			continue
		}
		cells := strings.Split(trimmed, "|")
		for index := 1; index < len(cells); index++ {
			header := strings.ToLower(strings.TrimSpace(cells[index]))
			if header == "endpoint" || header == "path" || header == "route" {
				pathIndex = index
			}
			if header == "method" || header == "methods" {
				methodIndex = index
			}
		}
		if pathIndex < 0 || methodIndex < 0 || pathIndex >= len(cells) || methodIndex >= len(cells) {
			continue
		}
		rawPath := strings.TrimSpace(cells[pathIndex])
		if len(rawPath) < 3 || rawPath[0] != '`' || rawPath[len(rawPath)-1] != '`' || strings.Contains(rawPath[1:len(rawPath)-1], "`") {
			continue
		}
		path := strings.Trim(rawPath, "` ")
		methodCell := strings.TrimSpace(cells[methodIndex])
		if path == "" || methodCell == "ALL" || strings.Contains(path, "*") {
			continue
		}
		for _, method := range strings.FieldsFunc(methodCell, func(char rune) bool { return char == ',' || char == '/' }) {
			method = strings.ToLower(strings.Trim(method, " `"))
			routes[method+" "+normalizedRoutePath(path)] = struct{}{}
		}
	}
	if len(routes) == 0 {
		return nil, fmt.Errorf("document section %q contains no explicit routes", heading)
	}
	return routes, nil
}

func isTemplatePagePath(path string) bool {
	if path != "/" && path != "/healthz" && !strings.HasPrefix(path, "/server/") {
		return false
	}
	return !strings.Contains(path, "/server/metrics") && !strings.HasSuffix(path, ".js")
}

func normalizedRoutePath(path string) string {
	if path == "/" {
		return path
	}
	return strings.TrimSuffix(path, "/")
}

func isInternalAPIRoute(path string) bool {
	return path == "/metrics" || strings.HasPrefix(path, "/metrics/") ||
		path == "/server/metrics" || strings.HasPrefix(path, "/server/metrics/") ||
		strings.Contains(path, "/server/metrics/") || strings.HasSuffix(path, "/server/metrics") ||
		path == "/api/metrics" || strings.HasPrefix(path, "/api/metrics/")
}

func matchingRouteKeys(routes map[string]struct{}, contains string) []string {
	var matches []string
	for route := range routes {
		if strings.Contains(route, contains) {
			matches = append(matches, route)
		}
	}
	return matches
}

func prefixesFromDocument(document string) map[string]struct{} {
	lines := strings.Split(document, "\n")
	prefixes := make(map[string]struct{})
	inFence := false
	for index, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence || !strings.HasPrefix(trimmed, "|") {
			continue
		}
		cells := strings.Split(trimmed, "|")
		pathIndex, methodIndex := -1, -1
		for cellIndex := 1; cellIndex < len(cells); cellIndex++ {
			header := strings.ToLower(strings.TrimSpace(cells[cellIndex]))
			if header == "endpoint" || header == "path" || header == "route" {
				pathIndex = cellIndex
			}
			if header == "method" || header == "methods" {
				methodIndex = cellIndex
			}
		}
		if pathIndex < 0 || methodIndex < 0 {
			continue
		}
		for rowIndex := index + 1; rowIndex < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[rowIndex]), "|"); rowIndex++ {
			row := strings.Split(strings.TrimSpace(lines[rowIndex]), "|")
			if len(row) <= max(pathIndex, methodIndex) || strings.TrimSpace(row[methodIndex]) != " ALL " && strings.TrimSpace(row[methodIndex]) != "ALL" {
				continue
			}
			pathCell := strings.TrimSpace(row[pathIndex])
			if len(pathCell) < 4 || pathCell[0] != '`' || pathCell[len(pathCell)-1] != '`' || strings.Contains(pathCell[1:len(pathCell)-1], "`") {
				continue
			}
			path := strings.Trim(pathCell, "` ")
			if strings.HasSuffix(path, "/*") {
				prefixes[path] = struct{}{}
			}
		}
	}
	return prefixes
}

func registeredRouteSet(t *testing.T) map[string]struct{} {
	t.Helper()
	cfg := config.Default("unused")
	server := New(Options{Config: cfg, Metrics: metrics.New(cfg.Server.Metrics)})
	routes := make(map[string]struct{}, len(server.registeredRoutes))
	for _, route := range server.registeredRoutes {
		routes[strings.ToLower(route.Method)+" "+normalizedRoutePath(route.Path)] = struct{}{}
	}
	return routes
}

// routesFromDocument extracts explicit public route contracts from tables.
// AI.md includes many documentation/example tables, so only tables whose
// header names both a route/endpoint and method are considered.
func routesFromDocument(document string, includeNative bool) (map[string]struct{}, error) {
	section := ""
	if includeNative {
		section = "### API routes"
	}
	return routesFromSection(document, section, includeNative)
}

func pageRoutesFromDocument(document string) (map[string]struct{}, error) {
	return routesFromSection(document, "### Page routes", true)
}

func routesFromSection(document, section string, includeNative bool) (map[string]struct{}, error) {
	lines := strings.Split(document, "\n")
	start, end := 0, len(lines)
	if section != "" {
		start, end = -1, len(lines)
		for i, line := range lines {
			if strings.TrimSpace(line) == section {
				start = i + 1
				break
			}
		}
		if start < 0 {
			return nil, fmt.Errorf("document has no %q section", section)
		}
		for i := start; i < len(lines); i++ {
			if strings.HasPrefix(strings.TrimSpace(lines[i]), "### ") {
				end = i
				break
			}
		}
	}
	routes := make(map[string]struct{})
	pathIndex, methodIndex := -1, -1
	inFence := false
	for lineIndex, line := range lines[start:end] {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			inFence = !inFence
			pathIndex, methodIndex = -1, -1
			continue
		}
		if inFence {
			continue
		}
		cells := strings.Split(line, "|")
		if len(cells) < 3 {
			pathIndex, methodIndex = -1, -1
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(cells[0]), "---") {
			continue
		}
		headerPath, headerMethod := -1, -1
		for i := 1; i < len(cells); i++ {
			header := strings.ToLower(strings.TrimSpace(cells[i]))
			if header == "route" || header == "endpoint" || header == "path" {
				headerPath = i
			}
			if header == "method" || header == "methods" {
				headerMethod = i
			}
		}
		if headerPath >= 0 && headerMethod >= 0 {
			pathIndex, methodIndex = headerPath, headerMethod
			continue
		}
		if pathIndex < 0 {
			continue
		}
		if methodIndex < 0 {
			continue
		}
		if pathIndex >= len(cells) || methodIndex >= len(cells) {
			pathIndex, methodIndex = -1, -1
			continue
		}
		rawPath := strings.TrimSpace(cells[pathIndex])
		if len(rawPath) < 3 || rawPath[0] != '`' || rawPath[len(rawPath)-1] != '`' || strings.Contains(rawPath[1:len(rawPath)-1], "`") {
			continue
		}
		path := strings.Trim(rawPath, "` ")
		if path == "" || strings.Contains(path, "{official_site}") || strings.Contains(path, "...") || strings.Contains(path, "…") {
			continue
		}
		if strings.Contains(path, "/cli/binaries/") {
			path = "/cli/binaries/{name}"
		}
		if strings.Contains(path, "/api/{api_version}/{resource}") || strings.Contains(path, "*") {
			continue
		}
		if !isPublicAPIRoute(path) && !includeNative {
			continue
		}
		if !isHTTPMethodCell(cells[methodIndex]) {
			continue
		}
		methods := strings.FieldsFunc(strings.TrimSpace(cells[methodIndex]), func(char rune) bool { return char == ',' || char == '/' })
		paths := []string{path}
		if strings.Contains(path, "[/{service}]") {
			base := strings.TrimSuffix(path, "[/{service}]")
			paths = []string{base, base + "/prometheus", base + "/grafana", base + "/loki"}
		}
		for _, method := range methods {
			method = strings.ToLower(strings.Trim(method, " `"))
			for _, routePath := range paths {
				routes[method+" "+normalizedRoutePath(routePath)] = struct{}{}
			}
		}
		_ = lineIndex
	}
	if len(routes) == 0 {
		return nil, fmt.Errorf("document contains no explicit public routes")
	}
	return routes, nil
}

func isPublicAPIRoute(path string) bool {
	return strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/cli/") ||
		path == "/mcp" || path == "/metrics" || strings.HasPrefix(path, "/metrics/") ||
		path == "/server/metrics" || strings.HasPrefix(path, "/server/metrics/")
}

func isHTTPMethodCell(cell string) bool {
	allowed := map[string]struct{}{"GET": {}, "POST": {}, "PUT": {}, "PATCH": {}, "DELETE": {}, "HEAD": {}, "OPTIONS": {}}
	for _, method := range strings.FieldsFunc(strings.TrimSpace(cell), func(char rune) bool { return char == ',' || char == '/' }) {
		method = strings.ToUpper(strings.Trim(method, " `"))
		if _, ok := allowed[method]; !ok {
			return false
		}
	}
	return strings.TrimSpace(cell) != ""
}

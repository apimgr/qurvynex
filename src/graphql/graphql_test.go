package graphql

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/apimgr/shortner/src/common/i18n"
	"github.com/apimgr/shortner/src/routecontract"
	"github.com/apimgr/shortner/src/swagger"
	"github.com/graphql-go/graphql/language/parser"
	"github.com/graphql-go/graphql/language/source"
)

func TestEmbeddedSchemaMatchesExecutableSchema(t *testing.T) {
	generated, err := SchemaSDLDocument()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parser.Parse(parser.ParseParams{Source: source.NewSource(&source.Source{Name: "schema.graphql", Body: generated})}); err != nil {
		t.Fatalf("generated GraphQL SDL is invalid: %v", err)
	}
	if !bytes.Equal(SDLDocument(), generated) {
		t.Fatal("embedded GraphQL SDL is stale; review generated API candidates before promotion")
	}
}

func TestDocumentQueriesUsesExecutableSchema(t *testing.T) {
	queries, err := DocumentQueries()
	if err != nil {
		t.Fatal(err)
	}
	foundHealth := false
	foundVersionArgument := false
	for _, query := range queries {
		if query.Name == "health" {
			foundHealth = true
			for _, arg := range query.Args {
				if arg == "apiVersion: String!" {
					foundVersionArgument = true
				}
			}
		}
	}
	if !foundHealth || !foundVersionArgument {
		t.Errorf("generated query inventory missing expected field or argument: %+v", queries)
	}
}

func TestHealthGraphQLSchemaMatchesPublicHealthFields(t *testing.T) {
	generated, err := SchemaSDLDocument()
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"dbType: String!", "dbLocality: String!", "degradedReasons: [String!]", "cache: HealthFeaturesCache!", "geoip: String!"} {
		if !bytes.Contains(generated, []byte(field)) {
			t.Errorf("generated GraphQL health schema is missing %q", field)
		}
	}
}

func TestLocalizedSchemaDescriptions(t *testing.T) {
	generated, err := IntrospectionDocument("es")
	if err != nil {
		t.Fatal(err)
	}
	for _, description := range []string{"Consultas de solo lectura", "Listar enlaces", "Resultado tipado de una lectura documentada de la API pública.", "El código de ruta de la URL corta.", "Comprobación de estado nombrada que informa el servidor.", "Estado actual de la comprobación."} {
		if !bytes.Contains(generated, []byte(description)) {
			t.Errorf("localized GraphQL descriptions missing %q", description)
		}
	}
	if t.Failed() {
		t.Fatalf("localized GraphQL descriptions missing: %s", generated[:min(len(generated), 500)])
	}
}

func TestProjectGraphQLRouteInventoryMatchesIDEA(t *testing.T) {
	contents, err := os.ReadFile("../../IDEA.md")
	if err != nil {
		t.Fatal(err)
	}
	section := string(contents)
	start := strings.Index(section, "### API routes")
	if start < 0 {
		t.Fatal("IDEA.md is missing the API routes inventory")
	}
	section = section[start:]
	if end := strings.Index(section[1:], "\n### "); end >= 0 {
		section = section[:end+1]
	}
	var got []string
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "|") || !strings.Contains(line, "/api/{api_version}/links") || !strings.Contains(line, "GET") {
			continue
		}
		columns := strings.Split(line, "|")
		if len(columns) < 8 {
			t.Fatalf("malformed API inventory row: %s", line)
		}
		field := strings.TrimSpace(columns[6])
		field = strings.Trim(strings.TrimPrefix(field, "`"), "`")
		if field != "-" {
			got = append(got, field)
		}
	}
	var want []string
	for _, route := range swagger.RouteAnnotations() {
		if route.Method == "get" && strings.HasPrefix(route.Path, "/api/{api_version}/links") && isPublicGraphQLReadRoute(route) {
			want = append(want, graphQLFieldName(route.OperationID))
		}
	}
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("IDEA.md GraphQL fields = %v, generated public reads = %v", got, want)
	}
}

type testResolver struct {
	readPath string
	readErr  error
	response any
}

func (r *testResolver) APIRead(path string) (any, error) {
	r.readPath = path
	if r.readErr != nil {
		return nil, r.readErr
	}
	if r.response != nil {
		return r.response, nil
	}
	return map[string]any{"status": "healthy", "checks": map[string]any{"database": "ok"}, "stats": map[string]any{"requests_total": int64(7)}}, nil
}

func TestSchemaExposesOnlyPublicDocumentedReadRoutes(t *testing.T) {
	schema, err := Schema()
	if err != nil {
		t.Fatal(err)
	}
	fields := schema.QueryType().Fields()
	for _, name := range []string{"health", "links", "link", "linkStats", "versionedAPIRoot"} {
		if fields[name] == nil {
			t.Errorf("GraphQL query field %q is missing", name)
		}
	}
	for _, name := range []string{"apiHealth", "preferences", "syncPreferences", "contactForm", "openAPI", "openAPIAlias", "createLink", "updateLink", "deleteLink", "importSyncedPreferences", "downloadCLIBinary", "executeGraphQLGet", "checkAuthorization", "listTokens", "getMetrics", "getAPIMetrics", "getRootMetrics", "getGrafanaMetrics"} {
		if fields[name] != nil {
			t.Errorf("GraphQL query field %q must not be exposed", name)
		}
	}
	linkArgs := make(map[string]struct{}, len(fields["links"].Args))
	for _, arg := range fields["links"].Args {
		linkArgs[arg.Name()] = struct{}{}
	}
	for _, name := range []string{"q", "expiry", "sort", "page", "limit"} {
		if _, ok := linkArgs[name]; !ok {
			t.Errorf("GraphQL links query is missing generated REST argument %q", name)
		}
	}
}

func TestGraphQLPersonalizedReadsAndHealthAliasesAreExcluded(t *testing.T) {
	for _, route := range swagger.RouteAnnotations() {
		if route.Path == "/api/{api_version}/server/preferences" || route.Path == "/api/{api_version}/server/preferences/sync" || route.Path == "/api/healthz" {
			if isPublicGraphQLReadRoute(route) {
				t.Errorf("personalized or aliased health route %s is exposed as a GraphQL field", route.Path)
			}
		}
		if route.Path == "/api/{api_version}/server/healthz" && !isPublicGraphQLReadRoute(route) {
			t.Error("canonical versioned health route must provide the one GraphQL health field")
		}
	}
}

func TestGraphQLExcludesDocumentStatefulAndRedirectReads(t *testing.T) {
	for _, operationID := range []string{"getOpenAPI", "getOpenAPIAlias", "getContactForm"} {
		var route *swagger.Route
		for _, candidate := range swagger.RouteAnnotations() {
			if candidate.OperationID == operationID {
				copy := candidate
				route = &copy
				break
			}
		}
		if route == nil {
			t.Fatalf("route %q is missing", operationID)
		}
		if isPublicGraphQLReadRoute(*route) {
			t.Errorf("%s (%s) must be excluded from GraphQL", operationID, route.Path)
		}
	}
}

func TestVersionedAPIRootIsGraphQLReadButTrailingSlashRedirectIsNot(t *testing.T) {
	var rootFound bool
	for _, route := range swagger.RouteAnnotations() {
		if route.Path == "/api/{api_version}" && route.OperationID == "getVersionedAPIRoot" {
			rootFound = true
			if !isPublicGraphQLReadRoute(route) {
				t.Fatal("slash-free versioned discovery route must be a GraphQL read")
			}
		}
		if route.Path == "/api/{api_version}/" {
			t.Fatal("trailing-slash API root redirect must not be registered as a GraphQL read")
		}
	}
	if !rootFound {
		t.Fatal("slash-free versioned API discovery route is missing")
	}
	schema, err := SchemaSDLDocument()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(schema, []byte("versionedAPIRoot(apiVersion: String!):")) {
		t.Fatal("generated GraphQL schema does not expose versionedAPIRoot with its required path argument")
	}
}

func TestGraphQLMapsUseSortedKeyValueEntriesAndTypedJSONValues(t *testing.T) {
	entries := mapEntries(map[string]any{"z": int64(3), "a": map[string]any{"enabled": true}}, true)
	if len(entries) != 2 || entries[0]["key"] != "a" || entries[1]["key"] != "z" {
		t.Fatalf("map entries = %#v, want sorted key/value entries", entries)
	}
	aValue, ok := entries[0]["value"].(map[string]any)
	if !ok || aValue["kind"] != "object" {
		t.Fatalf("object map value = %#v, want typed JSONValue object", entries[0]["value"])
	}
	nested := aValue["objectValue"].([]map[string]any)
	if len(nested) != 1 || nested[0]["key"] != "enabled" || nested[0]["value"].(map[string]any)["booleanValue"] != true {
		t.Fatalf("nested map value = %#v, want typed boolean entry", nested)
	}
	schema, err := SchemaSDLDocument()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"type LinkStatsReferrersEntry {", "key: String!", "value: Int"} {
		if !bytes.Contains(schema, []byte(want)) {
			t.Errorf("generated schema is missing %q", want)
		}
	}
	if bytes.Contains(schema, []byte("scalar JSON")) {
		t.Fatal("generated schema uses a JSON scalar for map values")
	}
	for _, excluded := range []string{"openAPI(", "openAPIAlias:", "contactForm("} {
		if bytes.Contains(schema, []byte(excluded)) {
			t.Errorf("generated schema contains excluded field %q", excluded)
		}
	}
}

func TestGraphQLFieldNamesRetainVerbOnCollision(t *testing.T) {
	got := graphQLFieldNames([]string{"getItems", "items", "fetchWidgets"})
	want := []string{"getItems", "items", "widgets"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("graphQLFieldNames() = %v, want %v", got, want)
	}
}

func TestGraphQLRouteVisibilityExcludesBinaryReads(t *testing.T) {
	route := routecontract.Route{Method: "get", Auth: routecontract.AuthNone, Binary: "application/octet-stream"}
	if isPublicGraphQLReadRoute(route) {
		t.Fatal("binary route must not be exposed in GraphQL")
	}
}

func TestHandlerRunsReadOnlyRESTRoute(t *testing.T) {
	resolver := &testResolver{}
	handler := Handler(func(*http.Request) Resolver { return resolver })
	req := httptest.NewRequest(http.MethodPost, "/api/graphql", strings.NewReader(`{"query":"{ health(apiVersion: \"v1\") { status checks { name status message } stats { name value } } }"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if resolver.readPath != "/api/v1/server/healthz" {
		t.Errorf("read path = %q, want /api/v1/server/healthz", resolver.readPath)
	}
	var result struct {
		Data map[string]map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if got := result.Data["health"]["status"]; got != "healthy" {
		t.Errorf("GraphQL REST result = %v, want status=healthy", result.Data["health"])
	}
	checks, _ := result.Data["health"]["checks"].([]any)
	if len(checks) != 1 || checks[0].(map[string]any)["name"] != "database" {
		t.Errorf("GraphQL health checks = %#v, want one named entry", checks)
	}
	stats, _ := result.Data["health"]["stats"].([]any)
	if len(stats) != 1 || stats[0].(map[string]any)["name"] != "requests_total" {
		t.Errorf("GraphQL health stats = %#v, want one named entry", stats)
	}
}

func TestHandlerRunsVersionedAPIRootRead(t *testing.T) {
	resolver := &testResolver{}
	handler := Handler(func(*http.Request) Resolver { return resolver })
	req := httptest.NewRequest(http.MethodPost, "/api/graphql", strings.NewReader(`{"query":"{ versionedAPIRoot(apiVersion: \"v1\") { name } }"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if resolver.readPath != "/api/v1" {
		t.Errorf("read path = %q, want /api/v1", resolver.readPath)
	}
}

func TestHandlerPreservesRESTErrorExtensions(t *testing.T) {
	resolver := &testResolver{readErr: RESTFailure{Message: "missing", Code: "not_found", Status: http.StatusNotFound}}
	handler := Handler(func(*http.Request) Resolver { return resolver })
	req := httptest.NewRequest(http.MethodPost, "/api/graphql", strings.NewReader(`{"query":"{ health(apiVersion: \"v1\") { status } }"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var response struct {
		Errors []struct {
			Extensions map[string]any `json:"extensions"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Errors) != 1 || response.Errors[0].Extensions["code"] != "not_found" || response.Errors[0].Extensions["status"] != float64(http.StatusNotFound) {
		t.Fatalf("GraphQL errors = %#v, want REST code and status extensions", response.Errors)
	}
}

func TestHandlerLocalizesUnsupportedMethodResponse(t *testing.T) {
	handler := Handler(func(*http.Request) Resolver { return &testResolver{} })
	req := httptest.NewRequest(http.MethodPut, "/api/v1/server/graphql", nil)
	req.Header.Set("Accept-Language", "es")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)

	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusMethodNotAllowed)
	}
	if got, want := strings.TrimSpace(response.Body.String()), i18n.Translate("es", "errors.method_not_allowed"); got != want {
		t.Fatalf("body = %q, want localized message %q", got, want)
	}
}

func TestHandlerReadsGetQueryVariablesAndOperationName(t *testing.T) {
	resolver := &testResolver{}
	handler := Handler(func(*http.Request) Resolver { return resolver })
	query := `query Health($version: String!) { health(apiVersion: $version) { status } }`
	values := url.Values{
		"query":         {query},
		"variables":     {`{"version":"v1"}`},
		"operationName": {"Health"},
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql?"+values.Encode(), nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if resolver.readPath != "/api/v1/server/healthz" {
		t.Errorf("read path = %q, response %s; want versioned health route", resolver.readPath, rec.Body.String())
	}
}

func TestHandlerGetWithoutQueryReturnsUsage(t *testing.T) {
	handler := Handler(func(*http.Request) Resolver { return &testResolver{} })
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql", nil))
	if rec.Code != http.StatusUnprocessableEntity || rec.Header().Get("Content-Type") != "application/graphql-response+json" {
		t.Fatalf("GET without query = %d %q, want 422 GraphQL response", rec.Code, rec.Header().Get("Content-Type"))
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if _, ok := body["data"]; ok || !strings.Contains(string(body["errors"]), "Missing required query parameter: query") {
		t.Fatalf("GET without query response = %s, want errors only", rec.Body.String())
	}
}

func TestHandlerGetRejectsMalformedVariables(t *testing.T) {
	handler := Handler(func(*http.Request) Resolver { return &testResolver{} })
	values := url.Values{"query": {"{ health(apiVersion: \"v1\") { status } }"}, "variables": {"{"}}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql?"+values.Encode(), nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
	}
}

func TestHandlerReadsFormVariablesWithoutJavaScript(t *testing.T) {
	resolver := &testResolver{}
	handler := Handler(func(*http.Request) Resolver { return resolver })
	form := "query=" + url.QueryEscape("query Health($version: String!) { health(apiVersion: $version) { status } }") +
		"&operationName=Health&variables=" + url.QueryEscape(`{"version":"v1"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/graphql", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if resolver.readPath != "/api/v1/server/healthz" {
		t.Errorf("read path = %q, want variable-resolved health path", resolver.readPath)
	}
}

func TestHandlerRejectsMalformedFormVariables(t *testing.T) {
	handler := Handler(func(*http.Request) Resolver { return &testResolver{} })
	form := "query=" + url.QueryEscape("{ health(apiVersion: \"v1\") { status } }") + "&variables=" + url.QueryEscape("{")
	req := httptest.NewRequest(http.MethodPost, "/api/graphql", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
	}
}

func TestHandlerRejectsExcessiveQueryComplexity(t *testing.T) {
	fields := make([]string, maxQueryFields+1)
	for i := range fields {
		fields[i] = fmt.Sprintf("f%d: link(slug: \"abc\") { shortCode }", i)
	}
	query := "{" + strings.Join(fields, " ") + "}"
	if !exceedsQueryComplexity(query) {
		t.Fatal("exceedsQueryComplexity() = false, want true")
	}
	handler := Handler(func(*http.Request) Resolver { return &testResolver{} })
	req := httptest.NewRequest(http.MethodPost, "/api/graphql", strings.NewReader(`{"query":`+strconvQuote(query)+`}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "complexity limit") {
		t.Errorf("response %q does not explain complexity limit", rec.Body.String())
	}
}

func strconvQuote(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

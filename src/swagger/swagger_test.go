package swagger

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/apimgr/qurvynex/src/routecontract"
)

func TestEmbeddedDocumentMatchesRouteGenerator(t *testing.T) {
	generated, err := Document("/")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(embeddedDocument, generated) {
		t.Fatal("embedded OpenAPI document is stale; review generated API candidates before promotion")
	}
}

func TestHandlerServesEmbeddedDocumentWithRequestServerURL(t *testing.T) {
	handler := Handler(func(*http.Request) string { return "https://qurvynex.example/prefix" })
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/swagger", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	var document struct {
		Servers []struct {
			URL string `json:"url"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Servers) != 1 || document.Servers[0].URL != "https://qurvynex.example/prefix" {
		t.Fatalf("servers = %+v, want runtime request URL", document.Servers)
	}
}

func TestDocumentIncludesRegisteredAliasesAndContractDetails(t *testing.T) {
	body, err := Document("https://qurvynex.example")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths      map[string]map[string]map[string]any `json:"paths"`
		Components struct {
			Schemas         map[string]any `json:"schemas"`
			SecuritySchemes map[string]any `json:"securitySchemes"`
		} `json:"components"`
	}
	if err := json.Unmarshal(body, &document); err != nil {
		t.Fatal(err)
	}
	for path, method := range map[string]string{
		"/api/healthz":                               "get",
		"/api/autodiscover":                          "get",
		"/api/{api_version}/server/auth/check":       "get",
		"/api/{api_version}/links/{slug}":            "patch",
		"/api/{api_version}/cli/binaries/{filename}": "get",
	} {
		if _, ok := document.Paths[path][method]; !ok {
			t.Errorf("OpenAPI document missing %s %s", method, path)
		}
	}
	if _, ok := document.Paths["/cli/binaries/{name}"]; ok {
		t.Error("unversioned CLI binary route must not appear in OpenAPI")
	}
	if _, ok := document.Paths["/healthz"]; ok {
		t.Error("frontend health alias must not be advertised in OpenAPI")
	}
	if _, ok := document.Paths["/api/{api_version}/server/metrics/grafana"]; ok {
		t.Error("internal metrics endpoint must not be advertised in OpenAPI")
	}
	if _, ok := document.Paths["/api/{api_version}/links/{slug}"]["patch"]["parameters"]; !ok {
		t.Error("path parameter is not documented")
	}
	if _, ok := document.Paths["/api/{api_version}/links"]["post"]["requestBody"]; !ok {
		t.Error("request body is not documented")
	}
	listParameters, ok := document.Paths["/api/{api_version}/links"]["get"]["parameters"].([]any)
	if !ok {
		t.Fatal("list parameters are missing")
	}
	listParameterNames := make(map[string]bool, len(listParameters))
	for _, raw := range listParameters {
		parameter, ok := raw.(map[string]any)
		if ok {
			if name, ok := parameter["name"].(string); ok {
				listParameterNames[name] = true
			}
		}
	}
	for _, name := range []string{"q", "expiry", "sort", "page", "limit"} {
		if !listParameterNames[name] {
			t.Errorf("list endpoint is missing documented %q query parameter", name)
		}
	}
	if _, ok := document.Paths["/api/{api_version}/server/preferences/tokens"]["get"]["security"]; !ok {
		t.Error("token authorization is not documented")
	}
	graphqlGet := document.Paths["/api/{api_version}/server/graphql"]["get"]
	graphqlParams, ok := graphqlGet["parameters"].([]any)
	if !ok || len(graphqlParams) != 4 {
		t.Fatalf("GraphQL GET parameters = %v, want one path and three query parameters", graphqlGet["parameters"])
	}
	graphqlAliasGet := document.Paths["/api/graphql"]["get"]
	graphqlAliasParams, ok := graphqlAliasGet["parameters"].([]any)
	if !ok || len(graphqlAliasParams) != 3 {
		t.Fatalf("GraphQL alias GET parameters = %v, want three query parameters", graphqlAliasGet["parameters"])
	}
	if _, hasBody := graphqlGet["requestBody"]; hasBody {
		t.Error("GraphQL GET must use query parameters, not a request body")
	}
	deleteResponse := document.Paths["/api/{api_version}/links/{slug}"]["delete"]["responses"].(map[string]any)["200"].(map[string]any)
	deleteSchema := deleteResponse["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if deleteSchema["$ref"] != "#/components/schemas/DeleteLinkResponse" {
		t.Errorf("delete response schema = %v", deleteSchema["$ref"])
	}
	openAPIResponse := document.Paths["/api/swagger"]["get"]["responses"].(map[string]any)["200"].(map[string]any)
	openAPISchema := openAPIResponse["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if openAPISchema["$ref"] != "#/components/schemas/OpenAPIDocument" {
		t.Errorf("OpenAPI endpoint response schema = %v", openAPISchema["$ref"])
	}
	updateToken := document.Paths["/api/{api_version}/server/preferences/tokens/{token_id}"]["patch"]
	updateBody := updateToken["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
	if updateBody["example"] == nil {
		t.Error("token update request example is missing")
	}
	if aliasExample := document.Paths["/api/graphql"]["post"]["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["example"]; aliasExample == nil {
		t.Error("GraphQL alias request example is missing")
	}
	reportPath := document.Paths["/api/{api_version}/server/reports/{name}"]["post"]
	reportContent := reportPath["requestBody"].(map[string]any)["content"].(map[string]any)
	if _, ok := reportContent["application/csp-report"]; !ok {
		t.Error("legacy reporting media type is missing")
	}
	if _, ok := reportContent["application/reports+json"]; !ok {
		t.Error("modern reporting media type is missing")
	}
	if _, ok := reportContent["application/json"]; !ok {
		t.Error("JavaScript error reporting media type is missing")
	}
	pathParameters := reportPath["parameters"].([]any)
	nameParameter := pathParameters[1].(map[string]any)
	if nameParameter["name"] != "name" || nameParameter["required"] != true {
		t.Fatalf("report path parameter = %v, want required name", nameParameter)
	}
	nameSchema := nameParameter["schema"].(map[string]any)
	values, ok := nameSchema["enum"].([]any)
	if !ok || len(values) != 7 || values[0] != "csp" || values[1] != "nel" || values[2] != "default" || values[6] != "error" {
		t.Fatalf("report name enum = %v", values)
	}
	reportSchema := document.Components.Schemas["ReportPayload"].(map[string]any)
	variants, ok := reportSchema["oneOf"].([]any)
	if !ok || len(variants) != 2 {
		t.Errorf("report payload variants = %v, want object and array schemas", reportSchema["oneOf"])
	} else {
		modernEntry := variants[1].(map[string]any)["items"].(map[string]any)
		if nullable := modernEntry["properties"].(map[string]any)["body"].(map[string]any)["nullable"]; nullable != true {
			t.Errorf("modern report body nullable = %v, want true", nullable)
		}
	}
	if _, ok := document.Components.Schemas["APIError"]; !ok {
		t.Error("API error schema is not documented")
	}
	if len(document.Components.SecuritySchemes) != 2 {
		t.Errorf("security schemes = %d, want bearer and API key", len(document.Components.SecuritySchemes))
	}
	if err := checkSchemaReferences(body); err != nil {
		t.Fatal(err)
	}
	health := document.Components.Schemas["Health"].(map[string]any)
	healthProperties := health["properties"].(map[string]any)
	for _, field := range []string{"db_type", "db_locality", "degraded_reasons"} {
		if _, ok := healthProperties[field]; !ok {
			t.Errorf("Health schema is missing %q", field)
		}
	}
	requiredHealthFields := map[string]bool{}
	for _, value := range health["required"].([]any) {
		requiredHealthFields[value.(string)] = true
	}
	if !requiredHealthFields["db_type"] || !requiredHealthFields["db_locality"] {
		t.Error("Health schema must require db_type and db_locality")
	}
	features := healthProperties["features"].(map[string]any)["properties"].(map[string]any)
	if got := features["geoip"].(map[string]any)["type"]; got != "string" {
		t.Errorf("Health features.geoip type = %v, want string", got)
	}
	if _, ok := features["cache"].(map[string]any)["properties"].(map[string]any)["fallback"]; !ok {
		t.Error("Health schema is missing features.cache.fallback")
	}
	if _, ok := features["database"].(map[string]any)["properties"].(map[string]any)["fallback"]; !ok {
		t.Error("Health schema is missing optional features.database.fallback")
	}
	checks := healthProperties["checks"].(map[string]any)
	if _, ok := checks["additionalProperties"].(map[string]any); !ok {
		t.Error("Health checks schema must allow dynamically registered dataset checks")
	}
	links := document.Paths["/api/{api_version}/links"]
	createResponses := links["post"]["responses"].(map[string]any)
	if _, ok := createResponses["201"]; !ok {
		t.Fatal("link creation must document its actual 201 status")
	}
	if _, ok := createResponses["200"]; ok {
		t.Fatal("link creation must not document a 200 success status")
	}
	createBody := links["post"]["requestBody"].(map[string]any)
	createSchema := createBody["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if createSchema["$ref"] != "#/components/schemas/CreateLinkRequest" {
		t.Errorf("create schema ref = %v", createSchema["$ref"])
	}
	linkListParameters := links["get"]["parameters"].([]any)
	queryParameters := map[string]bool{}
	for _, parameter := range linkListParameters {
		item := parameter.(map[string]any)
		if item["in"] == "query" {
			queryParameters[item["name"].(string)] = true
		}
	}
	if !queryParameters["page"] || !queryParameters["limit"] {
		t.Errorf("list query parameters = %v, want page and limit", queryParameters)
	}
	patchResponses := document.Paths["/api/{api_version}/links/{slug}"]["patch"]["responses"].(map[string]any)
	if _, ok := patchResponses["201"]; ok {
		t.Fatal("link update must not document a 201 status")
	}
	patchSchema := patchResponses["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if patchSchema["$ref"] != "#/components/schemas/UpdateLinkResponse" {
		t.Errorf("patch response schema ref = %v", patchSchema["$ref"])
	}
	reportResponses := reportPath["responses"].(map[string]any)
	if _, ok := reportResponses["204"]; !ok {
		t.Fatal("report endpoint must document its actual 204 status")
	}
	if _, ok := reportResponses["429"]; !ok {
		t.Fatal("report endpoint must document rate limiting with 429")
	}
	if _, ok := reportResponses["415"]; !ok {
		t.Fatal("report endpoint must document unsupported media types with 415")
	}
	if response := reportResponses["429"].(map[string]any); response["content"] != nil {
		t.Fatal("report endpoint's 429 response must document an empty body")
	}
	if _, ok := reportResponses["201"]; ok {
		t.Fatal("report endpoint must not document 201")
	}
}

func TestMountConditionIsGeneratedAndFiltersServedDocument(t *testing.T) {
	registry := routecontract.New()
	if err := registry.Add(routecontract.Route{
		Method: "GET", Path: "/api/v1/optional", OperationID: "getOptional",
		Summary: "Optional route", Listed: true, MountCondition: "server.optional.enabled",
	}); err != nil {
		t.Fatal(err)
	}
	generated, err := DocumentWithRegistry(registry, "/")
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(generated, &document); err != nil {
		t.Fatal(err)
	}
	paths := document["paths"].(map[string]any)
	operation := paths["/api/v1/optional"].(map[string]any)["get"].(map[string]any)
	if operation["x-mounted-when"] != "server.optional.enabled" {
		t.Fatalf("x-mounted-when = %v", operation["x-mounted-when"])
	}
	filterUnmountedOperations(document, registry, func(string) bool { return false })
	if _, exists := paths["/api/v1/optional"]; exists {
		t.Fatal("disabled operation remained in served document")
	}
}

func TestProtectedAPIOperationsStayInGeneratedSupersetAndLeaveServedDocs(t *testing.T) {
	registry := routecontract.New()
	for _, route := range []routecontract.Route{
		{Method: http.MethodGet, Path: "/api/v1/operator", OperationID: "getOperator", Summary: "Operator route", Auth: routecontract.AuthOperator},
		{Method: http.MethodGet, Path: "/api/v1/service", OperationID: "getService", Summary: "Service route", Auth: routecontract.AuthService},
		{Method: http.MethodGet, Path: "/api/v1/internal", OperationID: "getInternal", Summary: "Internal route", Auth: routecontract.AuthOperator, Internal: true},
		{Method: http.MethodGet, Path: "/api/v1/public-hidden", OperationID: "getPublicHidden", Summary: "Unlisted public route"},
	} {
		if err := registry.Add(route); err != nil {
			t.Fatal(err)
		}
	}

	generated, err := DocumentWithRegistry(registry, "/")
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(generated, &document); err != nil {
		t.Fatal(err)
	}
	paths := document["paths"].(map[string]any)
	for _, path := range []string{"/api/v1/operator", "/api/v1/service"} {
		operations, ok := paths[path].(map[string]any)
		if !ok {
			t.Errorf("generated superset missing protected route %s", path)
			continue
		}
		operation := operations["get"].(map[string]any)
		if listed, exists := operation["x-listed"].(bool); !exists || listed {
			t.Errorf("generated %s operation x-listed = %v, want false", path, operation["x-listed"])
		}
	}
	for _, path := range []string{"/api/v1/internal", "/api/v1/public-hidden"} {
		if _, exists := paths[path]; exists {
			t.Errorf("generated superset unexpectedly contains %s", path)
		}
	}

	filterUnmountedOperations(document, registry, func(string) bool { return true })
	paths = document["paths"].(map[string]any)
	for _, path := range []string{"/api/v1/operator", "/api/v1/service"} {
		if _, exists := paths[path]; exists {
			t.Errorf("served document unexpectedly contains protected route %s", path)
		}
	}
}

func TestSwaggerUIAnnotationsOmitProtectedAndInternalRoutes(t *testing.T) {
	registry := routecontract.New()
	for _, route := range []routecontract.Route{
		{Method: http.MethodGet, Path: "/api/v1/operator", OperationID: "getOperator", Summary: "Operator route", Auth: routecontract.AuthOperator},
		{Method: http.MethodGet, Path: "/api/v1/service", OperationID: "getService", Summary: "Service route", Auth: routecontract.AuthService},
		{Method: http.MethodGet, Path: "/api/v1/internal", OperationID: "getInternal", Summary: "Internal route", Internal: true},
		{Method: http.MethodGet, Path: "/api/v1/public", OperationID: "getPublic", Summary: "Public route", Listed: true},
	} {
		if err := registry.Add(route); err != nil {
			t.Fatal(err)
		}
	}

	routes := SwaggerUIRoutesForRegistry(registry)
	if len(routes) != 1 || routes[0].Path != "/api/v1/public" {
		t.Fatalf("Swagger UI routes = %+v, want only the public route", routes)
	}
}

func TestLocalizedDocumentDescriptions(t *testing.T) {
	body, err := Document("https://qurvynex.example", "es")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths map[string]map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(body, &document); err != nil {
		t.Fatal(err)
	}
	operation := document.Paths["/api/{api_version}/links"]["get"]
	if operation["summary"] != "Listar enlaces cortos" || operation["description"] != "Operación de API documentada." || operation["x-description"] != "Operación de API documentada." {
		t.Fatalf("localized OpenAPI operation = %+v", operation)
	}
}

func checkSchemaReferences(body []byte) error {
	var root any
	if err := json.Unmarshal(body, &root); err != nil {
		return err
	}
	var schemas map[string]any
	if document, ok := root.(map[string]any); ok {
		components, _ := document["components"].(map[string]any)
		schemas, _ = components["schemas"].(map[string]any)
	}
	var visit func(any) error
	visit = func(value any) error {
		switch item := value.(type) {
		case map[string]any:
			if ref, ok := item["$ref"].(string); ok {
				const prefix = "#/components/schemas/"
				if len(ref) < len(prefix) || ref[:len(prefix)] != prefix {
					return fmt.Errorf("unsupported schema reference %q", ref)
				}
				name := ref[len(prefix):]
				if _, ok := schemas[name]; !ok {
					return fmt.Errorf("schema reference %q is undefined", ref)
				}
			}
			for _, child := range item {
				if err := visit(child); err != nil {
					return err
				}
			}
		case []any:
			for _, child := range item {
				if err := visit(child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return visit(root)
}

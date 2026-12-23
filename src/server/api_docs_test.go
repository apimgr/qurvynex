package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	apiGraphql "github.com/apimgr/qurvynex/src/graphql"
	"github.com/apimgr/qurvynex/src/swagger"
)

func TestGraphQLAPIReadUsesDocumentedReadRoute(t *testing.T) {
	apiRouter := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		if r.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("path = %s, want versioned health path", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("authorization header was not carried into the REST resolver")
		}
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("Accept = %q, want application/json", r.Header.Get("Accept"))
		}
		if r.Header.Get("Accept-Encoding") != "" {
			t.Errorf("Accept-Encoding = %q, want encoding negotiation disabled for the internal read", r.Header.Get("Accept-Encoding"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"snake_case":"yes"}}`))
	})
	original := httptest.NewRequest(http.MethodPost, "/api/graphql", nil)
	original.Header.Set("Authorization", "Bearer test-token")
	original.Header.Set("Accept-Encoding", "gzip")
	result, err := graphQLAPIRead(apiRouter, original, "/api/v1/server/healthz")
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := result.(map[string]any); !ok || got["snake_case"] != "yes" {
		t.Errorf("result = %#v, want unwrapped REST data object with original keys", result)
	}
}

func TestGraphQLAPIReadPreservesRESTErrorCodeAndStatus(t *testing.T) {
	apiRouter := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"ok":false,"error":"not_found","message":"missing"}`))
	})
	_, err := graphQLAPIRead(apiRouter, httptest.NewRequest(http.MethodPost, "/api/graphql", nil), "/api/v1/server/healthz")
	var failure interface {
		error
		Extensions() map[string]interface{}
	}
	if !errors.As(err, &failure) {
		t.Fatalf("error = %v, want structured GraphQL REST error", err)
	}
	if got := failure.Extensions(); got["code"] != "not_found" || got["status"] != http.StatusNotFound {
		t.Errorf("extensions = %#v, want REST code and HTTP status", got)
	}
}

func TestGraphQLAPIReadRejectsUnsafePaths(t *testing.T) {
	for _, path := range []string{
		"https://evil.example/api/v1/server/healthz",
		"/api/v1/server/preferences/sync/import?theme=dark",
		"/api/graphql",
		"/api/v1/cli/binaries/qurvynex-cli-linux-amd64",
	} {
		t.Run(path, func(t *testing.T) {
			_, err := graphQLAPIRead(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("unsafe path reached the API router")
			}), httptest.NewRequest(http.MethodPost, "/api/graphql", strings.NewReader("{}")), path)
			if err == nil {
				t.Fatal("graphQLAPIRead() error = nil, want rejection")
			}
		})
	}
}

func TestGraphQLAPIReadResetsChiRouteContext(t *testing.T) {
	apiRouter := chi.NewRouter()
	apiRouter.Get("/api/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	original := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", nil)
	staleRoute := chi.NewRouteContext()
	staleRoute.RoutePatterns = []string{"/api/{api_version}/server/graphql"}
	original = original.WithContext(context.WithValue(original.Context(), chi.RouteCtxKey, staleRoute))
	if _, err := graphQLAPIRead(apiRouter, original, "/api/healthz"); err != nil {
		t.Fatalf("graphQLAPIRead() with a stale outer route context: %v", err)
	}
}

func TestSwaggerPageListsAnnotatedOperationsWithoutJavaScript(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	fd.cfg.Server.APIVersion = "v1"
	recorder := httptest.NewRecorder()
	fd.swaggerPage(recorder, htmlRequest(http.MethodGet, "/server/docs/swagger", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, want := range []string{
		"GET /api/{api_version}/links",
		"POST /api/{api_version}/links",
		"GET /api/{api_version}/server/preferences/tokens",
		"data-api-version=\"v1\"",
		"/static/js/pages/swagger.js",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("Swagger page does not include %q", want)
		}
	}
	if strings.Contains(body, "GET /metrics") {
		t.Error("Swagger page includes an internal metrics operation")
	}
	for _, route := range swagger.SwaggerUIRoutesForRegistry(swagger.RouteRegistry()) {
		want := strings.ToUpper(route.Method) + " " + route.Path
		if !strings.Contains(body, want) {
			t.Errorf("Swagger page operation inventory omits %q", want)
		}
	}
}

func TestGraphQLPageListsSchemaFieldsAndFormControls(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	recorder := httptest.NewRecorder()
	fd.graphqlPage(recorder, htmlRequest(http.MethodGet, "/server/docs/graphql", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, want := range []string{
		"name=\"operationName\"",
		"name=\"variables\"",
		"id=\"graphql-token\"",
		"id=\"graphql-schema\"",
		"/api/v1/server/graphql",
		"health(apiVersion",
		"shortUrl",
		"linkStats",
		"type Query {",
		"type Link {",
		"type LinkStatsReferrersEntry",
		"GraphQL fields return typed REST response data",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GraphQL page does not include %q", want)
		}
	}
}

func TestGeneratedAPIThemeStylesheetsAreLinkedAndCached(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	for _, test := range []struct {
		name     string
		path     string
		cssPath  string
		buildCSS func() string
	}{
		{name: "Swagger", path: "/server/docs/swagger", cssPath: "/static/css/swagger-theme.css", buildCSS: swagger.ThemeCSS},
		{name: "GraphQL", path: "/server/docs/graphql", cssPath: "/static/css/graphql-theme.css", buildCSS: apiGraphql.ThemeCSS},
	} {
		t.Run(test.name, func(t *testing.T) {
			page := httptest.NewRecorder()
			if test.name == "Swagger" {
				fd.swaggerPage(page, htmlRequest(http.MethodGet, test.path, nil))
			} else {
				fd.graphqlPage(page, htmlRequest(http.MethodGet, test.path, nil))
			}
			wantVersion := test.cssPath + "?v=" + generatedThemeStamp(test.buildCSS())
			if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), wantVersion) {
				t.Fatalf("page did not link its generated theme stylesheet: status=%d body=%s", page.Code, page.Body.String())
			}

			router := chi.NewRouter()
			fd.registerDocsThemeRoutes(router)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.cssPath, nil))
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/css; charset=utf-8" || response.Header().Get("ETag") == "" {
				t.Fatalf("generated stylesheet response = %d, headers %v", response.Code, response.Header())
			}
			if !strings.Contains(response.Body.String(), "var(--docs-bg)") {
				t.Fatal("generated stylesheet is missing the palette-backed documentation background")
			}
			if !strings.Contains(response.Body.String(), "html.theme-light") || !strings.Contains(response.Body.String(), "html.theme-auto") {
				t.Fatal("generated theme stylesheet is missing light or automatic theme rules")
			}

			conditional := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, test.cssPath, nil)
			request.Header.Set("If-None-Match", response.Header().Get("ETag"))
			router.ServeHTTP(conditional, request)
			if conditional.Code != http.StatusNotModified || conditional.Body.Len() != 0 {
				t.Fatalf("conditional stylesheet response = %d with %d body bytes", conditional.Code, conditional.Body.Len())
			}
		})
	}
}

func TestHelpPageAlwaysLinksToMCP(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	recorder := httptest.NewRecorder()
	fd.helpHandler(recorder, htmlRequest(http.MethodGet, "/server/help", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), `href="/server/help/mcp"`) {
		t.Fatal("help page does not include the unconditional MCP help link")
	}
}

func TestHelpJSONIncludesRegisteredPageRegistry(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	recorder := httptest.NewRecorder()
	fd.pageContentAPIHandler("help")(recorder, htmlRequest(http.MethodGet, "/api/v1/server/help", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	var envelope struct {
		Data struct {
			Pages []preferenceHubEntry `json:"pages"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode help response: %v", err)
	}
	want := registeredHelpPages(fd.cfg, "en")
	if !reflect.DeepEqual(envelope.Data.Pages, want) {
		t.Errorf("help JSON pages = %+v, want registry %+v", envelope.Data.Pages, want)
	}
}

func TestOperatorContentSanitizesExpandedVariables(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	fd.configDir = t.TempDir()
	htmlDir := filepath.Join(fd.configDir, "html")
	if err := os.Mkdir(htmlDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(htmlDir, "footer.html"), []byte("<div>{project_name}</div>"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := fd.operatorHTML(htmlRequest(http.MethodGet, "/", nil), "footer", footerVariables{projectName: "<script>alert(1)</script>"})
	if strings.Contains(string(got), "<script") {
		t.Fatalf("expanded operator content contains an executable script: %s", got)
	}
}

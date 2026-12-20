package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"

	apiGraphql "github.com/apimgr/qurvynex/src/graphql"
	"github.com/apimgr/qurvynex/src/routecontract"
	"github.com/apimgr/qurvynex/src/swagger"
)

type apiDocsPageData struct {
	Base          PageData
	Endpoint      string
	APIVersion    string
	GraphQLSchema string
	Operations    []swagger.Route
	Queries       []apiQueryDoc
}

type apiQueryDoc = apiGraphql.QueryDocumentation

func (fd *frontendDeps) swaggerPage(w http.ResponseWriter, r *http.Request) {
	data := apiDocsPageData{
		Base:       fd.newPageData(r, "", "API documentation", "Explore the Qurvynex REST API."),
		Endpoint:   fd.resolver.BuildURL(r, "/api/"+fd.cfg.Server.APIVersion+"/server/swagger"),
		APIVersion: fd.cfg.Server.APIVersion,
		Operations: swagger.RouteAnnotationsForRegistry(fd.routes, langFromContext(r)),
	}
	data.Base.SwaggerThemeStamp = generatedThemeStamp(swagger.ThemeCSS())
	for i := range data.Operations {
		data.Operations[i].Method = strings.ToUpper(data.Operations[i].Method)
	}
	if err := renderPage(w, http.StatusOK, "swagger", data); err != nil {
		http.Error(w, t(r, "errors.server_error"), http.StatusInternalServerError)
	}
}

func (fd *frontendDeps) graphqlPage(w http.ResponseWriter, r *http.Request) {
	lang := langFromContext(r)
	queries, err := apiGraphql.DocumentQueries(lang)
	if err != nil {
		http.Error(w, t(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	data := apiDocsPageData{
		Base:          fd.newPageData(r, "", "GraphQL documentation", "Explore read-only Qurvynex GraphQL queries."),
		Endpoint:      fd.resolver.BuildURL(r, "/api/"+fd.cfg.Server.APIVersion+"/server/graphql"),
		GraphQLSchema: string(apiGraphql.SDLDocument(lang)),
		Queries:       queries,
	}
	data.Base.GraphQLThemeStamp = generatedThemeStamp(apiGraphql.ThemeCSS())
	if err := renderPage(w, http.StatusOK, "graphql", data); err != nil {
		http.Error(w, t(r, "errors.server_error"), http.StatusInternalServerError)
	}
}

func (fd *frontendDeps) registerDocsThemeRoutes(r chi.Router) {
	swaggerHandler := generatedThemeCSSHandler(swagger.ThemeCSS)
	graphqlHandler := generatedThemeCSSHandler(apiGraphql.ThemeCSS)
	r.Get("/static/css/swagger-theme.css", swaggerHandler)
	r.Head("/static/css/swagger-theme.css", swaggerHandler)
	r.Get("/static/css/graphql-theme.css", graphqlHandler)
	r.Head("/static/css/graphql-theme.css", graphqlHandler)
}

func generatedThemeStamp(css string) string {
	sum := sha256.Sum256([]byte(css))
	return fmt.Sprintf("%x", sum[:])
}

func generatedThemeCSSHandler(build func() string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		css := build()
		etag := `"` + generatedThemeStamp(css) + `"`
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		w.Header().Set("ETag", etag)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if etagMatches(r.Header.Get("If-None-Match"), etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(css)))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(css))
		}
	}
}

func openAPIHandler(fd *frontendDeps) http.Handler {
	return swagger.HandlerWithRegistryAndMount(fd.routes,
		func(r *http.Request) string { return fd.resolver.BuildURL(r, "") },
		func(condition string) bool {
			switch condition {
			case "server.healthz.root.enabled":
				return fd.cfg.Server.Healthz.Root.Enabled
			case "server.metrics.enabled":
				return fd.cfg.Server.Metrics.Enabled
			case "server.metrics.root.enabled":
				return fd.cfg.Server.Metrics.Root.Enabled
			default:
				return false
			}
		},
		func(r *http.Request) string { return fd.branding.load(fd.cfg).Branding.Title },
	)
}

func graphQLHandler(apiRouter http.Handler, registries ...*routecontract.Registry) http.Handler {
	var registry *routecontract.Registry
	if len(registries) > 0 {
		registry = registries[0]
	}
	return apiGraphql.Handler(func(r *http.Request) apiGraphql.Resolver {
		return apiGraphql.ReadResolver{
			ReadAPI: func(path string) (any, error) {
				return graphQLAPIRead(apiRouter, r, path, registry)
			},
		}
	})
}

func graphQLAPIRead(apiRouter http.Handler, original *http.Request, path string, registries ...*routecontract.Registry) (any, error) {
	parsed, err := url.ParseRequestURI(path)
	var registry *routecontract.Registry
	if len(registries) > 0 {
		registry = registries[0]
	}
	if err != nil || parsed.IsAbs() || parsed.Host != "" || !swagger.IsReadPathInRegistry(registry, parsed.Path) {
		return nil, fmt.Errorf("GraphQL path is not a documented read-only API route")
	}
	ctx := context.WithValue(original.Context(), chi.RouteCtxKey, chi.NewRouteContext())
	req := original.Clone(ctx)
	req.URL = parsed
	req.Method = http.MethodGet
	req.Header = original.Header.Clone()
	req.Header.Set("Accept", "application/json")
	req.Header.Del("Accept-Encoding")
	req.Header.Set("User-Agent", "qurvynex-graphql")
	recorder := httptest.NewRecorder()
	apiRouter.ServeHTTP(recorder, req)
	if recorder.Code < http.StatusOK || recorder.Code >= http.StatusMultipleChoices {
		var failure struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(recorder.Body.Bytes(), &failure)
		message := failure.Message
		if message == "" {
			message = http.StatusText(recorder.Code)
		}
		if failure.Error == "" {
			failure.Error = "INTERNAL_ERROR"
		}
		return nil, apiGraphql.RESTFailure{Message: message, Code: failure.Error, Status: recorder.Code}
	}
	if strings.Contains(recorder.Header().Get("Content-Type"), "json") {
		var response any
		if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
			return nil, fmt.Errorf("decode REST read response: %w", err)
		}
		if envelope, ok := response.(map[string]any); ok {
			if data, exists := envelope["data"]; exists {
				if success, isSuccess := envelope["ok"].(bool); isSuccess && success {
					return data, nil
				}
			}
		}
		return response, nil
	}
	if strings.HasPrefix(recorder.Header().Get("Content-Type"), "text/") {
		return recorder.Body.String(), nil
	}
	return nil, fmt.Errorf("REST read returned an unsupported content type")
}

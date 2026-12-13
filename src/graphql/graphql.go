// Package graphql implements the read-only GraphQL view of the REST API.
package graphql

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"

	"github.com/apimgr/shortner/src/common/i18n"
	"github.com/graphql-go/graphql"
	"github.com/graphql-go/graphql/language/ast"
	"github.com/graphql-go/graphql/language/parser"
	"github.com/graphql-go/graphql/language/visitor"
)

// Resolver supplies only read operations; GraphQL cannot mutate data.
type Resolver interface {
	APIRead(path string) (any, error)
}

// ResolverFactory binds request-scoped context and origin data to operations.
type ResolverFactory func(*http.Request) Resolver

type resolverKey struct{}

func contextWithResolver(r *http.Request, resolver Resolver) context.Context {
	return context.WithValue(r.Context(), resolverKey{}, resolver)
}

type request struct {
	Query         string         `json:"query"`
	Variables     map[string]any `json:"variables"`
	OperationName string         `json:"operationName"`
}

// RESTFailure preserves the public REST error code and HTTP status in GraphQL.
type RESTFailure struct {
	Message string
	Code    string
	Status  int
}

func (e RESTFailure) Error() string { return e.Message }

func (e RESTFailure) Extensions() map[string]interface{} {
	return map[string]interface{}{"code": e.Code, "status": e.Status}
}

const maxQueryFields = 100

// Handler accepts GraphQL JSON or form POST requests and query-string GET
// requests, returning GraphQL's data/errors response shape. Mutations are
// rejected by the query-only schema.
func Handler(resolve ResolverFactory) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lang := i18n.LangFromRequest(r, i18n.CookieName, i18n.DefaultLanguage)
		schema, err := Schema(lang)
		if err != nil {
			writeGraphQLError(w, http.StatusInternalServerError, "GraphQL schema unavailable")
			return
		}
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET, POST")
			lang := i18n.LangFromRequest(r, i18n.CookieName, i18n.DefaultLanguage)
			http.Error(w, i18n.Translate(lang, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
			return
		}
		var req request
		if r.Method == http.MethodGet {
			values, err := url.ParseQuery(r.URL.RawQuery)
			if err != nil {
				writeGraphQLError(w, http.StatusBadRequest, "Invalid GraphQL query parameters")
				return
			}
			req.Query = values.Get("query")
			req.OperationName = values.Get("operationName")
			if variables := values.Get("variables"); variables != "" {
				if err := json.Unmarshal([]byte(variables), &req.Variables); err != nil {
					writeGraphQLError(w, http.StatusBadRequest, "Invalid GraphQL variables")
					return
				}
			}
			if req.Query == "" {
				writeMissingQuery(w)
				return
			}
		} else {
			defer func() {
				if err := r.Body.Close(); err != nil {
					log.Printf("graphql: close request body: %v", err)
				}
			}()
			if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
				r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
				if err := r.ParseForm(); err != nil {
					writeGraphQLError(w, http.StatusBadRequest, "Invalid GraphQL request")
					return
				}
				req.Query = r.FormValue("query")
				req.OperationName = r.FormValue("operationName")
				if variables := r.FormValue("variables"); variables != "" {
					if err := json.Unmarshal([]byte(variables), &req.Variables); err != nil {
						writeGraphQLError(w, http.StatusBadRequest, "Invalid GraphQL variables")
						return
					}
				}
			} else {
				decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
				if err := decoder.Decode(&req); err != nil {
					writeGraphQLError(w, http.StatusBadRequest, "Invalid GraphQL request")
					return
				}
			}
		}
		if req.Query == "" {
			writeGraphQLError(w, http.StatusBadRequest, "Missing required query field: query")
			return
		}
		if exceedsQueryComplexity(req.Query) {
			writeGraphQLError(w, http.StatusBadRequest, fmt.Sprintf("GraphQL query exceeds the %d-field complexity limit", maxQueryFields))
			return
		}
		result := graphql.Do(graphql.Params{Schema: schema, RequestString: req.Query, VariableValues: req.Variables, OperationName: req.OperationName, Context: contextWithResolver(r, resolve(r))})
		w.Header().Set("Content-Type", "application/graphql-response+json")
		writeIndentedJSON(w, result)
	})
}

func writeMissingQuery(w http.ResponseWriter) {
	writeGraphQLError(w, http.StatusUnprocessableEntity, "Missing required query parameter: query")
}

func writeGraphQLError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/graphql-response+json")
	w.WriteHeader(status)
	writeIndentedJSON(w, map[string]any{"errors": []map[string]string{{"message": message}}})
}

func writeIndentedJSON(w http.ResponseWriter, value any) {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	_ = encoder.Encode(value)
}

func exceedsQueryComplexity(query string) bool {
	document, err := parser.Parse(parser.ParseParams{Source: query})
	if err != nil {
		return false
	}
	count := 0
	visitor.Visit(document, &visitor.VisitorOptions{Enter: func(p visitor.VisitFuncParams) (string, any) {
		switch p.Node.(type) {
		case *ast.Field, *ast.FragmentSpread:
			count++
			if count > maxQueryFields {
				return visitor.ActionBreak, nil
			}
		}
		return visitor.ActionNoChange, nil
	}}, nil)
	return count > maxQueryFields
}

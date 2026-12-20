package graphql

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/apimgr/qurvynex/src/common/i18n"
	"github.com/apimgr/qurvynex/src/routecontract"
	"github.com/apimgr/qurvynex/src/swagger"
	"github.com/graphql-go/graphql"
)

// The executable schema is built directly from the Go API types and
// resolver contract so field names and types cannot drift from implementation.
func graphQLFieldName(operationID string) string {
	for _, prefix := range []string{"get", "list", "read", "fetch"} {
		if strings.HasPrefix(operationID, prefix) && len(operationID) > len(prefix) {
			remainder := operationID[len(prefix):]
			if remainder[0] >= 'A' && remainder[0] <= 'Z' {
				operationID = remainder
				break
			}
		}
	}
	operationID = lowerCamelIdentifier(operationID)
	upper := 0
	for upper < len(operationID) && operationID[upper] >= 'A' && operationID[upper] <= 'Z' {
		upper++
	}
	if upper == 0 {
		return operationID
	}
	if upper == len(operationID) {
		return strings.ToLower(operationID)
	}
	if upper > 1 && operationID[upper] >= 'a' && operationID[upper] <= 'z' {
		upper--
	}
	return strings.ToLower(operationID[:upper]) + operationID[upper:]
}

func lowerCamelIdentifier(value string) string {
	var output strings.Builder
	upperNext := false
	for _, r := range value {
		if r == '_' || r == '-' || r == ' ' {
			upperNext = true
			continue
		}
		if upperNext && r >= 'a' && r <= 'z' {
			r -= 'a' - 'A'
		}
		output.WriteRune(r)
		upperNext = false
	}
	return output.String()
}

type openAPIParameter struct {
	Name     string         `json:"name"`
	In       string         `json:"in"`
	Required bool           `json:"required"`
	Schema   map[string]any `json:"schema"`
}

type openAPIOperation struct {
	OperationID string             `json:"operationId"`
	Parameters  []openAPIParameter `json:"parameters"`
	Responses   map[string]struct {
		Content map[string]struct {
			Schema map[string]any `json:"schema"`
		} `json:"content"`
	} `json:"responses"`
}

type openAPIDocument struct {
	Paths      map[string]map[string]openAPIOperation `json:"paths"`
	Components struct {
		Schemas map[string]map[string]any `json:"schemas"`
	} `json:"components"`
}

func openAPISpec() (openAPIDocument, error) {
	encoded, err := swagger.Document("/")
	if err != nil {
		return openAPIDocument{}, err
	}
	var document openAPIDocument
	if err := json.Unmarshal(encoded, &document); err != nil {
		return openAPIDocument{}, err
	}
	return document, nil
}

func openAPIType(lang string, schema map[string]any, name string, components map[string]map[string]any, cache map[string]*graphql.Object, jsonType *graphql.Object) graphql.Output {
	if cached := cache[name]; cached != nil {
		return cached
	}
	if ref, ok := schema["$ref"].(string); ok {
		key := ref[strings.LastIndex(ref, "/")+1:]
		if cached := cache[key]; cached != nil {
			return cached
		}
		if definition := components[key]; definition != nil {
			return openAPIType(lang, definition, key, components, cache, jsonType)
		}
	}
	switch schema["type"] {
	case "array":
		item, _ := schema["items"].(map[string]any)
		itemType := openAPIType(lang, item, name+"Item", components, cache, jsonType)
		if !openAPINullable(item) {
			itemType = graphql.NewNonNull(itemType)
		}
		return graphql.NewList(itemType)
	case "object", "":
		if props, ok := schema["properties"].(map[string]any); ok {
			fields := graphql.Fields{}
			objectDescription := schemaDescription(lang, "graphql.type.api_result")
			object := graphql.NewObject(graphql.ObjectConfig{Name: graphQLTypeName(name), Description: objectDescription, Fields: graphql.FieldsThunk(func() graphql.Fields { return fields })})
			cache[name] = object
			required := map[string]bool{}
			if entries, ok := schema["required"].([]any); ok {
				for _, entry := range entries {
					if key, ok := entry.(string); ok {
						required[key] = true
					}
				}
			}
			for key, raw := range props {
				child, _ := raw.(map[string]any)
				var fieldType graphql.Output
				var resolve graphql.FieldResolveFn
				if graphQLTypeName(name) == "Health" && key == "checks" {
					fieldType = graphql.NewList(graphql.NewNonNull(healthCheckType(lang)))
					resolve = func(p graphql.ResolveParams) (any, error) {
						return healthEntries(sourceMapValue(p.Source, key), true), nil
					}
				} else if graphQLTypeName(name) == "Health" && key == "stats" {
					fieldType = graphql.NewList(graphql.NewNonNull(healthStatType(lang)))
					resolve = func(p graphql.ResolveParams) (any, error) {
						return healthEntries(sourceMapValue(p.Source, key), false), nil
					}
				} else if extra, ok := child["additionalProperties"].(map[string]any); ok {
					entryName := name + graphQLTypeName(key) + "Entry"
					valueType := openAPIType(lang, extra, entryName+"Value", components, cache, jsonType)
					entryType := graphql.NewObject(graphql.ObjectConfig{
						Name:        graphQLTypeName(entryName),
						Description: i18n.Translate(lang, "graphql.type.api_result"),
						Fields: graphql.Fields{
							"key":   &graphql.Field{Type: graphql.NewNonNull(graphql.String), Description: translatedFieldDescription(lang, "key")},
							"value": &graphql.Field{Type: valueType, Description: translatedFieldDescription(lang, key)},
						},
					})
					fieldType = graphql.NewList(graphql.NewNonNull(entryType))
					resolve = func(p graphql.ResolveParams) (any, error) {
						return mapEntries(sourceMapValue(p.Source, key), false), nil
					}
				} else if child["additionalProperties"] == true {
					entryType := graphql.NewObject(graphql.ObjectConfig{
						Name:        graphQLTypeName(name + key + "Entry"),
						Description: i18n.Translate(lang, "graphql.type.api_result"),
						Fields: graphql.Fields{
							"key":   &graphql.Field{Type: graphql.NewNonNull(graphql.String), Description: translatedFieldDescription(lang, "key")},
							"value": &graphql.Field{Type: jsonType, Description: translatedFieldDescription(lang, key)},
						},
					})
					fieldType = graphql.NewList(graphql.NewNonNull(entryType))
					resolve = func(p graphql.ResolveParams) (any, error) {
						return mapEntries(sourceMapValue(p.Source, key), true), nil
					}
				} else {
					fieldType = openAPIType(lang, child, name+graphQLTypeName(key), components, cache, jsonType)
				}
				if required[key] && !openAPINullable(child) {
					fieldType = graphql.NewNonNull(fieldType)
				}
				fieldDescription := translatedFieldDescription(lang, key)
				if resolve == nil {
					propertyName := key
					resolve = func(p graphql.ResolveParams) (any, error) {
						return sourceMapValue(p.Source, propertyName), nil
					}
				}
				fields[lowerCamelOperationID(key)] = &graphql.Field{Type: fieldType, Description: fieldDescription, Resolve: resolve}
			}
			return object
		}
		if _, exists := schema["additionalProperties"]; exists {
			return jsonType
		}
		return graphql.String
	case "integer":
		return graphql.Int
	case "number":
		return graphql.Float
	case "boolean":
		return graphql.Boolean
	default:
		return graphql.String
	}
}

func openAPINullable(schema map[string]any) bool {
	nullable, _ := schema["nullable"].(bool)
	return nullable
}

func arbitraryJSONTypes(lang string) (*graphql.Object, *graphql.Object) {
	var valueType *graphql.Object
	entryType := graphql.NewObject(graphql.ObjectConfig{
		Name:        "JSONMapEntry",
		Description: i18n.Translate(lang, "graphql.type.api_result"),
		Fields: graphql.FieldsThunk(func() graphql.Fields {
			return graphql.Fields{
				"key":   &graphql.Field{Type: graphql.NewNonNull(graphql.String), Description: translatedFieldDescription(lang, "key")},
				"value": &graphql.Field{Type: graphql.NewNonNull(valueType), Description: i18n.Translate(lang, "graphql.type.json")},
			}
		}),
	})
	valueType = graphql.NewObject(graphql.ObjectConfig{
		Name:        "JSONValue",
		Description: i18n.Translate(lang, "graphql.type.json"),
		Fields: graphql.FieldsThunk(func() graphql.Fields {
			return graphql.Fields{
				"kind":         &graphql.Field{Type: graphql.NewNonNull(graphql.String), Description: i18n.Translate(lang, "graphql.type.json")},
				"stringValue":  &graphql.Field{Type: graphql.String, Description: i18n.Translate(lang, "graphql.type.json")},
				"numberValue":  &graphql.Field{Type: graphql.Float, Description: i18n.Translate(lang, "graphql.type.json")},
				"booleanValue": &graphql.Field{Type: graphql.Boolean, Description: i18n.Translate(lang, "graphql.type.json")},
				"arrayValue":   &graphql.Field{Type: graphql.NewList(graphql.NewNonNull(valueType)), Description: i18n.Translate(lang, "graphql.type.json")},
				"objectValue":  &graphql.Field{Type: graphql.NewList(graphql.NewNonNull(entryType)), Description: i18n.Translate(lang, "graphql.type.json")},
			}
		}),
	})
	return valueType, entryType
}

func schemaDescription(lang, translationKey string) string {
	return i18n.Translate(lang, translationKey)
}

func healthCheckType(lang string) *graphql.Object {
	return graphql.NewObject(graphql.ObjectConfig{
		Name:        "HealthCheck",
		Description: i18n.Translate(lang, "graphql.type.health_check"),
		Fields: graphql.Fields{
			"name":    &graphql.Field{Type: graphql.NewNonNull(graphql.String), Description: i18n.Translate(lang, "graphql.field.health_check_name")},
			"status":  &graphql.Field{Type: graphql.NewNonNull(graphql.String), Description: i18n.Translate(lang, "graphql.field.health_check_status")},
			"message": &graphql.Field{Type: graphql.NewNonNull(graphql.String), Description: i18n.Translate(lang, "graphql.field.health_check_message")},
		},
	})
}

func healthStatType(lang string) *graphql.Object {
	return graphql.NewObject(graphql.ObjectConfig{
		Name:        "HealthStat",
		Description: i18n.Translate(lang, "graphql.type.health_stat"),
		Fields: graphql.Fields{
			"name":  &graphql.Field{Type: graphql.NewNonNull(graphql.String), Description: i18n.Translate(lang, "graphql.field.health_stat_name")},
			"value": &graphql.Field{Type: graphql.NewNonNull(graphql.Int), Description: i18n.Translate(lang, "graphql.field.health_stat_value")},
		},
	})
}

func translatedFieldDescription(lang, key string) string {
	translationKey := "graphql.field." + lowerCamelToSnake(key)
	if i18n.Has(lang, translationKey) {
		return i18n.Translate(lang, translationKey)
	}
	return i18n.TranslateFormat(lang, "graphql.field.api_field", map[string]string{"field": lowerCamelOperationID(key)})
}

func lowerCamelToSnake(value string) string {
	var output strings.Builder
	for i, r := range value {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				output.WriteByte('_')
			}
			r += 'a' - 'A'
		}
		output.WriteRune(r)
	}
	return output.String()
}

func translatedQueryDescription(lang, field string) string {
	translationKey := "graphql.query." + lowerCamelToSnake(field)
	if i18n.Has(lang, translationKey) {
		return i18n.Translate(lang, translationKey)
	}
	return i18n.Translate(lang, "graphql.query.api_read")
}

func graphQLTypeName(name string) string {
	var out strings.Builder
	upper := true
	for _, r := range name {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			if upper && r >= 'a' && r <= 'z' {
				r -= 'a' - 'A'
			}
			out.WriteRune(r)
			upper = false
		} else {
			upper = true
		}
	}
	if out.Len() == 0 {
		return "APIValue"
	}
	return out.String()
}

// Schema is generated from the same public Link fields used by the resolver.
func Schema(languages ...string) (graphql.Schema, error) {
	lang := "en"
	if len(languages) > 0 {
		lang = languages[0]
	}
	document, err := openAPISpec()
	if err != nil {
		return graphql.Schema{}, err
	}
	fields := graphql.Fields{}
	typeCache := map[string]*graphql.Object{}
	jsonType, _ := arbitraryJSONTypes(lang)
	var routes []swagger.Route
	var operations []openAPIOperation
	seenOperationIDs := map[string]struct{}{}
	for _, route := range swagger.RouteAnnotations(lang) {
		if !isPublicGraphQLReadRoute(route) {
			continue
		}
		if _, exists := seenOperationIDs[route.OperationID]; exists {
			return graphql.Schema{}, fmt.Errorf("duplicate GraphQL operation ID %q", route.OperationID)
		}
		seenOperationIDs[route.OperationID] = struct{}{}
		operation, found := document.Paths[route.Path][route.Method]
		if !found {
			return graphql.Schema{}, fmt.Errorf("GraphQL route %s %s is missing from OpenAPI", route.Method, route.Path)
		}
		if operation.OperationID != route.OperationID {
			return graphql.Schema{}, fmt.Errorf("GraphQL route %s %s operationId mismatch: route %q, OpenAPI %q", route.Method, route.Path, route.OperationID, operation.OperationID)
		}
		routes = append(routes, route)
		operations = append(operations, operation)
	}
	operationIDs := make([]string, len(routes))
	for i, route := range routes {
		operationIDs[i] = route.OperationID
	}
	fieldNames := graphQLFieldNames(operationIDs)
	for routeIndex, route := range routes {
		operation := operations[routeIndex]
		name := fieldNames[routeIndex]
		if fields[name] != nil {
			return graphql.Schema{}, fmt.Errorf("GraphQL operation ID collision for field %q", name)
		}
		args := graphql.FieldConfigArgument{}
		for _, param := range operation.Parameters {
			if param.In != "path" && param.In != "query" {
				continue
			}
			argType := openAPIType(lang, param.Schema, route.OperationID+graphQLTypeName(param.Name), document.Components.Schemas, typeCache, jsonType)
			if param.Required {
				argType = graphql.NewNonNull(argType)
			}
			args[lowerCamelOperationID(param.Name)] = &graphql.ArgumentConfig{Type: argType, Description: translatedFieldDescription(lang, param.Name)}
		}
		var responseSchema map[string]any
		responseName := route.OperationID + "Result"
		for _, status := range []string{"200", "201", "202"} {
			response := operation.Responses[status]
			if media, ok := response.Content["application/json"]; ok {
				responseSchema = media.Schema
				break
			}
		}
		if responseSchema == nil {
			return graphql.Schema{}, fmt.Errorf("GraphQL route %s %s has no JSON response schema", route.Method, route.Path)
		}
		if ref, ok := responseSchema["$ref"].(string); ok {
			responseName = ref[strings.LastIndex(ref, "/")+1:]
			responseSchema = document.Components.Schemas[responseName]
		}
		if props, ok := responseSchema["properties"].(map[string]any); ok {
			_, isEnvelope := props["ok"]
			if dataSchema, ok := props["data"].(map[string]any); ok {
				if isEnvelope {
					responseSchema = dataSchema
					responseName = route.OperationID + "Result"
					if ref, ok := responseSchema["$ref"].(string); ok {
						responseName = ref[strings.LastIndex(ref, "/")+1:]
					}
				}
			}
		}
		resultType := openAPIType(lang, responseSchema, responseName, document.Components.Schemas, typeCache, jsonType)
		route := route
		fields[name] = &graphql.Field{Type: resultType, Description: translatedQueryDescription(lang, name), Args: args, Resolve: func(p graphql.ResolveParams) (any, error) {
			path, err := routePath(route.Path, p.Args)
			if err != nil {
				return nil, err
			}
			values := url.Values{}
			for _, parameter := range operation.Parameters {
				if parameter.In == "query" {
					if value, ok := p.Args[lowerCamelOperationID(parameter.Name)]; ok {
						values.Set(parameter.Name, fmt.Sprint(value))
					}
				}
			}
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			return p.Context.Value(resolverKey{}).(Resolver).APIRead(path)
		}}
	}
	query := graphql.NewObject(graphql.ObjectConfig{Name: "Query", Description: i18n.Translate(lang, "graphql.type.query"), Fields: fields})
	return graphql.NewSchema(graphql.SchemaConfig{Query: query})
}

func graphQLFieldNames(operationIDs []string) []string {
	counts := make(map[string]int, len(operationIDs))
	for _, operationID := range operationIDs {
		counts[graphQLFieldName(operationID)]++
	}
	fields := make([]string, len(operationIDs))
	for i, operationID := range operationIDs {
		field := graphQLFieldName(operationID)
		if counts[field] > 1 {
			field = lowerCamelOperationID(operationID)
		}
		fields[i] = field
	}
	return fields
}

func lowerCamelOperationID(operationID string) string {
	operationID = lowerCamelIdentifier(operationID)
	upper := 0
	for upper < len(operationID) && operationID[upper] >= 'A' && operationID[upper] <= 'Z' {
		upper++
	}
	if upper == 0 {
		return operationID
	}
	if upper == len(operationID) {
		return strings.ToLower(operationID)
	}
	if upper > 1 && operationID[upper] >= 'a' && operationID[upper] <= 'z' {
		upper--
	}
	return strings.ToLower(operationID[:upper]) + operationID[upper:]
}

func isPublicGraphQLReadRoute(route swagger.Route) bool {
	if route.Method != "get" || !strings.HasPrefix(route.Path, "/api/") || route.Internal || route.Auth != routecontract.AuthNone || route.Binary != "" {
		return false
	}
	if strings.HasPrefix(route.Path, "/api/{api_version}/server/preferences") || strings.Contains(route.Path, "/healthz") && route.Path != "/api/{api_version}/server/healthz" {
		return false
	}
	if route.OperationID == "importSyncedPreferences" || strings.HasPrefix(route.OperationID, "executeGraphQL") {
		return false
	}
	switch route.OperationID {
	case "getOpenAPI", "getOpenAPIAlias", "getContactForm":
		return false
	}
	return true
}

func routePathArguments(path string) []string {
	var names []string
	for _, part := range strings.Split(path, "/") {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			names = append(names, strings.TrimSuffix(strings.TrimPrefix(part, "{"), "}"))
		}
	}
	return names
}

func routePath(path string, args map[string]any) (string, error) {
	for _, name := range routePathArguments(path) {
		value, ok := args[lowerCamelOperationID(name)].(string)
		if !ok || strings.TrimSpace(value) == "" || strings.ContainsAny(value, "/?#") {
			return "", fmt.Errorf("invalid GraphQL REST path argument %q", name)
		}
		path = strings.ReplaceAll(path, "{"+name+"}", url.PathEscape(value))
	}
	return path, nil
}

func healthEntries(value any, checks bool) []map[string]any {
	values, ok := value.(map[string]any)
	if !ok {
		return nil
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	entries := make([]map[string]any, 0, len(keys))
	for _, key := range keys {
		if checks {
			status, _ := values[key].(string)
			entries = append(entries, map[string]any{"name": key, "status": status, "message": status})
		} else {
			entries = append(entries, map[string]any{"name": key, "value": values[key]})
		}
	}
	return entries
}

func mapEntries(value any, encodeJSON bool) []map[string]any {
	values, ok := value.(map[string]any)
	if !ok {
		return nil
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	entries := make([]map[string]any, 0, len(keys))
	for _, key := range keys {
		item := values[key]
		if encodeJSON {
			item = graphQLJSONValue(item)
		}
		entries = append(entries, map[string]any{"key": key, "value": item})
	}
	return entries
}

func graphQLJSONValue(value any) map[string]any {
	switch typed := value.(type) {
	case nil:
		return map[string]any{"kind": "null"}
	case bool:
		return map[string]any{"kind": "boolean", "booleanValue": typed}
	case string:
		return map[string]any{"kind": "string", "stringValue": typed}
	case float64:
		return map[string]any{"kind": "number", "numberValue": typed}
	case int:
		return map[string]any{"kind": "number", "numberValue": float64(typed)}
	case int64:
		return map[string]any{"kind": "number", "numberValue": float64(typed)}
	case []any:
		items := make([]any, len(typed))
		for i, item := range typed {
			items[i] = graphQLJSONValue(item)
		}
		return map[string]any{"kind": "array", "arrayValue": items}
	case map[string]any:
		return map[string]any{"kind": "object", "objectValue": mapEntries(typed, true)}
	default:
		return map[string]any{"kind": "string", "stringValue": fmt.Sprint(value)}
	}
}

func sourceMapValue(source any, key string) any {
	if values, ok := source.(map[string]any); ok {
		return values[key]
	}
	return nil
}

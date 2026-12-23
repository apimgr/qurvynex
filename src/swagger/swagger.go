// Package swagger builds the OpenAPI document from the API route contract.
package swagger

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/apimgr/qurvynex/src/common/i18n"
	"github.com/apimgr/qurvynex/src/routecontract"
)

//go:embed openapi.json
var embeddedDocument []byte

type operation struct {
	Summary        string                `json:"summary"`
	Description    string                `json:"description"`
	XDescription   string                `json:"x-description"`
	OperationID    string                `json:"operationId"`
	XListed        *bool                 `json:"x-listed,omitempty"`
	MountCondition string                `json:"x-mounted-when,omitempty"`
	Tags           []string              `json:"tags,omitempty"`
	Parameters     []any                 `json:"parameters,omitempty"`
	RequestBody    any                   `json:"requestBody,omitempty"`
	Security       []map[string][]string `json:"security,omitempty"`
	Responses      map[string]any        `json:"responses"`
}

// Document generates an OpenAPI document for the implemented REST API.
// The route table is deliberately the sole inventory used to build paths.
func Document(serverURL string, languages ...string) ([]byte, error) {
	return DocumentWithRegistry(RouteRegistry(), serverURL, languages...)
}

// DocumentWithRegistry generates OpenAPI from the supplied route registry.
func DocumentWithRegistry(registry *routecontract.Registry, serverURL string, languages ...string) ([]byte, error) {
	lang := "en"
	if len(languages) > 0 {
		lang = languages[0]
	}
	errorResponse := map[string]any{"description": "Request failed", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/APIError"}}}}
	paths := map[string]map[string]operation{}
	for _, route := range RouteAnnotationsForRegistry(registry, lang) {
		protectedAPI := isProtectedAPIRoute(route)
		if route.Internal || (!route.Listed && !protectedAPI) {
			continue
		}
		responseModel, _ := route.Response.(routecontract.ModelRef)
		status := responseModel.Status
		if status == "" {
			status = "200"
		}
		contentType := responseModel.ContentType
		success := successResponse(contentType, "")
		if contentType != "" {
			if modelSchema := modelSchema(responseModel); modelSchema != nil {
				media := success["content"].(map[string]any)[contentType].(map[string]any)
				media["schema"] = modelSchema
			}
		}
		responses := map[string]any{status: success, "400": errorResponse, "401": errorResponse, "403": errorResponse, "404": errorResponse, "500": errorResponse}
		if status == "204" {
			responses = map[string]any{"204": map[string]any{"description": "Report accepted"}, "404": errorResponse, "405": errorResponse}
			if strings.Contains(route.Path, "/server/reports/") {
				responses["429"] = map[string]any{"description": "Rate limited; empty response body; retry after the indicated delay"}
				responses["415"] = errorResponse
			}
		}
		description := i18n.Translate(lang, "swagger.description.operation")
		op := operation{Summary: route.Summary, Description: description, XDescription: description, OperationID: route.OperationID, MountCondition: route.MountCondition, Tags: []string{operationTag(route.Path)}, Responses: responses}
		if protectedAPI {
			listed := false
			op.XListed = &listed
		}
		for _, part := range strings.Split(route.Path, "/") {
			if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
				name := strings.TrimSuffix(strings.TrimPrefix(part, "{"), "}")
				schema, ok := route.PathParams[name].(map[string]any)
				if !ok {
					schema = map[string]any{"type": "string"}
				}
				op.Parameters = append(op.Parameters, map[string]any{"name": name, "in": "path", "required": true, "schema": schema})
			}
		}
		if route.OperationID == "listLinks" {
			op.Parameters = append(op.Parameters,
				map[string]any{"name": "q", "in": "query", "required": false, "description": "Case-insensitive substring in the short code or destination URL; empty by default.", "schema": map[string]any{"type": "string", "maxLength": 256}},
				map[string]any{"name": "expiry", "in": "query", "required": false, "description": "Filter by expiration state; omitted means all links.", "schema": map[string]any{"type": "string", "enum": []string{"active", "expired", "never"}}},
				map[string]any{"name": "sort", "in": "query", "required": false, "description": "Sort order (default newest).", "schema": map[string]any{"type": "string", "enum": []string{"newest", "oldest", "clicks", "slug"}, "default": "newest"}},
				map[string]any{"name": "page", "in": "query", "required": false, "description": "1-based page number (default 1).", "schema": map[string]any{"type": "integer", "minimum": 1}},
				map[string]any{"name": "limit", "in": "query", "required": false, "description": "Results per page, from 1 to 250 (default 250).", "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": 250}},
			)
		}
		if route.OperationID == "importSyncedPreferences" {
			op.Parameters = append(op.Parameters,
				map[string]any{"name": "theme", "in": "query", "required": false, "schema": stringSchema()},
				map[string]any{"name": "lang", "in": "query", "required": false, "schema": stringSchema()},
				map[string]any{"name": "code", "in": "query", "required": false, "description": "Base64url encoded preference set.", "schema": stringSchema()},
			)
		}
		if route.OperationID == "executeGraphQLGet" || route.OperationID == "executeGraphQLAliasGet" {
			op.Parameters = append(op.Parameters,
				map[string]any{"name": "query", "in": "query", "required": false, "description": "Read-only GraphQL query. Omit it to receive endpoint usage information.", "schema": stringSchema()},
				map[string]any{"name": "variables", "in": "query", "required": false, "description": "JSON object containing GraphQL variable values.", "schema": stringSchema()},
				map[string]any{"name": "operationName", "in": "query", "required": false, "schema": stringSchema()},
			)
		}
		requestModel, _ := route.Request.(routecontract.ModelRef)
		if requestModel.Name != "" {
			contentTypes := route.ContentTypes
			if len(contentTypes) == 0 {
				if requestModel.ContentType != "" {
					contentTypes = []string{requestModel.ContentType}
				} else {
					contentTypes = []string{"application/json"}
				}
			}
			content := make(map[string]any, len(contentTypes))
			for _, contentType := range contentTypes {
				media := map[string]any{"schema": modelSchema(requestModel)}
				if example, ok := route.Examples[contentType]; ok {
					media["example"] = example
				} else if route.Example != nil {
					media["example"] = route.Example
				}
				content[contentType] = media
			}
			op.RequestBody = map[string]any{"required": true, "content": content}
		}
		if route.Auth != routecontract.AuthNone && route.Auth != "" {
			op.Security = []map[string][]string{{"BearerAuth": {}}, {"APIKeyAuth": {}}}
		}
		if paths[route.Path] == nil {
			paths[route.Path] = map[string]operation{}
		}
		paths[route.Path][route.Method] = op
	}
	doc := map[string]any{
		"openapi": "3.0.3",
		"info":    map[string]string{"title": "Qurvynex API", "version": "1.0.0", "description": "REST API for creating, resolving, and managing shortened links."},
		"paths":   paths,
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"BearerAuth": map[string]string{"type": "http", "scheme": "bearer", "description": "Server or resource-owner API token."},
				"APIKeyAuth": map[string]string{"type": "apiKey", "in": "header", "name": "X-API-Key", "description": "API token; the server also accepts the documented token headers."},
			},
			"schemas": map[string]any{
				"HomepageResponse":               envelopeSchema(objectSchema(map[string]any{"title": stringSchema(), "description": stringSchema(), "tagline": stringSchema(), "site_name": stringSchema(), "canonical_url": stringSchema()}, "title", "description", "tagline", "site_name", "canonical_url")),
				"AboutPageResponse":              envelopeSchema(refSchema("PageContent")),
				"TermsPageResponse":              envelopeSchema(refSchema("PageContent")),
				"PageContent":                    objectSchema(map[string]any{"title": stringSchema(), "content": stringSchema(), "format": stringSchema()}, "title", "content", "format"),
				"PrivacyPageResponse":            envelopeSchema(refSchema("PrivacyPage")),
				"PrivacyPage":                    privacyPageSchema(),
				"MCPHelpResponse":                envelopeSchema(refSchema("MCPHelp")),
				"MCPHelp":                        objectSchema(map[string]any{"enabled": map[string]string{"type": "boolean"}, "url": stringSchema(), "aliases": map[string]any{"type": "array", "items": stringSchema()}, "auth": objectSchema(map[string]any{"scheme": stringSchema()}, "scheme"), "tools": map[string]any{"type": "array", "items": objectSchema(map[string]any{"name": stringSchema(), "description": stringSchema()}, "name", "description")}, "project": stringSchema()}, "enabled", "url", "aliases", "auth", "tools", "project"),
				"SecurityInfoResponse":           envelopeSchema(refSchema("SecurityInfo")),
				"SecurityInfo":                   objectSchema(map[string]any{"contacts": map[string]any{"type": "array", "items": objectSchema(map[string]any{"type": stringSchema(), "value": stringSchema()}, "type", "value")}, "expires": stringSchema(), "pgp": objectSchema(map[string]any{"available": map[string]string{"type": "boolean"}, "url": map[string]any{"type": "string", "nullable": true}, "fingerprint": map[string]any{"type": "string", "nullable": true}}, "available", "url", "fingerprint"), "policy_url": stringSchema(), "thanks_url": stringSchema(), "report_url": stringSchema()}, "contacts", "expires", "pgp", "policy_url", "thanks_url"),
				"SecurityThanksResponse":         envelopeSchema(objectSchema(map[string]any{"entries": map[string]any{"type": "array", "items": objectSchema(map[string]any{"credit": stringSchema(), "date": stringSchema(), "severity": stringSchema()}, "credit", "date", "severity")}}, "entries")),
				"ContactFormResponse":            envelopeSchema(objectSchema(map[string]any{"fields": map[string]any{"type": "array", "items": refSchema("ContactField")}, "types": map[string]any{"type": "array", "items": stringSchema()}, "captcha": refSchema("CaptchaDescriptor"), "form_token": stringSchema(), "security_url": stringSchema(), "abuse_email": stringSchema()}, "fields", "types", "captcha", "form_token", "security_url", "abuse_email")),
				"ContactField":                   objectSchema(map[string]any{"name": stringSchema(), "type": stringSchema(), "required": map[string]string{"type": "boolean"}, "max_length": map[string]any{"type": "integer", "nullable": true}, "max_length_when": map[string]any{"type": "array", "items": objectSchema(map[string]any{"prefix": stringSchema(), "max_length": integerSchema()}, "prefix", "max_length")}, "enum": map[string]any{"type": "array", "items": stringSchema()}, "required_when": map[string]any{"type": "object", "properties": map[string]any{"field": stringSchema(), "equals": stringSchema()}}}, "name", "type", "required"),
				"CaptchaDescriptor":              objectSchema(map[string]any{"provider": stringSchema(), "challenge_id": stringSchema(), "question": stringSchema(), "site_key": stringSchema(), "fallback": refSchema("CaptchaDescriptor")}, "provider"),
				"APIError":                       map[string]any{"type": "object", "required": []string{"code", "message"}, "properties": map[string]any{"code": map[string]string{"type": "string"}, "message": map[string]string{"type": "string"}, "details": map[string]any{"type": "object", "additionalProperties": true}}},
				"APIEnvelope":                    objectSchema(map[string]any{"ok": map[string]string{"type": "boolean"}, "data": map[string]any{}, "error": map[string]string{"type": "string"}, "message": map[string]string{"type": "string"}}, "ok"),
				"Link":                           objectSchema(map[string]any{"short_code": stringSchema(), "short_url": stringSchema(), "destination_url": stringSchema(), "created_at": dateTimeSchema(), "expires_at": map[string]any{"type": "string", "format": "date-time", "nullable": true}, "click_count": map[string]string{"type": "integer", "format": "int64"}}, "short_code", "short_url", "destination_url", "created_at", "click_count"),
				"CreateLinkData":                 objectSchema(map[string]any{"short_code": stringSchema(), "short_url": stringSchema(), "destination_url": stringSchema(), "created_at": dateTimeSchema(), "expires_at": map[string]any{"type": "string", "format": "date-time", "nullable": true}, "click_count": map[string]string{"type": "integer", "format": "int64"}, "owner_token": stringSchema()}, "short_code", "short_url", "destination_url", "created_at", "click_count"),
				"LinkList":                       objectSchema(map[string]any{"data": map[string]any{"type": "array", "items": refSchema("Link")}, "pagination": refSchema("Pagination")}, "data", "pagination"),
				"Pagination":                     objectSchema(map[string]any{"page": integerSchema(), "limit": integerSchema(), "total": map[string]string{"type": "integer", "format": "int64"}, "pages": integerSchema()}, "page", "limit", "total", "pages"),
				"LinkStats":                      objectSchema(map[string]any{"short_code": stringSchema(), "total_clicks": map[string]string{"type": "integer", "format": "int64"}, "referrers": map[string]any{"type": "object", "additionalProperties": integerSchema()}, "time_series": map[string]any{"type": "array", "items": objectSchema(map[string]any{"date": stringSchema(), "count": integerSchema()}, "date", "count")}, "recent": map[string]any{"type": "array", "items": objectSchema(map[string]any{"timestamp": dateTimeSchema(), "ip": stringSchema(), "referrer": stringSchema(), "country": stringSchema(), "region": stringSchema()}, "timestamp", "ip")}}, "short_code", "total_clicks", "referrers", "time_series", "recent"),
				"LinkStatsResponse":              envelopeSchema(refSchema("LinkStats")),
				"CreateLinkRequest":              objectSchema(map[string]any{"url": map[string]string{"type": "string", "format": "uri"}, "slug": stringSchema(), "expires_at": dateTimeSchema()}, "url"),
				"UpdateLinkRequest":              objectSchema(map[string]any{"url": map[string]string{"type": "string", "format": "uri"}, "expires_at": map[string]string{"type": "string", "format": "date-time", "description": "An empty string clears the expiration."}}),
				"CreateLinkResponse":             envelopeSchema(refSchema("CreateLinkData")),
				"GetLinkResponse":                envelopeSchema(refSchema("Link")),
				"UpdateLinkResponse":             envelopeSchema(objectSchema(map[string]any{"id": stringSchema(), "message": stringSchema(), "link": refSchema("Link")}, "id", "message", "link")),
				"DeleteLinkResponse":             envelopeSchema(objectSchema(map[string]any{"id": stringSchema(), "message": stringSchema()}, "id", "message")),
				"Health":                         healthSchema(),
				"CLIAutodiscover":                envelopeSchema(objectSchema(map[string]any{"name": stringSchema(), "version": stringSchema(), "api": objectSchema(map[string]any{"current_version": stringSchema()}, "current_version"), "urls": map[string]any{"type": "array", "items": stringSchema()}, "onion": stringSchema(), "i2p": stringSchema(), "cli_versions": map[string]any{"type": "object", "additionalProperties": refSchema("CLIBinaryVersion")}, "cli_min_version": stringSchema()}, "name", "version", "api", "urls", "cli_versions", "cli_min_version")),
				"CLIBinaryVersion":               objectSchema(map[string]any{"version": stringSchema(), "sha256": map[string]string{"type": "string", "pattern": "^[a-f0-9]{64}$"}}, "version", "sha256"),
				"PreferenceSnapshot":             objectSchema(map[string]any{"theme": stringSchema(), "lang": stringSchema(), "prefs": map[string]any{"type": "object", "additionalProperties": stringSchema()}, "url": stringSchema(), "code": stringSchema()}, "theme", "lang", "prefs"),
				"HelpPageEntry":                  objectSchema(map[string]any{"path": stringSchema(), "title": stringSchema(), "description": stringSchema(), "order": integerSchema()}, "path", "title", "description", "order"),
				"HelpPage":                       objectSchema(map[string]any{"title": stringSchema(), "content": stringSchema(), "format": stringSchema(), "pages": map[string]any{"type": "array", "items": refSchema("HelpPageEntry")}}, "title", "content", "format", "pages"),
				"HelpPageResponse":               envelopeSchema(refSchema("HelpPage")),
				"PreferenceSnapshotResponse":     envelopeSchema(refSchema("PreferenceSnapshot")),
				"PreferencesRequest":             objectSchema(map[string]any{"theme": stringSchema(), "lang": stringSchema(), "prefs": map[string]any{"type": "object", "additionalProperties": stringSchema()}}),
				"TokenCollection":                objectSchema(map[string]any{"primary": refSchema("TokenCard"), "linked": map[string]any{"type": "array", "items": refSchema("TokenCard")}, "max_linked": integerSchema()}, "primary", "linked", "max_linked"),
				"TokenCard":                      objectSchema(map[string]any{"id": uuidSchema(), "name": stringSchema(), "kind": stringSchema(), "scope": stringSchema(), "token_masked": stringSchema(), "created_at": dateTimeSchema(), "last_used_at": map[string]any{"type": "string", "format": "date-time", "nullable": true}, "expires_at": map[string]any{"type": "string", "format": "date-time", "nullable": true}, "status": stringSchema()}, "id", "name", "kind", "scope", "token_masked", "created_at", "last_used_at", "expires_at", "status"),
				"PreferenceUpdate":               objectSchema(map[string]any{"theme": stringSchema(), "lang": stringSchema(), "prefs": map[string]any{"type": "object", "additionalProperties": stringSchema()}, "applied": map[string]any{"type": "array", "items": stringSchema()}, "ignored": map[string]any{"type": "array", "items": stringSchema()}}, "theme", "lang", "prefs", "applied", "ignored"),
				"PreferenceUpdateResponse":       envelopeSchema(refSchema("PreferenceUpdate")),
				"PreferenceImportResponse":       envelopeSchema(objectSchema(map[string]any{"theme": stringSchema(), "lang": stringSchema(), "prefs": map[string]any{"type": "object", "additionalProperties": stringSchema()}, "applied": map[string]any{"type": "array", "items": stringSchema()}, "ignored": map[string]any{"type": "array", "items": stringSchema()}}, "theme", "lang", "prefs", "applied", "ignored")),
				"AuthorizationResponse":          envelopeSchema(objectSchema(map[string]any{"kind": stringSchema()}, "kind")),
				"TokenCollectionResponse":        envelopeSchema(refSchema("TokenCollection")),
				"TokenCardResponse":              envelopeSchema(refSchema("TokenCard")),
				"LinkedTokenValue":               objectSchema(map[string]any{"id": uuidSchema(), "name": stringSchema(), "kind": stringSchema(), "scope": stringSchema(), "token_masked": stringSchema(), "created_at": dateTimeSchema(), "last_used_at": map[string]any{"type": "string", "format": "date-time", "nullable": true}, "expires_at": map[string]any{"type": "string", "format": "date-time", "nullable": true}, "status": stringSchema(), "linked_token": stringSchema()}, "id", "name", "kind", "scope", "token_masked", "created_at", "last_used_at", "expires_at", "status", "linked_token"),
				"PrimaryTokenValue":              objectSchema(map[string]any{"id": uuidSchema(), "name": stringSchema(), "kind": stringSchema(), "scope": stringSchema(), "token_masked": stringSchema(), "created_at": dateTimeSchema(), "last_used_at": map[string]any{"type": "string", "format": "date-time", "nullable": true}, "expires_at": map[string]any{"type": "string", "format": "date-time", "nullable": true}, "status": stringSchema(), "owner_token": stringSchema()}, "id", "name", "kind", "scope", "token_masked", "created_at", "last_used_at", "expires_at", "status", "owner_token"),
				"RevokedToken":                   objectSchema(map[string]any{"id": uuidSchema(), "status": stringSchema()}, "id", "status"),
				"PrimaryTokenIssueResponse":      envelopeSchema(objectSchema(map[string]any{"owner_token": stringSchema(), "token": refSchema("TokenCard")}, "owner_token", "token")),
				"PrimaryTokenRevocationResponse": envelopeSchema(objectSchema(map[string]any{"tokens": map[string]string{"type": "integer"}, "resources": map[string]string{"type": "integer"}}, "tokens", "resources")),
				"LinkedTokenValueResponse":       envelopeSchema(refSchema("LinkedTokenValue")),
				"PrimaryTokenValueResponse":      envelopeSchema(refSchema("PrimaryTokenValue")),
				"RevokedTokenResponse":           envelopeSchema(refSchema("RevokedToken")),
				"SecurityPolicyResponse":         envelopeSchema(objectSchema(map[string]any{"policy": stringSchema()}, "policy")),
				"DPOResponse":                    envelopeSchema(objectSchema(map[string]any{"name": stringSchema(), "email": stringSchema(), "privacy_url": map[string]any{"type": "string", "format": "uri", "nullable": true}}, "name", "email", "privacy_url")),
				"GraphQLRequest":                 objectSchema(map[string]any{"query": stringSchema(), "operationName": stringSchema(), "variables": map[string]any{"type": "object", "additionalProperties": true}}, "query"),
				"GraphQLResponse":                objectSchema(map[string]any{"data": map[string]any{"type": "object", "additionalProperties": true}, "errors": map[string]any{"type": "array", "items": objectSchema(map[string]any{"message": stringSchema(), "locations": map[string]any{"type": "array", "items": objectSchema(map[string]any{"line": integerSchema(), "column": integerSchema()}, "line", "column")}, "path": map[string]any{"type": "array", "items": map[string]any{}}}, "message")}}, "data"),
				"TokenCreateRequest":             objectSchema(map[string]any{"name": stringSchema(), "scope": map[string]any{"type": "string", "enum": []string{"read", "read-write"}, "default": "read-write"}, "expires": map[string]any{"type": "string", "enum": []string{"never", "7d", "30d", "90d", "1y"}, "default": "never"}, "expires_on": map[string]any{"type": "string", "format": "date"}}, "name"),
				"TokenUpdateRequest":             objectSchema(map[string]any{"name": stringSchema(), "expires": map[string]any{"type": "string", "enum": []string{"never", "7d", "30d", "90d", "1y"}}, "expires_on": map[string]any{"type": "string", "format": "date"}}),
				"OpenAPIDocument":                objectSchema(map[string]any{"openapi": stringSchema(), "info": objectSchema(map[string]any{"title": stringSchema(), "version": stringSchema(), "description": stringSchema()}, "title", "version"), "servers": map[string]any{"type": "array", "items": objectSchema(map[string]any{"url": stringSchema()}, "url")}, "paths": map[string]any{"type": "object", "additionalProperties": true}, "components": map[string]any{"type": "object", "additionalProperties": true}}, "openapi", "info", "servers", "paths"),
				"ReportPayload":                  map[string]any{"oneOf": []any{objectSchema(map[string]any{"csp-report": objectSchema(map[string]any{"document-uri": stringSchema(), "violated-directive": stringSchema(), "effective-directive": stringSchema(), "blocked-uri": stringSchema(), "disposition": stringSchema(), "status-code": integerSchema()})}), map[string]any{"type": "array", "items": objectSchema(map[string]any{"type": stringSchema(), "url": stringSchema(), "body": map[string]any{"type": "object", "nullable": true, "additionalProperties": true}}, "type", "url")}}},
			},
		},
	}
	if strings.TrimSpace(serverURL) != "" {
		doc["servers"] = []map[string]string{{"url": serverURL}}
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

func modelSchema(model routecontract.ModelRef) any {
	if model.Schema != nil {
		return model.Schema
	}
	if model.Name == "" {
		return nil
	}
	return refSchema(model.Name)
}

func healthSchema() map[string]any {
	project := objectSchema(map[string]any{"name": stringSchema(), "tagline": stringSchema(), "description": stringSchema()}, "name", "tagline", "description")
	build := objectSchema(map[string]any{"commit": stringSchema(), "date": stringSchema()}, "commit", "date")
	maintenance := objectSchema(map[string]any{
		"reason": stringSchema(), "message": stringSchema(), "since": dateTimeSchema(),
		"self_healing": objectSchema(map[string]any{"enabled": map[string]string{"type": "boolean"}, "exhausted": map[string]string{"type": "boolean"}, "attempts": map[string]string{"type": "integer", "format": "int64"}, "last_attempt": map[string]any{"type": "string", "format": "date-time", "nullable": true}, "next_attempt": map[string]any{"type": "string", "format": "date-time", "nullable": true}}, "enabled", "exhausted", "attempts", "last_attempt", "next_attempt"),
	}, "reason", "message", "since", "self_healing")
	features := objectSchema(map[string]any{
		"tor":      objectSchema(map[string]any{"enabled": map[string]string{"type": "boolean"}, "running": map[string]string{"type": "boolean"}, "state": stringSchema(), "status": stringSchema(), "hostname": stringSchema()}, "enabled", "running", "state", "status", "hostname"),
		"i2p":      objectSchema(map[string]any{"enabled": map[string]string{"type": "boolean"}, "running": map[string]string{"type": "boolean"}, "state": stringSchema(), "status": stringSchema(), "hostname": stringSchema(), "provider": stringSchema()}, "enabled", "running", "state", "status", "hostname", "provider"),
		"geoip":    stringSchema(),
		"cache":    objectSchema(map[string]any{"fallback": map[string]string{"type": "boolean"}}, "fallback"),
		"database": objectSchema(map[string]any{"fallback": map[string]string{"type": "boolean"}}, "fallback"),
	}, "tor", "i2p", "geoip", "cache")
	checks := objectSchema(map[string]any{"database": stringSchema(), "cache": stringSchema(), "disk": stringSchema(), "scheduler": stringSchema(), "tor": stringSchema(), "i2p": stringSchema()}, "database", "cache", "disk", "scheduler")
	checks["additionalProperties"] = stringSchema()
	stats := objectSchema(map[string]any{"requests_total": map[string]string{"type": "integer", "format": "int64"}, "requests_24h": map[string]string{"type": "integer", "format": "int64"}, "active_connections": integerSchema()}, "requests_total", "requests_24h", "active_connections")
	data := objectSchema(map[string]any{
		"project": project, "status": stringSchema(), "pending_restart": map[string]string{"type": "boolean"}, "restart_reason": map[string]any{"type": "array", "items": stringSchema()}, "degraded_reasons": map[string]any{"type": "array", "items": stringSchema()}, "maintenance": maintenance,
		"version": stringSchema(), "go_version": stringSchema(), "build": build, "uptime": stringSchema(), "mode": stringSchema(), "db_type": stringSchema(), "db_locality": stringSchema(), "timestamp": dateTimeSchema(), "features": features, "checks": checks, "stats": stats,
	}, "project", "status", "version", "go_version", "build", "uptime", "mode", "db_type", "db_locality", "timestamp", "features", "checks", "stats")
	return data
}

func privacyPageSchema() map[string]any {
	return objectSchema(map[string]any{
		"title":   stringSchema(),
		"summary": objectSchema(map[string]any{"data_stored_on_server": map[string]string{"type": "boolean"}, "data_sold": map[string]string{"type": "boolean"}, "user_control": map[string]string{"type": "boolean"}}, "data_stored_on_server", "data_sold", "user_control"),
		"cookies": objectSchema(map[string]any{
			"essential":   objectSchema(map[string]any{"enabled": map[string]string{"type": "boolean"}, "description": stringSchema()}, "enabled", "description"),
			"preferences": objectSchema(map[string]any{"enabled": map[string]string{"type": "boolean"}, "description": stringSchema()}, "enabled", "description"),
			"analytics":   objectSchema(map[string]any{"enabled": map[string]string{"type": "boolean"}, "description": stringSchema()}, "enabled", "description"),
		}, "essential", "preferences", "analytics"),
		"data": objectSchema(map[string]any{
			"sold": map[string]string{"type": "boolean"}, "stored_on_server": map[string]string{"type": "boolean"},
			"sharing": map[string]any{"type": "array", "items": objectSchema(map[string]any{"condition": stringSchema(), "when": stringSchema(), "data": stringSchema()}, "condition", "when", "data")},
		}, "sold", "stored_on_server", "sharing"),
		"tracking":    objectSchema(map[string]any{"enabled": map[string]string{"type": "boolean"}, "type": stringSchema(), "type_name": stringSchema()}, "enabled", "type", "type_name"),
		"retention":   objectSchema(map[string]any{"period": stringSchema(), "export_available": map[string]string{"type": "boolean"}, "deletion_available": map[string]string{"type": "boolean"}}, "period", "export_available", "deletion_available"),
		"third_party": objectSchema(map[string]any{"services": map[string]any{"type": "array", "items": objectSchema(map[string]any{"name": stringSchema(), "purpose": stringSchema(), "data_sent": stringSchema(), "policy_url": stringSchema()}, "name", "purpose", "data_sent", "policy_url")}}, "services"),
		"ccpa":        objectSchema(map[string]any{"applicable": map[string]string{"type": "boolean"}, "opt_out_url": stringSchema(), "user_opted_out": map[string]string{"type": "boolean"}}, "applicable", "opt_out_url", "user_opted_out"),
		"content":     objectSchema(map[string]any{"consent_message": stringSchema(), "data_collection": stringSchema(), "data_usage": stringSchema(), "data_security": stringSchema()}, "consent_message", "data_collection", "data_usage", "data_security"),
		"extension":   stringSchema(),
	}, "title", "summary", "cookies", "data", "tracking", "retention", "third_party", "ccpa", "content", "extension")
}

func envelopeSchema(data any) map[string]any {
	return objectSchema(map[string]any{"ok": map[string]string{"type": "boolean"}, "data": data, "error": stringSchema(), "message": stringSchema()}, "ok")
}

func successResponse(contentType, schema string) map[string]any {
	response := map[string]any{"description": "Successful response"}
	if contentType == "" {
		return response
	}
	media := map[string]any{}
	if schema != "" {
		media["schema"] = refSchema(schema)
	}
	response["content"] = map[string]any{contentType: media}
	return response
}

func refSchema(name string) map[string]any {
	return map[string]any{"$ref": "#/components/schemas/" + name}
}
func stringSchema() map[string]string { return map[string]string{"type": "string"} }
func uuidSchema() map[string]string   { return map[string]string{"type": "string", "format": "uuid"} }
func integerSchema() map[string]string {
	return map[string]string{"type": "integer", "format": "int32"}
}
func dateTimeSchema() map[string]string {
	return map[string]string{"type": "string", "format": "date-time"}
}
func objectSchema(properties map[string]any, required ...string) map[string]any {
	schema := map[string]any{"type": "object", "properties": properties}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func operationTag(path string) string {
	if strings.Contains(path, "/links") {
		return "Links"
	}
	if strings.Contains(path, "/metrics") {
		return "Metrics"
	}
	if strings.Contains(path, "/preferences/tokens") {
		return "Tokens"
	}
	if strings.Contains(path, "/preferences") {
		return "Preferences"
	}
	if strings.Contains(path, "autodiscover") || strings.Contains(path, "/cli/binaries/") {
		return "CLI Updates"
	}
	if strings.Contains(path, "/reports/") {
		return "Security Reports"
	}
	return "Server"
}

func isProtectedAPIRoute(route Route) bool {
	if route.Auth != routecontract.AuthOperator && route.Auth != routecontract.AuthService {
		return false
	}
	return strings.HasPrefix(route.Path, "/api/") || strings.HasPrefix(route.Path, "/cli/") || route.Path == "/mcp"
}

// Handler serves the generated JSON specification directly.
func Handler(serverURL func(*http.Request) string, title ...func(*http.Request) string) http.Handler {
	return HandlerWithRegistry(RouteRegistry(), serverURL, title...)
}

// HandlerWithRegistry serves OpenAPI generated from the supplied registry.
func HandlerWithRegistry(registry *routecontract.Registry, serverURL func(*http.Request) string, title ...func(*http.Request) string) http.Handler {
	return HandlerWithRegistryAndMount(registry, serverURL, nil, title...)
}

// HandlerWithRegistryAndMount serves the committed OpenAPI snapshot after
// removing operations whose mount conditions are false for this server.
func HandlerWithRegistryAndMount(registry *routecontract.Registry, serverURL func(*http.Request) string, conditionEnabled func(string) bool, title ...func(*http.Request) string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var document map[string]any
		if err := json.Unmarshal(embeddedDocument, &document); err != nil {
			lang := i18n.LangFromRequest(r, i18n.CookieName, i18n.DefaultLanguage)
			http.Error(w, i18n.Translate(lang, "errors.server_error"), http.StatusInternalServerError)
			return
		}
		filterUnmountedOperations(document, registry, conditionEnabled)
		if len(title) > 0 && title[0] != nil {
			if info, ok := document["info"].(map[string]any); ok {
				if siteName := strings.TrimSpace(title[0](r)); siteName != "" {
					info["title"] = siteName + " API"
				}
			}
		}
		if resolvedURL := strings.TrimSpace(serverURL(r)); resolvedURL != "" && resolvedURL != "/" {
			document["servers"] = []any{map[string]string{"url": resolvedURL}}
		} else {
			delete(document, "servers")
		}
		body, err := json.MarshalIndent(document, "", "  ")
		if err != nil {
			lang := i18n.LangFromRequest(r, i18n.CookieName, i18n.DefaultLanguage)
			http.Error(w, i18n.Translate(lang, "errors.server_error"), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(append(body, '\n'))
	})
}

func filterUnmountedOperations(document map[string]any, registry *routecontract.Registry, conditionEnabled func(string) bool) {
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	for path, rawOperations := range paths {
		operations, ok := rawOperations.(map[string]any)
		if !ok {
			continue
		}
		for method, rawOperation := range operations {
			operation, ok := rawOperation.(map[string]any)
			if !ok {
				continue
		}
			if listed, exists := operation["x-listed"].(bool); exists && !listed {
				delete(operations, method)
			}
		}
		if len(operations) == 0 {
			delete(paths, path)
		}
	}
	if registry == nil || conditionEnabled == nil {
		return
	}
	for _, route := range registry.Snapshot() {
		if route.MountCondition == "" || conditionEnabled(route.MountCondition) {
			continue
		}
		operations, ok := paths[route.Path].(map[string]any)
		if !ok {
			continue
		}
		delete(operations, strings.ToLower(route.Method))
		if len(operations) == 0 {
			delete(paths, route.Path)
		}
	}
}

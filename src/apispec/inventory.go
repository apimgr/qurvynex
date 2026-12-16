package apispec

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/apimgr/shortner/src/routecontract"
	"github.com/apimgr/shortner/src/swagger"
)

func validateRouteInventories(projectRoot string) error {
	var templateRoutes []inventoryRoute
	var ideaRoutes []inventoryRoute
	var ideaContents []byte
	for _, name := range []string{"AI.md", "IDEA.md"} {
		path := filepath.Join(projectRoot, name)
		contents, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read route inventory %s: %w", path, err)
		}
		rows, err := parseRouteInventoryRows(string(contents), name)
		if err != nil {
			return err
		}
		if name == "AI.md" {
			templateRoutes = rows
		} else {
			for _, row := range rows {
				if row.Section != "API routes" && row.Section != "Page routes" {
					return fmt.Errorf("IDEA.md:%d: project route %s must be listed under ### API routes or ### Page routes", row.Line, row.Path)
				}
			}
			ideaRoutes, ideaContents = rows, contents
		}
	}
	if !regexp.MustCompile(`(?m)^### API routes\s*$`).Match(ideaContents) {
		return fmt.Errorf("IDEA.md has no ### API routes subsection")
	}
	if hasTemplatePages(templateRoutes) && !regexp.MustCompile(`(?m)^### Page routes\s*$`).Match(ideaContents) {
		return fmt.Errorf("IDEA.md has no ### Page routes subsection")
	}
	document, err := swagger.Document("/")
	if err != nil {
		return fmt.Errorf("generate OpenAPI route superset: %w", err)
	}
	return compareRouteInventories(templateRoutes, ideaRoutes, swagger.RouteRegistry(), document, ideaContents)
}

type openAPIRoutes struct {
	Paths map[string]map[string]json.RawMessage `json:"paths"`
}

func compareRouteInventories(templateRoutes, projectRoutes []inventoryRoute, registry *routecontract.Registry, document []byte, idea []byte) error {
	routes := make(map[string]routecontract.Route)
	for _, route := range registry.Snapshot() {
		key := routeKey(route.Method, route.Path)
		routes[key] = route
	}
	contract := make(map[string]inventoryRoute)
	prefixes := make([]inventoryRoute, 0)
	allRows := append(append([]inventoryRoute{}, templateRoutes...), projectRoutes...)
	for _, row := range allRows {
		if row.Method == "ALL" {
			for _, path := range expandInventoryPaths(row.Path, idea) {
				row.Path = path
				prefixes = append(prefixes, row)
			}
			continue
		}
		for _, path := range expandInventoryPaths(row.Path, idea) {
			for _, concretePath := range expandInventoryParameterPaths(path) {
				if strings.HasSuffix(path, ".txt") && path != "/api/{api_version}/server/healthz.txt" {
					concretePath = strings.TrimSuffix(concretePath, ".txt")
				}
				row.Path = concretePath
				key := routeKey(row.Method, concretePath)
				if previous, exists := contract[key]; exists {
					if previous.Class != row.Class && row.File == "IDEA.md" {
						return fmt.Errorf("%s:%d: route %s is classified as both %s and %s", row.File, row.Line, key, previous.Class, row.Class)
					}
					continue
				}
				contract[key] = row
			}
		}
	}
	for key, row := range contract {
		registered, exists := routes[key]
		if row.Class == "PAGE" {
			condition := row.When
			if condition == "" {
				condition = aliasMountCondition(row.Path, routes)
			}
			if condition != "" {
				if !exists {
					return fmt.Errorf("%s:%d: optional PAGE alias %s is missing from the route table", row.File, row.Line, key)
				}
				if registered.MountCondition != condition {
					return fmt.Errorf("%s:%d: PAGE alias %s mount condition is %q, expected %q from its API route", row.File, row.Line, key, registered.MountCondition, condition)
				}
			}
			if exists && (strings.HasPrefix(registered.Path, "/api/") || registered.Path == "/mcp") {
				return fmt.Errorf("%s:%d: PAGE route %s unexpectedly appears in API route registry", row.File, row.Line, key)
			}
			continue
		}
		if !exists {
			if row.Class == "INTERNAL" && isRuntimeOnlyInternalRoute(row.Path) {
				continue
			}
			return fmt.Errorf("%s:%d: route %s is missing from the registered route table", row.File, row.Line, key)
		}
		if row.When != "" && registered.MountCondition != row.When {
			return fmt.Errorf("%s:%d: route %s condition is %q in inventory but %q in route table", row.File, row.Line, key, row.When, registered.MountCondition)
		}
		if row.Class == "INTERNAL" && !registered.Internal {
			return fmt.Errorf("%s:%d: INTERNAL route %s is not marked internal in the route table", row.File, row.Line, key)
		}
		if row.Class == "API" && registered.Internal {
			return fmt.Errorf("%s:%d: API route %s is marked internal in the route table", row.File, row.Line, key)
		}
	}
	for key, registered := range routes {
		class := routeClassForContract(registered)
		if class == "PAGE" {
			continue
		}
		if _, exists := contract[key]; !exists {
			return fmt.Errorf("registered route %s is missing from the AI.md/IDEA.md route inventories", key)
		}
	}
	if len(document) > 0 {
		if err := compareOpenAPISuperset(document, contract, routes); err != nil {
			return err
		}
	}
	if err := validateInventoryPrefixes(prefixes, contract, routes); err != nil {
		return err
	}
	return nil
}

func compareOpenAPISuperset(document []byte, contract map[string]inventoryRoute, registered map[string]routecontract.Route) error {
	var spec openAPIRoutes
	if err := json.Unmarshal(document, &spec); err != nil {
		return fmt.Errorf("decode generated OpenAPI route list: %w", err)
	}
	openAPI := make(map[string]json.RawMessage)
	allowed := map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true}
	for path, methods := range spec.Paths {
		for method, operation := range methods {
			if !allowed[method] {
				continue
			}
			key := routeKey(method, path)
			openAPI[key] = operation
			if row, ok := contract[key]; ok && row.Class == "INTERNAL" {
				return fmt.Errorf("OpenAPI route %s is INTERNAL and must not be documented", key)
			}
			if _, ok := registered[key]; !ok {
				return fmt.Errorf("OpenAPI route %s is missing from the registered route table", key)
			}
			if row, ok := contract[key]; !ok || row.Class == "INTERNAL" || row.Class == "PAGE" {
				return fmt.Errorf("OpenAPI route %s is missing from the API inventory or has a non-API class", key)
			}
		}
	}
	for key, row := range contract {
		if row.Class != "API" {
			continue
		}
		route, exists := registered[key]
		if !exists {
			continue
		}
		_, hasOpenAPIOperation := openAPI[key]
		requiresOpenAPI := strings.HasPrefix(route.Path, "/api/") || route.Path == "/mcp" || strings.HasPrefix(route.Path, "/cli/")
		if requiresOpenAPI && route.Listed && !route.Internal && !hasOpenAPIOperation {
			return fmt.Errorf("%s:%d: API route %s is missing from the generated OpenAPI superset", row.File, row.Line, key)
		}
	}
	for key, route := range registered {
		if route.MountCondition == "" || route.Internal || !route.Listed {
			continue
		}
		if _, exists := openAPI[key]; !exists {
			return fmt.Errorf("conditional route %s is missing from the embedded OpenAPI superset", key)
		}
		var operation struct {
			Condition string `json:"x-mounted-when"`
		}
		_ = json.Unmarshal(openAPI[key], &operation)
		if operation.Condition != route.MountCondition {
			return fmt.Errorf("OpenAPI route %s x-mounted-when is %q, route table requires %q", key, operation.Condition, route.MountCondition)
		}
	}
	return nil
}

func validateInventoryPrefixes(prefixes []inventoryRoute, contract map[string]inventoryRoute, registered map[string]routecontract.Route) error {
	for _, prefix := range prefixes {
		base := strings.TrimSuffix(prefix.Path, "*")
		count := 0
		for key := range registered {
			_, path, _ := strings.Cut(key, " ")
			if !strings.HasPrefix(path, base) {
				continue
			}
			count++
			if _, listed := contract[key]; !listed {
				return fmt.Errorf("%s:%d: registered route %s under prefix %s is not an explicit route row", prefix.File, prefix.Line, key, prefix.Path)
			}
		}
		if count == 0 {
			return fmt.Errorf("%s:%d: prefix %s has no registered concrete routes", prefix.File, prefix.Line, prefix.Path)
		}
	}
	return nil
}

func routeKey(method, path string) string { return strings.ToUpper(method) + " " + path }

func routeClassForContract(route routecontract.Route) string {
	if route.Internal {
		return "INTERNAL"
	}
	if strings.HasPrefix(route.Path, "/api/") || strings.HasPrefix(route.Path, "/cli/") || route.Path == "/mcp" {
		return "API"
	}
	if strings.Contains(route.Path, "metrics") {
		return "INTERNAL"
	}
	return "PAGE"
}

func isRuntimeOnlyInternalRoute(path string) bool {
	return strings.HasPrefix(path, "/debug/") || strings.HasPrefix(path, "/local-cli/") || strings.HasPrefix(path, "/cli/control/")
}

func expandInventoryPaths(path string, idea []byte) []string {
	if !strings.HasPrefix(path, "{base}") {
		return []string{path}
	}
	bases := make(map[string]string)
	for _, line := range strings.Split(string(idea), "\n") {
		cells := markdownCells(strings.TrimSpace(line))
		if len(cells) < 2 {
			continue
		}
		label := strings.ToLower(strings.TrimSpace(cells[0]))
		var base string
		for _, cell := range cells[1:] {
			if candidate, ok := exactBacktickedPath(strings.TrimSpace(cell)); ok {
				base = candidate
				break
			}
		}
		if base == "" {
			continue
		}
		switch {
		case strings.Contains(label, "admin"):
			bases["admin"] = base
		case strings.Contains(label, "user"):
			bases["user"] = base
		case strings.Contains(label, "org"):
			bases["org"] = base
		}
	}
	text := strings.ToLower(string(idea))
	var paths []string
	if base := bases["admin"]; base != "" {
		paths = append(paths, strings.Replace(path, "{base}", base, 1))
	}
	if base := bases["user"]; base != "" && (strings.Contains(text, "multi-user") || strings.Contains(text, "multi user")) {
		paths = append(paths, strings.Replace(path, "{base}", base, 1))
	}
	if base := bases["org"]; base != "" && strings.Contains(text, "organizations") {
		paths = append(paths, strings.Replace(path, "{base}", base, 1))
	}
	if len(paths) == 0 {
		return []string{path}
	}
	return paths
}

func aliasMountCondition(path string, routes map[string]routecontract.Route) string {
	canonical := map[string]string{
		"/healthz":            "/api/{api_version}/server/healthz",
		"/metrics":            "/api/{api_version}/server/metrics",
		"/metrics/prometheus": "/api/{api_version}/server/metrics/prometheus",
		"/metrics/grafana":    "/api/{api_version}/server/metrics/grafana",
		"/metrics/loki":       "/api/{api_version}/server/metrics/loki",
	}
	apiPath, ok := canonical[path]
	if !ok {
		return ""
	}
	if route, exists := routes[routeKey("GET", apiPath)]; exists {
		return route.MountCondition
	}
	return ""
}

func hasTemplatePages(routes []inventoryRoute) bool {
	for _, route := range routes {
		if route.Class == "PAGE" {
			return true
		}
	}
	return false
}

var routeMethodPattern = regexp.MustCompile(`^(GET|POST|PUT|PATCH|DELETE)([[:space:]]*[/,][[:space:]]*(GET|POST|PUT|PATCH|DELETE))*$`)
var optionalPathPattern = regexp.MustCompile(`\[(/[^\[\]]+)\]`)

type inventoryRoute struct {
	Method  string
	Path    string
	Class   string
	Section string
	File    string
	Line    int
	Cell    string
	When    string
}

// parseRouteInventoryRows reads methoded Markdown tables without inferring
// methods from prose or from tables that only describe paths.
func parseRouteInventoryRows(contents, filename string) ([]inventoryRoute, error) {
	var routes []inventoryRoute
	var headings []string
	var indexes map[string]int
	var section string
	var fenced bool
	for lineNo, line := range strings.Split(contents, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			fenced = !fenced
			continue
		}
		if fenced {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			section = strings.TrimSpace(strings.TrimLeft(trimmed, "#"))
			headings, indexes = nil, nil
			continue
		}
		if !strings.HasPrefix(trimmed, "|") {
			headings, indexes = nil, nil
			continue
		}
		cells := markdownCells(trimmed)
		if indexes == nil {
			header := make(map[string]int)
			for i, cell := range cells {
				switch strings.ToLower(strings.TrimSpace(cell)) {
				case "endpoint", "path", "route", "api route":
					if _, exists := header["path"]; !exists {
						header["path"] = i
					}
				case "method", "methods":
					if _, exists := header["method"]; !exists {
						header["method"] = i
					}
				}
			}
			_, hasPath := header["path"]
			_, hasMethod := header["method"]
			if hasPath && hasMethod {
				if isIllustrativeSection(section) {
					continue
				}
				indexes, headings = header, cells
				continue
			}
			continue
		}
		if separatorRow(cells) {
			continue
		}
		if len(cells) != len(headings) {
			return nil, fmt.Errorf("%s:%d: route table row has %d cells, expected %d", filename, lineNo+1, len(cells), len(headings))
		}
		pathCell := strings.TrimSpace(cells[indexes["path"]])
		methodCell := strings.TrimSpace(cells[indexes["method"]])
		path, ok := exactBacktickedPath(pathCell)
		if !ok {
			return nil, fmt.Errorf("%s:%d: malformed Path cell %q; expected exactly one backticked path", filename, lineNo+1, pathCell)
		}
		if path == "/api/{api_version}/{resource}" {
			continue
		}
		methods := strings.ToUpper(methodCell)
		if methods == "ALL" && strings.HasSuffix(path, "/*") {
			routes = append(routes, inventoryRoute{Method: "ALL", Path: path, Class: routeClass(section, path), Section: section, File: filename, Line: lineNo + 1, Cell: "Method"})
			continue
		}
		if !routeMethodPattern.MatchString(methods) {
			return nil, fmt.Errorf("%s:%d: malformed Method cell %q; expected GET, POST, PUT, PATCH, DELETE separated by / or ,", filename, lineNo+1, methodCell)
		}
		condition := ""
		for i, h := range headings {
			if strings.EqualFold(strings.TrimSpace(h), "condition") || strings.EqualFold(strings.TrimSpace(h), "mount condition") {
				condition = strings.TrimSpace(cells[i])
			} else if condition == "" && i != indexes["path"] && i != indexes["method"] {
				condition = routeCondition(cells[i])
			}
		}
		for _, method := range strings.FieldsFunc(methods, func(r rune) bool { return r == '/' || r == ',' }) {
			method = strings.TrimSpace(method)
			for _, expanded := range expandOptionalPath(path) {
				routes = append(routes, inventoryRoute{Method: method, Path: expanded, Class: routeClass(section, expanded), Section: section, File: filename, Line: lineNo + 1, Cell: "Path", When: condition})
			}
		}
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Path != routes[j].Path {
			return routes[i].Path < routes[j].Path
		}
		return routes[i].Method < routes[j].Method
	})
	return routes, nil
}

func markdownCells(line string) []string {
	line = strings.TrimSpace(strings.Trim(line, "|"))
	parts := strings.Split(line, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func separatorRow(cells []string) bool {
	if len(cells) == 0 {
		return false
	}
	for _, cell := range cells {
		if strings.Trim(cell, ":- ") != "" {
			return false
		}
	}
	return true
}

func exactBacktickedPath(cell string) (string, bool) {
	if len(cell) < 3 || cell[0] != '`' || cell[len(cell)-1] != '`' || strings.Count(cell, "`") != 2 {
		return "", false
	}
	path := cell[1 : len(cell)-1]
	return path, strings.HasPrefix(path, "/") || strings.HasPrefix(path, "{base}/")
}

func routeClass(section, path string) string {
	if strings.HasPrefix(path, "/debug/") || path == "/metrics" || strings.HasPrefix(path, "/metrics/") || strings.Contains(path, "/server/metrics") || strings.HasPrefix(path, "/api/metrics") || strings.Contains(path, "local-cli") || strings.HasPrefix(path, "/cli/control/") {
		return "INTERNAL"
	}
	if strings.EqualFold(strings.TrimSpace(section), "API routes") {
		return "API"
	}
	if strings.EqualFold(strings.TrimSpace(section), "Page routes") {
		return "PAGE"
	}
	if strings.HasPrefix(path, "/api/") || path == "/mcp" {
		return "API"
	}
	if strings.HasPrefix(path, "/cli/") {
		return "API"
	}
	return "PAGE"
}

func routeCondition(description string) string {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?i)(?:when|only when)\s+([a-z][a-z0-9_.-]+)\s+is\s+(?:true|enabled)`),
		regexp.MustCompile("(?i)x-mounted-when\\s*[:=]\\s*[`\\\"]?([a-z][a-z0-9_.-]+)"),
	}
	for _, pattern := range patterns {
		if match := pattern.FindStringSubmatch(description); len(match) > 1 {
			return match[1]
		}
	}
	return ""
}

func isIllustrativeSection(section string) bool {
	section = strings.ToLower(section)
	return strings.Contains(section, "example") || strings.Contains(section, "illustrative") || strings.Contains(section, "sample")
}

func expandOptionalPath(path string) []string {
	match := optionalPathPattern.FindStringSubmatchIndex(path)
	if match == nil {
		return []string{path}
	}
	without := path[:match[0]] + path[match[1]:]
	with := path[:match[0]] + path[match[2]:match[3]] + path[match[1]:]
	return append(expandOptionalPath(without), expandOptionalPath(with)...)
}

// expandInventoryParameterPaths resolves finite template parameter sets whose
// complete value domain is defined by AI.md. Metrics service names are fixed
// by PART 20; the inventory's {service} notation therefore expands to those
// concrete router paths for build-time drift checks.
func expandInventoryParameterPaths(path string) []string {
	if !strings.Contains(path, "{service}") || !isMetricsInventoryPath(path) {
		return []string{path}
	}
	services := []string{"prometheus", "grafana", "loki"}
	paths := make([]string, 0, len(services))
	for _, service := range services {
		paths = append(paths, strings.ReplaceAll(path, "{service}", service))
	}
	return paths
}

func isMetricsInventoryPath(path string) bool {
	return strings.HasSuffix(path, "/metrics/{service}") || path == "/metrics/{service}"
}

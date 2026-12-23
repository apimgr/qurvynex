package server

import (
	"bytes"
	"errors"
	"html/template"
	"io"
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/css"
)

func TestEmbeddedStylesheetsUseCascadeLayers(t *testing.T) {
	paths := []string{"static/css/common.css", "static/css/components.css", "static/css/public.css"}
	idSelector := regexp.MustCompile(`(^|[\s,>+~])#[A-Za-z_][A-Za-z0-9_-]*`)
	classSelector := regexp.MustCompile(`\.([A-Za-z_][A-Za-z0-9_-]*)`)
	bareSubject := regexp.MustCompile(`\s+([a-z][a-z0-9-]*)\s*(?::[\w-]+(?:\([^)]*\))?)?$`)
	colorLiteral := regexp.MustCompile(`(?i)(#[0-9a-f]{3,8}\b|\b(?:rgb|rgba|hsl|hsla)\s*\(|\b(?:black|white|red|blue|green|transparent)\b)`)
	customProperty := regexp.MustCompile(`--[A-Za-z0-9_-]+`)
	spaceLiteral := regexp.MustCompile(`(?:^|\s)-?(?:\d*\.)?\d+(?:px|rem|em|ch|vw|vh|dvh|%)?(?:\s|$)`)
	styledClasses := map[string]bool{}
	for _, path := range paths {
		data, err := fs.ReadFile(StaticFS, path)
		if err != nil {
			t.Fatalf("read embedded stylesheet %s: %v", path, err)
		}
		if path == paths[0] && !strings.HasPrefix(string(data), "@layer reset, tokens, base, components, pages, utilities;") {
			t.Errorf("%s must declare the project layer order first", path)
		}
		p := css.NewParser(parse.NewInput(bytes.NewReader(data)), false)
		var stack []string
		for {
			grammar, _, data := p.Next()
			if grammar == css.ErrorGrammar {
				break
			}
			switch grammar {
			case css.BeginAtRuleGrammar:
				atRule := []string{string(data)}
				for _, token := range p.Values() {
					atRule = append(atRule, string(token.Data))
				}
				stack = append(stack, strings.TrimSpace(strings.Join(atRule, "")))
			case css.EndAtRuleGrammar, css.EndRulesetGrammar:
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			case css.BeginRulesetGrammar:
				selectorParts := []string{string(data)}
				for _, token := range p.Values() {
					selectorParts = append(selectorParts, string(token.Data))
				}
				selector := strings.TrimSpace(strings.Join(selectorParts, ""))
				if !containsLayer(stack) {
					t.Errorf("%s has unlayered selector %q", path, selector)
				}
				if idSelector.MatchString(selector) {
					t.Errorf("%s uses ID selector %q", path, selector)
				}
				for _, match := range classSelector.FindAllStringSubmatch(selector, -1) {
					styledClasses[match[1]] = true
				}
				if activeLayer(stack) == "components" {
					for _, part := range strings.Split(selector, ",") {
						if specificity(part) > 41 {
							t.Errorf("%s component selector %q exceeds (0,4,1)", path, strings.TrimSpace(part))
						}
						if match := bareSubject.FindStringSubmatch(part); len(match) == 2 && !componentOwnElement(part, match[1]) {
							t.Errorf("%s component selector %q styles a bare descendant", path, strings.TrimSpace(part))
						}
					}
				}
				stack = append(stack, "ruleset")
			case css.DeclarationGrammar, css.CustomPropertyGrammar:
				value := make([]byte, 0)
				for _, token := range p.Values() {
					value = append(value, token.Data...)
				}
				if strings.Contains(strings.ToLower(string(value)), "!important") && !allowedImportant(stack) {
					t.Errorf("%s declaration %s uses !important outside print or reduced-motion utilities", path, data)
				}
				property := strings.ToLower(strings.TrimSpace(string(data)))
				valueText := strings.ToLower(string(value))
				if activeLayer(stack) != "tokens" {
					if isTokenBoundProperty(property) && spaceLiteral.MatchString(valueText) {
						t.Errorf("%s declaration %s uses a literal token-bound value %q", path, property, valueText)
					}
					if isColorProperty(property) && colorLiteral.MatchString(customProperty.ReplaceAllString(valueText, "")) {
						t.Errorf("%s declaration %s uses a literal color", path, property)
					}
					if strings.Contains(property, "duration") && spaceLiteral.MatchString(valueText) {
						t.Errorf("%s declaration %s uses a literal duration", path, property)
					}
				}
				if isPhysicalDirection(property) {
					t.Errorf("%s declaration %s must use a logical property", path, property)
				}
				if (property == "text-align" || property == "float" || property == "clear") && (strings.Contains(valueText, "left") || strings.Contains(valueText, "right")) {
					t.Errorf("%s declaration %s uses physical direction %q", path, property, valueText)
				}
				if (property == "transition" || property == "animation") && regexp.MustCompile(`\b\d+(?:\.\d+)?(?:ms|s)\b`).MatchString(valueText) {
					t.Errorf("%s declaration %s uses a literal duration %q", path, property, valueText)
				}
			}
		}
		if err := p.Err(); err != nil && !errors.Is(err, io.EOF) {
			t.Errorf("parse %s: %v", path, err)
		}
		if p.HasParseError() {
			t.Errorf("parse %s reported a CSS grammar error", path)
		}
	}
	checkTemplateClasses(t, styledClasses)
}

func activeLayer(stack []string) string {
	for i := len(stack) - 1; i >= 0; i-- {
		entry := strings.ToLower(stack[i])
		if strings.HasPrefix(entry, "@layer") {
			return strings.TrimSpace(strings.TrimPrefix(entry, "@layer"))
		}
	}
	return ""
}

func specificity(selector string) int {
	ids := strings.Count(selector, "#")
	classes := regexp.MustCompile(`\.[\w-]+|\[[^]]+\]|:[\w-]+`).FindAllString(selector, -1)
	types := regexp.MustCompile(`(?:^|[\s>+~])([a-z][\w-]*)`).FindAllStringSubmatch(selector, -1)
	return ids*100 + len(classes)*10 + len(types)
}

func componentOwnElement(selector, element string) bool {
	if strings.Contains(selector, "body:has(") {
		return true
	}
	if element == "a" && strings.Contains(selector, ".site-footer") {
		return true
	}
	for _, allowed := range []string{"dt", "dd", "th", "td", "pre", "code", "input", "label"} {
		if element == allowed {
			return true
		}
	}
	return false
}

func isTokenBoundProperty(property string) bool {
	return property == "font-size" || strings.HasPrefix(property, "margin") || strings.HasPrefix(property, "padding") || property == "gap" || strings.HasSuffix(property, "-gap") || property == "border-radius"
}

func isColorProperty(property string) bool {
	return property == "color" || strings.Contains(property, "background") || strings.Contains(property, "border-color") || property == "border" || strings.HasPrefix(property, "border-") || property == "outline" || property == "box-shadow"
}

func isPhysicalDirection(property string) bool {
	for _, prefix := range []string{"margin-left", "margin-right", "padding-left", "padding-right", "inset-left", "inset-right", "border-left", "border-right", "border-top-left-radius", "border-top-right-radius", "border-bottom-left-radius", "border-bottom-right-radius"} {
		if property == prefix {
			return true
		}
	}
	return property == "left" || property == "right" || property == "top" || property == "bottom" || property == "inline-size" || property == "block-size"
}

func checkTemplateClasses(t *testing.T, styled map[string]bool) {
	classAttribute := regexp.MustCompile(`\bclass\s*=\s*["']([^"']*)["']`)
	templateAction := regexp.MustCompile(`(?s){{.*?}}`)
	for path, data := range mustWalkTemplates(t) {
		source := templateAction.ReplaceAllString(string(data), "{{ACTION}}")
		if !strings.HasPrefix(path, "template/email/") {
			if _, err := template.New(path).Funcs(templateFuncs).Parse(string(data)); err != nil {
				t.Errorf("parse embedded template %s: %v", path, err)
			}
		}
		for _, attr := range classAttribute.FindAllStringSubmatch(source, -1) {
			chunks := templateAction.Split(attr[1], -1)
			var dynamicPrefix string
			hasStyle := false
			var hooks []string
			for _, chunk := range chunks {
				for _, name := range strings.Fields(chunk) {
					if styled[name] {
						hasStyle = true
						dynamicPrefix = ""
						continue
					}
					if len(chunks) > 1 && dynamicPrefix != "" && styled[dynamicPrefix+name] {
						hasStyle = true
						continue
					}
					if len(chunks) > 1 && hasStyledPrefix(styled, name) {
						hasStyle = true
						dynamicPrefix = name
						continue
					}
					if strings.HasPrefix(name, "page-") || strings.HasPrefix(name, "js-") || strings.HasPrefix(name, "is-") {
						if isStandaloneBodyPageHook(path, source, name) {
							dynamicPrefix = ""
							continue
						}
						hooks = append(hooks, name)
						dynamicPrefix = ""
						continue
					}
					t.Errorf("template %s uses class %q with no stylesheet selector", path, name)
					dynamicPrefix = ""
				}
			}
			if !hasStyle {
				for _, name := range hooks {
					t.Errorf("template %s uses hook-only class %q without a styled catalog class", path, name)
				}
			}
		}
	}
}

func isStandaloneBodyPageHook(path, source, name string) bool {
	return path == "template/layout/base.tmpl" && name == "page-public" && strings.Contains(source, `<body class="page-public">`)
}

func hasStyledPrefix(styled map[string]bool, prefix string) bool {
	if prefix == "" {
		return false
	}
	for name := range styled {
		if name != prefix && strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func mustWalkTemplates(t *testing.T) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	if err := fs.WalkDir(TemplateFS, "template", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := fs.ReadFile(TemplateFS, path)
		if err != nil {
			return err
		}
		files[path] = data
		return nil
	}); err != nil {
		t.Fatalf("walk embedded templates: %v", err)
	}
	return files
}

func containsLayer(stack []string) bool {
	for _, entry := range stack {
		if strings.HasPrefix(strings.ToLower(entry), "@layer") {
			return true
		}
	}
	return false
}

func allowedImportant(stack []string) bool {
	if activeLayer(stack) != "utilities" {
		return false
	}
	for _, entry := range stack {
		if strings.Contains(entry, "print") || strings.Contains(entry, "prefers-reduced-motion") {
			return true
		}
	}
	return false
}

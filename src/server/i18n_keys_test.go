package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/apimgr/qurvynex/src/common/i18n"
)

var templateTranslationCall = regexp.MustCompile(`{{\s*(?:t|tf|tp)\s+[^\"]*\"([a-z][a-z0-9_.]*)\"`)

func TestSourceTranslationKeysExistInEnglish(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve translation test source path")
	}
	projectRoot := filepath.Clean(filepath.Join(filepath.Dir(file), "../.."))
	sourceRoot := filepath.Join(projectRoot, "src")
	var findings []string
	err := filepath.WalkDir(sourceRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fileSet := token.NewFileSet()
		parsed, err := parser.ParseFile(fileSet, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			call, isCall := node.(*ast.CallExpr)
			if !isCall || len(call.Args) < 2 {
				return true
			}
			name := ""
			switch function := call.Fun.(type) {
			case *ast.Ident:
				name = function.Name
			case *ast.SelectorExpr:
				name = function.Sel.Name
			}
			switch name {
			case "t", "tf", "tp", "Translate", "TranslateFormat", "TranslatePlural", "Has":
			default:
				return true
			}
			literal, isLiteral := call.Args[1].(*ast.BasicLit)
			if !isLiteral || literal.Kind != token.STRING {
				return true
			}
			key, err := strconv.Unquote(literal.Value)
			if err != nil || i18n.Has("en", key) {
				return true
			}
			position := fileSet.Position(literal.Pos())
			findings = append(findings, position.String()+": missing English translation key "+strconv.Quote(key))
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("scan Go translation keys: %v", err)
	}
	templateRoot := filepath.Join(projectRoot, "src/server/template")
	err = filepath.WalkDir(templateRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".tmpl") {
			return nil
		}
		contents, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, match := range templateTranslationCall.FindAllSubmatch(contents, -1) {
			key := string(match[1])
			if !i18n.Has("en", key) {
				findings = append(findings, filepath.ToSlash(path)+": missing English template translation key "+strconv.Quote(key))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan template translation keys: %v", err)
	}
	if len(findings) > 0 {
		t.Fatalf("translation keys missing from en.json:\n%s", strings.Join(findings, "\n"))
	}
}

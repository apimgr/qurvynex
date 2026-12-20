package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/qurvynex/src/apispec"
)

func TestGenerateWritesAPISnapshotCandidates(t *testing.T) {
	projectTmpDir := useTestProjectTempDir(t)
	outputDir := filepath.Join(projectTmpDir, "runs", "qurvynex-test", "generated-api")
	if err := apispec.Generate(outputDir); err != nil {
		t.Fatal(err)
	}
	openAPI, err := os.ReadFile(filepath.Join(outputDir, "openapi.json"))
	if err != nil {
		t.Fatalf("read generated OpenAPI candidate: %v", err)
	}
	var document map[string]any
	if err := json.Unmarshal(openAPI, &document); err != nil {
		t.Fatalf("decode generated OpenAPI candidate: %v", err)
	}
	if document["openapi"] == nil {
		t.Fatal("generated OpenAPI candidate has no version")
	}
	graphQL, err := os.ReadFile(filepath.Join(outputDir, "schema.graphql"))
	if err != nil {
		t.Fatalf("read generated GraphQL candidate: %v", err)
	}
	if !strings.Contains(string(graphQL), "type Query {") || !strings.Contains(string(graphQL), "type Link {") {
		t.Fatalf("generated GraphQL candidate is missing expected types: %s", graphQL)
	}
}

func TestGenerateRejectsCheckoutOutput(t *testing.T) {
	useTestProjectTempDir(t)
	projectRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	outputDir := filepath.Join(projectRoot, "src", "generated-api")
	if err := apispec.Generate(outputDir); err == nil {
		t.Fatal("API candidates must not be written into the project checkout")
	}
	if _, err := os.Stat(outputDir); !os.IsNotExist(err) {
		t.Fatalf("checkout output path was created or could not be checked: %v", err)
	}
}

func TestGenerateRejectsSymlinkedCandidateDirectory(t *testing.T) {
	projectTmpDir := useTestProjectTempDir(t)
	projectRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	snapshotPath := filepath.Join(projectRoot, "src", "swagger", "openapi.json")
	snapshotBefore, err := os.ReadFile(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	attackDir := filepath.Join(projectTmpDir, "runs", "qurvynex-test", "generated-api")
	if err := os.MkdirAll(filepath.Dir(attackDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(projectRoot, "src", "swagger"), attackDir); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	if err := apispec.Generate(attackDir); err == nil {
		t.Fatal("API generation must reject a symlinked candidate directory")
	}
	snapshotAfter, err := os.ReadFile(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(snapshotAfter) != string(snapshotBefore) {
		t.Fatal("API generation changed the source snapshot through the symlink")
	}
}

func useTestProjectTempDir(t *testing.T) string {
	t.Helper()
	projectTmpDir := filepath.Join(t.TempDir(), "project-tmp")
	t.Setenv("PROJECT_TMP_DIR", projectTmpDir)
	if err := os.MkdirAll(filepath.Join(projectTmpDir, "runs"), 0o755); err != nil {
		t.Fatal(err)
	}
	return projectTmpDir
}

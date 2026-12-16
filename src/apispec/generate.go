package apispec

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	apiGraphql "github.com/apimgr/shortner/src/graphql"
	"github.com/apimgr/shortner/src/swagger"
)

// Generate writes API snapshot candidates only to the supplied output directory.
func Generate(outputDir string) error {
	if strings.TrimSpace(outputDir) == "" {
		return fmt.Errorf("output directory is required")
	}
	projectRoot, projectTmpDir, _, err := projectPaths()
	if err != nil {
		return err
	}
	if !filepath.IsAbs(outputDir) {
		outputDir = filepath.Join(projectRoot, outputDir)
	}
	outputDir, err = filepath.Abs(outputDir)
	if err != nil {
		return fmt.Errorf("resolve API candidate directory: %w", err)
	}
	runsDir := filepath.Join(projectTmpDir, "runs")
	relative, err := filepath.Rel(runsDir, outputDir)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.Base(outputDir) != "generated-api" {
		return fmt.Errorf("API candidates must be written to a generated-api directory under %s", runsDir)
	}
	if err := rejectSymlinkPath(outputDir); err != nil {
		return err
	}
	openAPI, err := swagger.Document("/")
	if err != nil {
		return fmt.Errorf("generate OpenAPI document: %w", err)
	}
	graphQL, err := apiGraphql.SchemaSDLDocument()
	if err != nil {
		return fmt.Errorf("generate GraphQL SDL: %w", err)
	}
	if err := os.MkdirAll(outputDir, 0o755); err != nil {
		return fmt.Errorf("create API candidate directory: %w", err)
	}
	if err := verifyGeneratedAPIPath(runsDir, outputDir); err != nil {
		return err
	}
	for name, content := range map[string][]byte{"openapi.json": openAPI, "schema.graphql": graphQL} {
		if err := writeCandidate(filepath.Join(outputDir, name), content); err != nil {
			return fmt.Errorf("write API candidate %s: %w", name, err)
		}
	}
	return nil
}

func rejectSymlinkPath(path string) error {
	current := filepath.VolumeName(path) + string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(path, current), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspect API candidate path %s: %w", current, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("API candidate path must not contain symlinks: %s", current)
		}
	}
	return nil
}

func verifyGeneratedAPIPath(runsDir, outputDir string) error {
	resolvedRuns, err := filepath.EvalSymlinks(runsDir)
	if err != nil {
		return fmt.Errorf("resolve API run directory: %w", err)
	}
	resolvedOutput, err := filepath.EvalSymlinks(outputDir)
	if err != nil {
		return fmt.Errorf("resolve API candidate directory: %w", err)
	}
	relative, err := filepath.Rel(resolvedRuns, resolvedOutput)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.Base(resolvedOutput) != "generated-api" {
		return fmt.Errorf("resolved API candidates must remain under %s", resolvedRuns)
	}
	return nil
}

func writeCandidate(path string, content []byte) (resultErr error) {
	info, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if info != nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("candidate file must not be a symlink: %s", path)
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".api-candidate-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() {
		if err := os.Remove(temporaryPath); err != nil && !os.IsNotExist(err) {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	if err := temporary.Chmod(0o644); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(content); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}

// Verify generates temporary API candidates and compares them with committed source snapshots.
func Verify() (err error) {
	projectRoot, projectTmpDir, internalName, err := projectPaths()
	if err != nil {
		return err
	}
	if err := validateRouteInventories(projectRoot); err != nil {
		return err
	}
	runsDir := filepath.Join(projectTmpDir, "runs")
	if err := os.MkdirAll(runsDir, 0o755); err != nil {
		return fmt.Errorf("create API verification run directory: %w", err)
	}
	runDir, err := os.MkdirTemp(runsDir, internalName+"-")
	if err != nil {
		return fmt.Errorf("create API verification run: %w", err)
	}
	defer func() {
		if cleanupErr := os.RemoveAll(runDir); cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("remove API verification run: %w", cleanupErr))
		}
	}()
	candidateDir := filepath.Join(runDir, "generated-api")
	if err := Generate(candidateDir); err != nil {
		return err
	}
	for _, name := range []string{"openapi.json", "schema.graphql"} {
		candidate := filepath.Join(candidateDir, name)
		snapshot := filepath.Join(projectRoot, "src", snapshotDirectory(name), name)
		command := exec.Command("cmp", "--", candidate, snapshot)
		output, compareErr := command.CombinedOutput()
		if compareErr != nil {
			if exitError, ok := compareErr.(*exec.ExitError); ok && exitError.ExitCode() == 1 {
				return fmt.Errorf("API snapshot %s is stale; review a generated candidate and promote it deliberately", snapshot)
			}
			return fmt.Errorf("compare API snapshot %s: %w: %s", snapshot, compareErr, strings.TrimSpace(string(output)))
		}
	}
	fmt.Println("API snapshots match generated candidates")
	return nil
}

func snapshotDirectory(name string) string {
	if name == "openapi.json" {
		return "swagger"
	}
	return "graphql"
}

func projectIdentity(path string) (string, string, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return "", "", fmt.Errorf("read project variables from IDEA.md: %w", err)
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(contents), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key != "project_org" && key != "internal_name" {
			continue
		}
		values[key] = strings.Trim(strings.TrimSpace(value), "\"'")
	}
	if values["project_org"] == "" || values["internal_name"] == "" {
		return "", "", fmt.Errorf("IDEA.md must define project_org and internal_name")
	}
	return values["project_org"], values["internal_name"], nil
}

func projectPaths() (string, string, string, error) {
	workingDir, err := os.Getwd()
	if err != nil {
		return "", "", "", fmt.Errorf("get project directory: %w", err)
	}
	projectRoot := filepath.Clean(workingDir)
	for {
		if _, err := os.Stat(filepath.Join(projectRoot, "IDEA.md")); err == nil {
			break
		} else if !os.IsNotExist(err) {
			return "", "", "", fmt.Errorf("inspect project directory %s: %w", projectRoot, err)
		}
		parent := filepath.Dir(projectRoot)
		if parent == projectRoot {
			return "", "", "", fmt.Errorf("could not find project IDEA.md above %s", workingDir)
		}
		projectRoot = parent
	}
	projectOrg, internalName, err := projectIdentity(filepath.Join(projectRoot, "IDEA.md"))
	if err != nil {
		return "", "", "", err
	}
	projectTmpDir := os.Getenv("PROJECT_TMP_DIR")
	if projectTmpDir == "" {
		projectTmpDir, err = defaultProjectTmpDir(projectOrg, internalName)
		if err != nil {
			return "", "", "", err
		}
	}
	projectTmpDir, err = filepath.Abs(projectTmpDir)
	if err != nil {
		return "", "", "", fmt.Errorf("resolve project temp root: %w", err)
	}
	return projectRoot, projectTmpDir, internalName, nil
}

func defaultProjectTmpDir(projectOrg, internalName string) (string, error) {
	tmpRoot := os.Getenv("TMPDIR")
	if tmpRoot == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory for project temp root: %w", err)
		}
		tmpRoot = filepath.Join(home, ".local", "tmp")
	}
	return filepath.Join(tmpRoot, projectOrg, internalName), nil
}

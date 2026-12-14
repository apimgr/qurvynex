package config

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

var privateModeWarnings sync.Map

// CheckPrivateConfigPermissions repairs watched configuration paths before a
// reload and rejects any path that remains accessible to group or others.
func CheckPrivateConfigPermissions(configPath string) error {
	configDir := filepath.Dir(configPath)
	for _, path := range []string{configPath, filepath.Join(configDir, "secrets.yml")} {
		if err := enforceExistingPrivateMode(path, 0o600); err != nil {
			return err
		}
	}
	dropDir := filepath.Join(configDir, "server.d")
	if _, err := os.Stat(dropDir); os.IsNotExist(err) {
		legacyDir := filepath.Join(configDir, "yaml.d")
		if _, legacyErr := os.Stat(legacyDir); legacyErr == nil {
			dropDir = legacyDir
		}
	}
	info, err := os.Stat(dropDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("config: inspect private directory %s: %w", dropDir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("config: private drop-in path is not a directory: %s", dropDir)
	}
	if err := enforcePrivateMode(dropDir, 0o700); err != nil {
		return fmt.Errorf("config: secure private directory %s: %w", dropDir, err)
	}
	entries, err := os.ReadDir(dropDir)
	if err != nil {
		return fmt.Errorf("config: read private directory %s: %w", dropDir, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		path := filepath.Join(dropDir, name)
		info, err := os.Stat(path)
		if os.IsNotExist(err) || err == nil && !info.Mode().IsRegular() {
			continue
		}
		if err != nil {
			return fmt.Errorf("config: inspect private file %s: %w", path, err)
		}
		if err := enforcePrivateMode(path, 0o600); err != nil {
			return fmt.Errorf("config: secure private file %s: %w", path, err)
		}
	}
	return nil
}

// ValidateConfigReloadFiles rejects malformed files and wrong YAML container
// types as one reload, while leaving invalid scalar values to layer fallback.
func ValidateConfigReloadFiles(configPath string) ([]string, error) {
	configDir := filepath.Dir(configPath)
	files := []string{configPath, filepath.Join(configDir, "secrets.yml")}
	dropDir := filepath.Join(configDir, "server.d")
	if _, err := os.Stat(dropDir); os.IsNotExist(err) {
		legacyDir := filepath.Join(configDir, "yaml.d")
		if _, legacyErr := os.Stat(legacyDir); legacyErr == nil {
			dropDir = legacyDir
		}
	}
	entries, err := os.ReadDir(dropDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("config: read configuration directory %s: %w", dropDir, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) || entry.IsDir() {
			continue
		}
		files = append(files, filepath.Join(dropDir, name))
	}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("config: read configuration file %s: %w", path, err)
		}
		document, err := parseConfigDocument(data)
		if err != nil {
			return nil, fmt.Errorf("config: invalid configuration file %s: %w", path, err)
		}
		cfg := Default("")
		if err := yaml.Unmarshal(data, cfg); err != nil {
			var typeErr *yaml.TypeError
			if errors.As(err, &typeErr) {
				keys := wrongContainerTypeKeys(data, document, typeErr)
				if len(keys) > 0 {
					return keys, fmt.Errorf("config: wrong YAML container type in %s", path)
				}
			}
		}
	}
	return nil, nil
}

func wrongContainerTypeKeys(data []byte, document *yaml.Node, typeErr *yaml.TypeError) []string {
	locations := settingLocations(data, "")
	keys := make([]string, 0, len(typeErr.Errors))
	seen := make(map[string]struct{})
	for _, message := range typeErr.Errors {
		path := deepestSettingAtLine(locations, configDecodeErrorLine(message))
		if path == "" {
			continue
		}
		node := configPathNode(document, path)
		kind := expectedConfigYAMLKind(canonicalConfigPath(path))
		if node == nil || kind == 0 || node.Kind == kind || node.Tag == "!!null" {
			continue
		}
		if _, exists := seen[path]; exists {
			continue
		}
		seen[path] = struct{}{}
		keys = append(keys, path)
	}
	return keys
}

func canonicalConfigPath(path string) string {
	parts := configPathParts.FindAllStringSubmatch(path, -1)
	if len(parts) == 0 || parts[0][1] == "" {
		return path
	}
	section := parts[0][1]
	internal := ""
	for _, pair := range configSections {
		if section == pair[0] {
			internal = pair[1]
			break
		}
	}
	if section == "limit" {
		internal = "limits"
	}
	if internal == "" {
		return path
	}
	rest := make([]string, 0, len(parts)-1)
	for _, part := range parts[1:] {
		if part[1] != "" {
			rest = append(rest, part[1])
		} else {
			rest = append(rest, "["+part[2]+"]")
		}
	}
	return strings.Join(append([]string{"server", internal}, rest...), ".")
}

func expectedConfigYAMLKind(path string) yaml.Kind {
	kind := reflect.TypeOf(configAlias{})
	for _, part := range configPathParts.FindAllStringSubmatch(path, -1) {
		for kind.Kind() == reflect.Pointer {
			kind = kind.Elem()
		}
		if part[1] == "" {
			if kind.Kind() != reflect.Slice && kind.Kind() != reflect.Array {
				return 0
			}
			kind = kind.Elem()
			continue
		}
		switch kind.Kind() {
		case reflect.Struct:
			if implementsConfigYAMLDecoder(kind) {
				return 0
			}
			found := false
			for index := 0; index < kind.NumField(); index++ {
				field := kind.Field(index)
				name := strings.Split(field.Tag.Get("yaml"), ",")[0]
				if name == "" {
					name = strings.ToLower(field.Name)
				}
				if name == part[1] {
					kind, found = field.Type, true
					break
				}
			}
			if !found {
				return 0
			}
		case reflect.Map:
			kind = kind.Elem()
		default:
			return 0
		}
	}
	for kind.Kind() == reflect.Pointer {
		kind = kind.Elem()
	}
	switch kind.Kind() {
	case reflect.Struct, reflect.Map:
		return yaml.MappingNode
	case reflect.Slice, reflect.Array:
		return yaml.SequenceNode
	case reflect.String, reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		return yaml.ScalarNode
	default:
		return 0
	}
}

func enforceExistingPrivateMode(path string, mode os.FileMode) error {
	_, err := os.Stat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("config: inspect private path %s: %w", path, err)
	}
	if err := enforcePrivateMode(path, mode); err != nil {
		return fmt.Errorf("config: secure private path %s: %w", path, err)
	}
	return nil
}

func enforcePrivateMode(path string, mode os.FileMode) error {
	if info, err := os.Stat(path); err == nil && info.Mode().Perm() == mode {
		return nil
	}
	if err := os.Chmod(path, mode); err == nil {
		return nil
	} else {
		info, statErr := os.Stat(path)
		if statErr == nil && info.Mode().Perm()&0o077 == 0 {
			if _, warned := privateModeWarnings.LoadOrStore(path, struct{}{}); !warned {
				log.Printf("WARN config: private path permissions could not be corrected; using already private path %s", path)
			}
			return nil
		}
		if statErr != nil {
			return fmt.Errorf("mode %04o cannot be secured: %w", mode, err)
		}
		return fmt.Errorf("mode %04o cannot be secured; current mode is %04o: %w", mode, info.Mode().Perm(), err)
	}
}

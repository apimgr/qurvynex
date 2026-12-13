package config

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

func saveChangedConfig(path string, cfg *Config) error {
	var before, after yaml.Node
	if err := yaml.Unmarshal(cfg.saveSnapshot, &before); err != nil {
		return fmt.Errorf("config: read saved settings snapshot: %w", err)
	}
	currentBytes, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("config: encode changed settings: %w", err)
	}
	if err := yaml.Unmarshal(currentBytes, &after); err != nil {
		return fmt.Errorf("config: decode changed settings: %w", err)
	}
	var changes []configChange
	collectConfigChanges(before.Content[0], after.Content[0], nil, &changes)
	if cfg.databaseURLSeeded {
		appendConfigChange(&changes, after.Content[0], "server.database.url")
	}
	if cfg.cacheURLSeeded {
		appendConfigChange(&changes, after.Content[0], "server.cache.url")
	}
	if cfg.databaseDriverSeeded {
		appendConfigChange(&changes, after.Content[0], "server.database.driver")
	}
	if len(changes) == 0 {
		return nil
	}
	files := make(map[string][]configChange)
	secretChanged := false
	for _, change := range changes {
		if cfg.saveSkipPaths[strings.Join(change.path, ".")] {
			continue
		}
		keyPath := strings.Join(change.path, ".")
		connectionURLSecret := (keyPath == "server.database.url" && connectionHasCredentials(stringValue(change.value))) ||
			(keyPath == "server.cache.url" && connectionHasCredentials(stringValue(change.value)))
		if isSecretPath(change.path) || connectionURLSecret {
			secretChanged = true
			continue
		}
		destination := path
		if location, ok := cfg.saveLocations[strings.Join(change.path, ".")]; ok && location.File != "" {
			destination = location.File
		}
		files[destination] = append(files[destination], change)
	}
	fileNames := make([]string, 0, len(files))
	for name := range files {
		fileNames = append(fileNames, name)
	}
	sort.Strings(fileNames)
	for _, name := range fileNames {
		if err := patchConfigSource(name, files[name]); err != nil {
			return err
		}
		for _, change := range files[name] {
			cfg.saveLocations[strings.Join(change.path, ".")] = SettingLocation{File: name}
		}
	}
	if secretChanged || hasPersistedWebhookCredentials(path) {
		if err := SaveSecrets(path, cfg); err != nil {
			return err
		}
	}
	cfg.saveSnapshot = currentBytes
	return nil
}

func stringValue(value *yaml.Node) string {
	if value == nil || value.Kind != yaml.ScalarNode {
		return ""
	}
	return value.Value
}

func appendConfigChange(changes *[]configChange, root *yaml.Node, dottedPath string) {
	for _, existing := range *changes {
		if strings.Join(existing.path, ".") == dottedPath {
			return
		}
	}
	if value := yamlPathValue(root, dottedPath); value != nil {
		*changes = append(*changes, configChange{path: strings.Split(dottedPath, "."), value: cloneYAMLNode(value)})
	}
}

type configChange struct {
	path   []string
	value  *yaml.Node
	remove bool
}

func collectConfigChanges(old, current *yaml.Node, path []string, changes *[]configChange) {
	if yamlNodesEqual(old, current) {
		return
	}
	if old != nil && current != nil && old.Kind == yaml.MappingNode && current.Kind == yaml.MappingNode {
		keys := make(map[string]bool)
		for i := 0; i+1 < len(old.Content); i += 2 {
			keys[old.Content[i].Value] = true
		}
		for i := 0; i+1 < len(current.Content); i += 2 {
			keys[current.Content[i].Value] = true
		}
		ordered := make([]string, 0, len(keys))
		for key := range keys {
			ordered = append(ordered, key)
		}
		sort.Strings(ordered)
		for _, key := range ordered {
			collectConfigChanges(yamlMapEntry(old, key), yamlMapEntry(current, key), append(append([]string(nil), path...), key), changes)
		}
		return
	}
	if len(path) == 0 {
		return
	}
	change := configChange{path: append([]string(nil), path...), value: current, remove: current == nil}
	*changes = append(*changes, change)
}

func yamlNodesEqual(left, right *yaml.Node) bool {
	if left == nil || right == nil {
		return left == right
	}
	if left.Kind != right.Kind || left.Tag != right.Tag || left.Value != right.Value || len(left.Content) != len(right.Content) {
		return false
	}
	for index := range left.Content {
		if !yamlNodesEqual(left.Content[index], right.Content[index]) {
			return false
		}
	}
	return true
}

func patchConfigSource(path string, changes []configChange) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		data = []byte("{}\n")
	} else if err != nil {
		return fmt.Errorf("config: read setting source %s: %w", path, err)
	}
	if info, statErr := os.Stat(path); statErr == nil && info.Mode().Perm()&0o222 == 0 {
		return fmt.Errorf("config: cannot update setting source %s: file is read-only", path)
	}
	doc, err := parseConfigDocument(data)
	if err != nil {
		return fmt.Errorf("config: parse setting source %s: %w", path, err)
	}
	moveCanonicalSectionsToServer(doc.Content[0])
	for _, change := range changes {
		if change.remove {
			removeYAMLPath(doc.Content[0], strings.Join(change.path, "."))
		} else {
			insertYAMLPath(doc.Content[0], change.path, cloneYAMLNode(change.value))
		}
	}
	migrateLegacySectionsToCanonical(doc.Content[0])
	updated, err := encodeYAML(doc)
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		updated = append([]byte(serverConfigHeader), updated...)
	}
	if err := writeAtomic(path, updated, 0o600); err != nil {
		return fmt.Errorf("config: update setting source %s: %w", filepath.Clean(path), err)
	}
	return nil
}

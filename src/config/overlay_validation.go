package config

import (
	"log"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var configPathParts = regexp.MustCompile(`([A-Za-z0-9_-]+)|\[([0-9]+)\]`)
var quotedEntryPattern = regexp.MustCompile(`entry "([^"]*)"`)
var indexedEntryPattern = regexp.MustCompile(`entry ([0-9]+)`)

func validateConfigLayer(lower, overlay []byte, file string) ([]byte, map[string]SettingLocation) {
	overlay = removeNullConfigValues(overlay)
	overlay = removeInvalidOutputEmoji(overlay, file)
	locations := settingLocations(overlay, file)
	for range 128 {
		candidate, err := mergeYAML(lower, overlay)
		if err != nil {
			return overlay, settingLocations(overlay, file)
		}
		if path, line := invalidTypedLayerPath(overlay, file); path != "" {
			var deleted bool
			overlay, deleted = deleteConfigPath(overlay, path)
			if !deleted {
				return overlay, settingLocations(overlay, file)
			}
			logLayerFallback(file, line, path)
			continue
		}
		var cfg = Default("")
		if err := yaml.Unmarshal(candidate, cfg); err != nil {
			return overlay, settingLocations(overlay, file)
		}
		before, _ := yaml.Marshal(cfg)
		warnings := Validate(cfg)
		after, _ := yaml.Marshal(cfg)
		beforeDoc, _ := parseConfigDocument(before)
		afterDoc, _ := parseConfigDocument(after)
		overlayDoc, _ := parseConfigDocument(overlay)
		changed := false
		seen := make(map[string]bool)
		for _, warning := range warnings {
			path := warningSettingPattern.FindString(warning)
			if path == "" || seen[path] {
				continue
			}
			seen[path] = true
			location, owned := locations[path]
			if !owned || configPathNode(overlayDoc, path) == nil || !nodesDiffer(configPathNode(beforeDoc, path), configPathNode(afterDoc, path)) {
				continue
			}
			removePath := path
			var removed bool
			overlay, removed = removeInvalidCollectionEntry(overlay, path, warning)
			if !removed {
				if strings.Contains(warning, "using defaults") {
					if index := strings.IndexByte(removePath, '['); index >= 0 {
						removePath = removePath[:index]
					}
				}
				overlay, removed = deleteConfigPath(overlay, removePath)
				if !removed {
					continue
				}
			}
			logLayerFallback(file, location.Line, removePath)
			changed = true
		}
		if !changed {
			return overlay, settingLocations(overlay, file)
		}
	}
	return overlay, settingLocations(overlay, file)
}

func removeNullConfigValues(overlay []byte) []byte {
	document, err := parseConfigDocument(overlay)
	if err != nil || len(document.Content) == 0 {
		return overlay
	}
	if !removeNullMappingValues(document.Content[0]) {
		return overlay
	}
	updated, err := yaml.Marshal(document)
	if err != nil {
		return overlay
	}
	return updated
}

func removeNullMappingValues(node *yaml.Node) bool {
	if node == nil {
		return false
	}
	changed := false
	switch node.Kind {
	case yaml.MappingNode:
		for index := 0; index+1 < len(node.Content); {
			value := node.Content[index+1]
			if value.Tag == "!!null" {
				node.Content = append(node.Content[:index], node.Content[index+2:]...)
				changed = true
				continue
			}
			if removeNullMappingValues(value) {
				changed = true
			}
			index += 2
		}
	case yaml.SequenceNode:
		for _, child := range node.Content {
			if removeNullMappingValues(child) {
				changed = true
			}
		}
	}
	return changed
}

func removeInvalidOutputEmoji(overlay []byte, file string) []byte {
	document, err := parseConfigDocument(overlay)
	if err != nil || len(document.Content) == 0 {
		return overlay
	}
	root := document.Content[0]
	output := yamlMapEntry(root, "output")
	emoji := yamlMapEntry(output, "emoji")
	if emoji == nil {
		return overlay
	}
	line := emoji.Line
	if emoji.Tag != "!!null" && emoji.Kind == yaml.ScalarNode {
		if _, parseErr := ParseBool(emoji.Value, false); parseErr == nil {
			return overlay
		}
		logLayerFallback(file, line, "output.emoji")
	} else if emoji.Tag != "!!null" {
		logLayerFallback(file, line, "output.emoji")
	}
	removeYAMLPath(root, "output.emoji")
	updated, err := yaml.Marshal(document)
	if err != nil {
		return overlay
	}
	return updated
}

func invalidTypedLayerPath(overlay []byte, file string) (string, int) {
	var cfg = Default("")
	err := yaml.Unmarshal(overlay, cfg)
	if err == nil {
		return "", 0
	}
	typeErr, ok := err.(*yaml.TypeError)
	if !ok || len(typeErr.Errors) == 0 {
		return "", 0
	}
	locations := settingLocations(overlay, file)
	for _, message := range typeErr.Errors {
		line := configDecodeErrorLine(message)
		path := deepestSettingAtLine(locations, line)
		if path != "" {
			return path, line
		}
	}
	return "", 0
}

func deepestSettingAtLine(locations map[string]SettingLocation, line int) string {
	deepest := ""
	for path, location := range locations {
		if location.Line == line && len(path) > len(deepest) {
			deepest = path
		}
	}
	return deepest
}

func configPathNode(document *yaml.Node, path string) *yaml.Node {
	if document == nil || len(document.Content) == 0 {
		return nil
	}
	current := document.Content[0]
	for _, match := range configPathParts.FindAllStringSubmatch(path, -1) {
		if match[1] != "" {
			current = yamlMapEntry(current, match[1])
		} else {
			index, err := strconv.Atoi(match[2])
			if err != nil || current.Kind != yaml.SequenceNode || index < 0 || index >= len(current.Content) {
				return nil
			}
			current = current.Content[index]
		}
		if current == nil {
			return nil
		}
	}
	return current
}

func deleteConfigPath(data []byte, path string) ([]byte, bool) {
	document, err := parseConfigDocument(data)
	if err != nil || len(document.Content) == 0 {
		return data, false
	}
	current := document.Content[0]
	matches := configPathParts.FindAllStringSubmatchIndex(path, -1)
	if len(matches) == 0 {
		return data, false
	}
	for index, match := range matches {
		part := path[match[0]:match[1]]
		if strings.HasPrefix(part, "[") {
			item, err := strconv.Atoi(strings.Trim(part, "[]"))
			if err != nil || current.Kind != yaml.SequenceNode || item < 0 || item >= len(current.Content) {
				return data, false
			}
			if index == len(matches)-1 {
				current.Content = append(current.Content[:item], current.Content[item+1:]...)
			} else {
				current = current.Content[item]
			}
			continue
		}
		if current.Kind != yaml.MappingNode {
			return data, false
		}
		found := -1
		for position := 0; position+1 < len(current.Content); position += 2 {
			if current.Content[position].Value == part {
				found = position
				break
			}
		}
		if found < 0 {
			return data, false
		}
		if index == len(matches)-1 {
			current.Content = append(current.Content[:found], current.Content[found+2:]...)
		} else {
			current = current.Content[found+1]
		}
	}
	encoded, err := encodeYAML(document)
	if err != nil {
		return data, false
	}
	return encoded, true
}

func removeInvalidCollectionEntry(data []byte, path, warning string) ([]byte, bool) {
	if !strings.Contains(warning, "entry ignored") {
		return data, false
	}
	document, err := parseConfigDocument(data)
	if err != nil || len(document.Content) == 0 {
		return data, false
	}
	sequence := configPathNode(document, path)
	if sequence == nil || sequence.Kind != yaml.SequenceNode {
		return data, false
	}
	entry := quotedEntryPattern.FindStringSubmatch(warning)
	if len(entry) == 2 {
		for index, item := range sequence.Content {
			value := item
			if item.Kind == yaml.MappingNode {
				for _, key := range []string{"cidr", "id"} {
					if candidate := yamlMapEntry(item, key); candidate != nil && candidate.Value == entry[1] {
						value = candidate
						break
					}
				}
			}
			if value != nil && value.Value == entry[1] {
				return deleteSequenceItem(data, document, sequence, index)
			}
		}
	}
	entry = indexedEntryPattern.FindStringSubmatch(warning)
	if len(entry) == 2 {
		index, parseErr := strconv.Atoi(entry[1])
		if parseErr == nil && index >= 0 && index < len(sequence.Content) {
			return deleteSequenceItem(data, document, sequence, index)
		}
	}
	return data, false
}

func deleteSequenceItem(data []byte, document *yaml.Node, sequence *yaml.Node, index int) ([]byte, bool) {
	sequence.Content = append(sequence.Content[:index], sequence.Content[index+1:]...)
	encoded, err := encodeYAML(document)
	if err != nil {
		return data, false
	}
	return encoded, true
}

func nodesDiffer(left, right *yaml.Node) bool {
	if left == nil || right == nil {
		return left != right
	}
	if left.Kind != right.Kind || left.Tag != right.Tag || left.Value != right.Value || len(left.Content) != len(right.Content) {
		return true
	}
	for index := range left.Content {
		if nodesDiffer(left.Content[index], right.Content[index]) {
			return true
		}
	}
	return false
}

func logLayerFallback(file string, line int, path string) {
	log.Printf("WARN: config: invalid value in %s line %d key %s; next lower layer applies", file, line, path)
}

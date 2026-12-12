package config

import (
	"regexp"
	"strconv"

	"gopkg.in/yaml.v3"
)

// SettingLocation identifies the winning source of a merged configuration key.
type SettingLocation struct {
	File string
	Line int
}

var warningSettingPattern = regexp.MustCompile(`\b(server|web|data|cli|output)(?:\.[A-Za-z0-9_-]+|\[[0-9]+\])+`)

// WarningLocation returns the source location for a configuration warning.
func WarningLocation(cfg *Config, warning string) (SettingLocation, bool) {
	if cfg == nil {
		return SettingLocation{}, false
	}
	match := warningSettingPattern.FindString(warning)
	location, ok := cfg.warningLocations[match]
	return location, ok
}

func settingLocations(data []byte, file string) map[string]SettingLocation {
	locations := make(map[string]SettingLocation)
	document, err := parseConfigDocument(data)
	if err != nil || len(document.Content) == 0 {
		return locations
	}
	collectSettingLocations(document.Content[0], "", file, locations)
	return locations
}

func collectSettingLocations(node *yaml.Node, prefix, file string, locations map[string]SettingLocation) {
	if node == nil {
		return
	}
	switch node.Kind {
	case yaml.MappingNode:
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			if key.Kind != yaml.ScalarNode {
				continue
			}
			path := key.Value
			if prefix != "" {
				path = prefix + "." + path
			}
			locations[path] = SettingLocation{File: file, Line: value.Line}
			collectSettingLocations(value, path, file, locations)
		}
	case yaml.SequenceNode:
		for index, item := range node.Content {
			collectSettingLocations(item, prefix+"["+strconv.Itoa(index)+"]", file, locations)
		}
	}
}

func mergeSettingLocations(target, source map[string]SettingLocation) {
	for key, location := range source {
		target[key] = location
	}
}

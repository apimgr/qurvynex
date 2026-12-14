package config

import (
	"sort"

	"gopkg.in/yaml.v3"
)

// ChangedConfigKeys returns canonical config paths whose effective values
// differ. Values are compared internally and never returned.
func ChangedConfigKeys(previous, next *Config) []string {
	before := flattenEffectiveConfig(previous)
	after := flattenEffectiveConfig(next)
	keys := make([]string, 0)
	for key, value := range before {
		if nextValue, exists := after[key]; !exists || nextValue != value {
			keys = append(keys, key)
		}
	}
	for key, value := range after {
		if previousValue, exists := before[key]; !exists || previousValue != value {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

func flattenEffectiveConfig(cfg *Config) map[string]string {
	if cfg == nil {
		return map[string]string{}
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return map[string]string{}
	}
	document, err := parseConfigDocument(data)
	if err != nil || len(document.Content) == 0 {
		return map[string]string{}
	}
	moveServerSectionsToCanonical(document.Content[0])
	values := make(map[string]string)
	flattenConfigNode(document.Content[0], "", values)
	return values
}

func flattenConfigNode(node *yaml.Node, path string, values map[string]string) {
	if node == nil {
		return
	}
	if node.Kind != yaml.MappingNode {
		encoded, err := yaml.Marshal(node)
		if err == nil {
			values[path] = string(encoded)
		}
		return
	}
	if len(node.Content) == 0 {
		encoded, err := yaml.Marshal(node)
		if err == nil {
			values[path] = string(encoded)
		}
		return
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key := node.Content[index].Value
		childPath := key
		if path != "" {
			childPath = path + "." + key
		}
		flattenConfigNode(node.Content[index+1], childPath, values)
	}
}

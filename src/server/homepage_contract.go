package server

import (
	"fmt"
	"net/url"
	"strings"
)

func validHomepageID(value string) bool {
	if value == "" || value[0] == '-' || value[len(value)-1] == '-' {
		return false
	}
	previousHyphen := false
	for _, char := range value {
		if char == '-' {
			if previousHyphen {
				return false
			}
			previousHyphen = true
			continue
		}
		if char < 'a' || char > 'z' {
			if char < '0' || char > '9' {
				return false
			}
		}
		previousHyphen = false
	}
	return true
}

func validHomepageURL(value string) bool {
	if value == "" || strings.ContainsAny(value, "\\\r\n\t\x00") {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.User != nil || parsed.Opaque != "" {
		return false
	}
	if strings.HasPrefix(value, "/") {
		return !strings.HasPrefix(value, "//") && !parsed.IsAbs() && parsed.Host == ""
	}
	return parsed.Scheme == "https" && parsed.Host != ""
}

func validateHomepageResponse(response homepageResponse) error {
	if len(response.Actions) > 2 {
		return fmt.Errorf("homepage has more than two actions")
	}
	seen := make(map[string]struct{}, len(response.Actions))
	for index, action := range response.Actions {
		if !validHomepageID(action.ID) {
			return fmt.Errorf("homepage action has invalid id %q", action.ID)
		}
		if _, exists := seen[action.ID]; exists {
			return fmt.Errorf("homepage action id %q is duplicated", action.ID)
		}
		seen[action.ID] = struct{}{}
		if strings.TrimSpace(action.Label) == "" || !validHomepageURL(action.URL) {
			return fmt.Errorf("homepage action %q has invalid label or URL", action.ID)
		}
		if action.Primary && index != 0 {
			return fmt.Errorf("only the first homepage action may be primary")
		}
	}
	sectionIDs := make(map[string]struct{}, len(response.Sections))
	for _, section := range response.Sections {
		if !validHomepageID(section.ID) {
			return fmt.Errorf("homepage section has invalid id %q", section.ID)
		}
		if _, exists := sectionIDs[section.ID]; exists {
			return fmt.Errorf("homepage section id %q is duplicated", section.ID)
		}
		sectionIDs[section.ID] = struct{}{}
		if section.Component != "" {
			if section.Component != "Short link creation" || section.Items != nil || section.Title != "" || section.Description != "" {
				return fmt.Errorf("homepage section %q has an invalid functional component", section.ID)
			}
			continue
		}
		if strings.TrimSpace(section.Title) == "" {
			return fmt.Errorf("homepage section %q has no title", section.ID)
		}
		if section.Items == nil {
			return fmt.Errorf("homepage section %q must declare items or a component", section.ID)
		}
		itemIDs := make(map[string]struct{}, len(*section.Items))
		for _, item := range *section.Items {
			if !validHomepageID(item.ID) {
				return fmt.Errorf("homepage section %q has invalid item id %q", section.ID, item.ID)
			}
			if _, exists := itemIDs[item.ID]; exists {
				return fmt.Errorf("homepage section %q repeats item id %q", section.ID, item.ID)
			}
			itemIDs[item.ID] = struct{}{}
			if strings.TrimSpace(item.Label) == "" || !validHomepageURL(item.URL) {
				return fmt.Errorf("homepage item %q in section %q has invalid label or URL", item.ID, section.ID)
			}
		}
	}
	return nil
}

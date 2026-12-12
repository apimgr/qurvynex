package server

import "testing"

func TestValidateHomepageResponse(t *testing.T) {
	items := []homepageItem{{ID: "create", Label: "Create", Description: "Create a link", URL: "https://example.com"}}
	valid := homepageResponse{
		Title:       "Example",
		Description: "Welcome",
		Actions:     []homepageAction{{ID: "docs", Label: "Documentation", URL: "/server/help", Primary: true}},
		Sections: []homepageSection{
			{ID: "links", Title: "Links", Items: &items},
			{ID: "create-link", Component: "Short link creation"},
		},
	}
	if err := validateHomepageResponse(valid); err != nil {
		t.Fatalf("valid homepage rejected: %v", err)
	}

	tests := []struct {
		name string
		edit func(*homepageResponse)
	}{
		{name: "invalid section id", edit: func(value *homepageResponse) { value.Sections[0].ID = "Bad_ID" }},
		{name: "duplicate section id", edit: func(value *homepageResponse) { value.Sections[1].ID = value.Sections[0].ID }},
		{name: "invalid item id", edit: func(value *homepageResponse) { (*value.Sections[0].Items)[0].ID = "bad--id" }},
		{name: "invalid item URL", edit: func(value *homepageResponse) { (*value.Sections[0].Items)[0].URL = "//example.com/path" }},
		{name: "component with items", edit: func(value *homepageResponse) { value.Sections[1].Items = &[]homepageItem{} }},
		{name: "nonprimary second action", edit: func(value *homepageResponse) {
			value.Actions = append(value.Actions, homepageAction{ID: "more", Label: "More", URL: "/more", Primary: true})
		}},
		{name: "too many actions", edit: func(value *homepageResponse) {
			value.Actions = append(value.Actions, homepageAction{ID: "three", Label: "Three", URL: "/three"}, homepageAction{ID: "four", Label: "Four", URL: "/four"})
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value := valid
			value.Actions = append([]homepageAction(nil), valid.Actions...)
			value.Sections = append([]homepageSection(nil), valid.Sections...)
			items := append([]homepageItem(nil), (*valid.Sections[0].Items)...)
			value.Sections[0].Items = &items
			test.edit(&value)
			if err := validateHomepageResponse(value); err == nil {
				t.Fatal("invalid homepage accepted")
			}
		})
	}
}

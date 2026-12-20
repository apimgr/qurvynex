package httputil

import "testing"

func TestAcceptsExplicit(t *testing.T) {
	tests := []struct {
		name      string
		accept    string
		mediaType string
		want      bool
	}{
		{name: "exact match", accept: "application/json", mediaType: "application/json", want: true},
		{name: "case insensitive", accept: "APPLICATION/JSON", mediaType: "application/json", want: true},
		{name: "other parameters ignored", accept: "application/json; charset=utf-8; profile=qurvynex", mediaType: "application/json", want: true},
		{name: "positive quality", accept: "text/plain;q=0.25", mediaType: "text/plain", want: true},
		{name: "zero quality", accept: "application/json;q=0", mediaType: "application/json"},
		{name: "invalid quality", accept: "application/json;q=bogus", mediaType: "application/json"},
		{name: "quality above one", accept: "application/json;q=1.1", mediaType: "application/json"},
		{name: "jsonp does not match json", accept: "application/jsonp", mediaType: "application/json"},
		{name: "json sequence does not match json", accept: "application/json-seq", mediaType: "application/json"},
		{name: "wildcard is not explicit", accept: "*/*", mediaType: "application/json"},
		{name: "type wildcard is not explicit", accept: "text/*", mediaType: "text/plain"},
		{name: "unrelated media type", accept: "text/html", mediaType: "application/json"},
		{name: "later range matches", accept: "application/json;q=0, text/plain, application/json;profile=full", mediaType: "application/json", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := AcceptsExplicit(tt.accept, tt.mediaType); got != tt.want {
				t.Fatalf("AcceptsExplicit(%q, %q) = %v, want %v", tt.accept, tt.mediaType, got, tt.want)
			}
		})
	}
}

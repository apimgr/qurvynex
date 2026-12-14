package sanitize

import (
	"strings"
	"testing"
)

func TestRenderMarkdownSanitizesAndRendersCommonContent(t *testing.T) {
	input := "# Heading\n\n## Subheading\n\n| Name | Count |\n| --- | ---: |\n| links | 2 |\n\n[external](https://outside.example/path) [internal](/help)\n\n```go\nfmt.Println(\"<script>\")\n```\n\n<script>alert(1)</script>"
	got := string(RenderMarkdown(input, "shortner.example"))
	for _, want := range []string{"<h3>Heading</h3>", "<h4>Subheading</h4>", "<table>", "<th>Name</th>", `rel="noopener noreferrer nofollow ugc"`, `href="/help"`, "<pre><code", "&lt;script&gt;"} {
		if !strings.Contains(got, want) {
			t.Errorf("rendered Markdown %q does not contain %q", got, want)
		}
	}
	if strings.Contains(got, "<script>") || strings.Contains(got, "javascript:") {
		t.Errorf("rendered Markdown contains active content: %q", got)
	}
}

func TestRenderMarkdownRelevelsFromShallowestHeading(t *testing.T) {
	got := string(RenderMarkdown("## Overview\n\n#### Detail\n\n###### Deep detail", ""))
	for _, want := range []string{"<h3>Overview</h3>", "<h4>Detail</h4>", "<h5>Deep detail</h5>"} {
		if !strings.Contains(got, want) {
			t.Errorf("rendered Markdown %q does not contain %q", got, want)
		}
	}
}

func TestRenderMarkdownCapsSkippedHeadingRanks(t *testing.T) {
	got := string(RenderMarkdown("# Main\n\n### Third level\n\n#### Fourth level\n\n## Second level", ""))
	for _, want := range []string{"<h3>Main</h3>", "<h4>Third level</h4>", "<h5>Fourth level</h5>", "<h4>Second level</h4>"} {
		if !strings.Contains(got, want) {
			t.Errorf("rendered Markdown %q does not contain %q", got, want)
		}
	}
}

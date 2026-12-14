package sanitize

import (
	"bytes"
	"html/template"
	"net/url"
	"strconv"
	"strings"

	"github.com/microcosm-cc/bluemonday"
	"github.com/yuin/goldmark/v2/extension"
	"github.com/yuin/goldmark/v2/parser"
	markdownhtml "github.com/yuin/goldmark/v2/renderer/html"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

var markdownParser = parser.New(parser.WithExtensions(extension.NewGFMParser()))
var markdownRenderer = markdownhtml.New(markdownhtml.WithExtensions(extension.NewGFMHTMLRenderer()))

func markdownPolicy() *bluemonday.Policy {
	policy := bluemonday.NewPolicy()
	policy.AllowElements("p", "br", "hr", "blockquote", "ul", "ol", "li", "h1", "h2", "h3", "h4", "h5", "h6", "em", "strong", "del", "a", "pre", "code", "table", "thead", "tbody", "tr", "th", "td")
	policy.AllowAttrs("href", "title", "rel").OnElements("a")
	policy.AllowAttrs("class").OnElements("code")
	policy.AllowAttrs("align").OnElements("th", "td")
	policy.AllowURLSchemes("http", "https", "mailto", "tel")
	policy.AllowRelativeURLs(true)
	policy.RequireParseableURLs(true)
	return policy
}

// RenderMarkdown converts operator-configured Markdown to a small, sanitized
// HTML subset suitable for html/template. Raw HTML is not enabled in the
// parser; the final output also passes through an explicit allow-list policy.
func RenderMarkdown(source, requestHost string) template.HTML {
	if strings.TrimSpace(source) == "" {
		return ""
	}
	input := []byte(source)
	var rendered bytes.Buffer
	doc := markdownParser.Parse(input)
	if err := markdownRenderer.Render(&rendered, input, doc); err != nil {
		return template.HTML(template.HTMLEscapeString(source))
	}
	safe := markdownPolicy().Sanitize(rendered.String())
	return template.HTML(relevelHeadings(safe, requestHost))
}

func relevelHeadings(content, requestHost string) string {
	fragments, err := html.ParseFragment(strings.NewReader(content), &html.Node{Type: html.ElementNode, DataAtom: atom.Div, Data: "div"})
	if err != nil {
		return content
	}
	shallowest := 7
	for _, fragment := range fragments {
		findShallowestHeading(fragment, &shallowest)
	}
	lastHeadingLevel := 0
	for _, fragment := range fragments {
		relevelPageHeadings(fragment, shallowest, &lastHeadingLevel)
		addExternalLinkRel(fragment, requestHost)
	}
	var output bytes.Buffer
	for _, fragment := range fragments {
		if err := html.Render(&output, fragment); err != nil {
			return content
		}
	}
	return output.String()
}

func findShallowestHeading(root *html.Node, shallowest *int) {
	if level := headingLevel(root); level > 0 && level < *shallowest {
		*shallowest = level
	}
	for child := root.FirstChild; child != nil; child = child.NextSibling {
		findShallowestHeading(child, shallowest)
	}
}

func relevelPageHeadings(root *html.Node, shallowest int, lastLevel *int) {
	if level := headingLevel(root); level > 0 && shallowest <= 6 {
		releveled := level - shallowest + 3
		if *lastLevel > 0 && releveled > *lastLevel+1 {
			releveled = *lastLevel + 1
		}
		if releveled > 6 {
			releveled = 6
		}
		*lastLevel = releveled
		root.Data = "h" + strconv.Itoa(releveled)
		root.DataAtom = atom.Lookup([]byte(root.Data))
	}
	for child := root.FirstChild; child != nil; child = child.NextSibling {
		relevelPageHeadings(child, shallowest, lastLevel)
	}
}

func headingLevel(node *html.Node) int {
	if node.Type != html.ElementNode || len(node.Data) != 2 || node.Data[0] != 'h' || node.Data[1] < '1' || node.Data[1] > '6' {
		return 0
	}
	return int(node.Data[1] - '0')
}

func addExternalLinkRel(node *html.Node, requestHost string) {
	if node.Type == html.ElementNode && node.Data == "a" {
		for _, attr := range node.Attr {
			if attr.Key != "href" {
				continue
			}
			parsed, err := url.Parse(attr.Val)
			if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || (requestHost != "" && strings.EqualFold(parsed.Host, requestHost)) {
				break
			}
			node.Attr = append(node.Attr, html.Attribute{Key: "rel", Val: "noopener noreferrer nofollow ugc"})
			break
		}
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		addExternalLinkRel(child, requestHost)
	}
}

//go:build e2e

package e2e

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/chromedp"
)

//go:embed vendor/axe.min.js
var axeCore []byte

const axeCoreSHA256 = "29348999450cdf2849a8e70b7912fc2da85a849da39c0d0d5394f51d4a9ed95c"

func TestTier3LayoutAccessibilityContract(t *testing.T) {
	digest := sha256.Sum256(axeCore)
	if got := hex.EncodeToString(digest[:]); got != axeCoreSHA256 {
		t.Fatalf("vendored axe-core digest = %s, want pinned %s", got, axeCoreSHA256)
	}
	ctx, browserErrs := browserContext(t)
	paths := []string{
		"/", "/list", "/server/about", "/server/privacy", "/server/help", "/server/help/mcp",
		"/server/terms", "/server/contact", "/server/contact?type=privacy", "/server/ccpa", "/server/security",
		"/server/security/policy", "/server/security/thanks", "/server/dpo", "/server/healthz",
		"/server/preferences", "/server/preferences/tokens", "/server/preferences/sync",
		"/server/docs/swagger", "/server/docs/graphql",
	}
	viewports := []struct{ width, height int }{
		{320, 640}, {375, 812}, {390, 844}, {639, 900}, {640, 900}, {767, 900}, {768, 1024},
		{820, 1180}, {1023, 900}, {1024, 768}, {1279, 900}, {1280, 800}, {1440, 900}, {1920, 1080},
	}
	for _, path := range paths {
		t.Run(strings.ReplaceAll(path, "/", "_"), func(t *testing.T) {
			var axeReady bool
			err := chromedp.Run(ctx,
				chromedp.Navigate(browserBaseURL+path),
				chromedp.WaitReady("body", chromedp.ByQuery),
				chromedp.Evaluate(string(axeCore), nil),
				chromedp.Evaluate(`typeof axe !== "undefined"`, &axeReady),
				chromedp.Evaluate(`(() => { const style = document.createElement("style"); style.textContent = "html, body { overflow-x: visible !important; }"; document.head.appendChild(style); })()`, nil),
			)
			if err != nil || !axeReady {
				t.Fatalf("loading %s and injecting pinned axe-core: %v (ready=%v)", path, err, axeReady)
			}
			for _, theme := range []string{"theme-dark", "theme-light"} {
				if err := chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.classList.remove("theme-dark", "theme-light", "theme-auto"); document.documentElement.classList.add("`+theme+`")`, nil)); err != nil {
					t.Fatalf("setting %s on %s: %v", theme, path, err)
				}
				for _, viewport := range viewports {
					var report struct {
						Width            int      `json:"width"`
						Viewport         int      `json:"viewport"`
						OutOfBounds      []string `json:"outOfBounds"`
						SmallControls    []string `json:"smallControls"`
						Unlabeled        []string `json:"unlabeled"`
						EmptySelects     []string `json:"emptySelects"`
						RawText          []string `json:"rawText"`
						Overlaps         []string `json:"overlaps"`
						ZeroGapCards     []string `json:"zeroGapCards"`
						RepeatedHeadings []string `json:"repeatedHeadings"`
						CustomParts      []string `json:"customParts"`
						LayoutShift      float64  `json:"layoutShift"`
					}
					err := chromedp.Run(ctx,
						emulation.SetDeviceMetricsOverride(int64(viewport.width), int64(viewport.height), 1, false),
						chromedp.Evaluate(`(() => {
							const visible = element => {
								if (element.closest("[hidden], [aria-hidden='true'], .contact-honeypot, .nav-checkbox")) return false;
								const closedDetails = element.closest("details:not([open])");
								if (closedDetails && !element.matches("summary")) return false;
								for (let current = element; current && current !== document.body; current = current.parentElement) {
									const css = getComputedStyle(current);
									if (css.display === "none" || css.visibility === "hidden") return false;
								}
								return true;
							};
							const scrollWidth = document.documentElement.scrollWidth;
							const viewport = innerWidth;
							const outOfBounds = [...document.body.querySelectorAll("*")].filter(element => {
								const rect = element.getBoundingClientRect();
								const container = element.closest(".code-block, .table-wrapper");
								return visible(element) && !element.closest(".skip-link") && !(container && container !== element) &&
									(rect.left < -1 || rect.right > viewport + 1);
							}).slice(0, 8).map(element => element.tagName + "." + element.className);
							const controls = [...document.querySelectorAll("a[href], button, input:not([type=hidden]), select, textarea, summary, [role=button], [role=switch], [role=radio], [role=tab]")].filter(element => visible(element) && !element.closest(".skip-link"));
							const smallControls = viewport < 768 ? controls.filter(element => {
								const rect = element.getBoundingClientRect(); return rect.width < 44 || rect.height < 44;
							}).slice(0, 8).map(element => element.tagName + "." + element.className) : [];
							const unlabeled = [...document.querySelectorAll("input:not([type=hidden]), select, textarea")].filter(element => visible(element) &&
								!element.labels?.length && !element.getAttribute("aria-label") && !element.getAttribute("aria-labelledby")).map(element => element.outerHTML.slice(0, 100));
							const emptySelects = [...document.querySelectorAll("select")].filter(element => visible(element) && element.options.length === 0).map(element => element.outerHTML.slice(0, 100));
							const rawText = [...document.body.querySelectorAll("*")].filter(element => visible(element) && element.children.length === 0 && !element.closest("pre, code, textarea, script, style, .swagger-ui, .graphql-docs"))
								.map(element => (element.textContent || "").trim()).filter(text => /^([a-z_][a-z0-9_]*\\.)+[a-z_][a-z0-9_]*$/.test(text) || /undefined|null|NaN|\\[object Object\\]|TODO|\\{\\{|\\}\\}/.test(text)).slice(0, 8).map(text => text.slice(0, 80));
							const candidates = [...document.body.querySelectorAll("*")].filter(element => visible(element) &&
								!element.closest(".skip-link, .nav-panel, .nav-overlay, dialog, #toast-container, pre, code, textarea, .swagger-ui, .graphql-docs") &&
								(element.matches("a[href], button, input, select, textarea, summary, [role=button]") || element.children.length === 0 && (element.textContent || "").trim()) &&
								(element.getBoundingClientRect().width > 0 && element.getBoundingClientRect().height > 0));
							const overlaps = [];
							const describe = element => element.tagName + "#" + element.id + "." + (typeof element.className === "string" ? element.className : "") + "[" + [element.getBoundingClientRect().left, element.getBoundingClientRect().top, element.getBoundingClientRect().width, element.getBoundingClientRect().height].map(Math.round).join(",") + "]";
						for (let i = 0; i < candidates.length; i++) for (let j = i + 1; j < candidates.length; j++) {
								const a = candidates[i], b = candidates[j]; if (a.contains(b) || b.contains(a) || a.labels && [...a.labels].includes(b) || b.labels && [...b.labels].includes(a) || a.control === b || b.control === a) continue;
								const x = a.getBoundingClientRect(), y = b.getBoundingClientRect();
								if (Math.min(x.right, y.right) - Math.max(x.left, y.left) > 2 && Math.min(x.bottom, y.bottom) - Math.max(x.top, y.top) > 2) overlaps.push(describe(a) + "+" + describe(b));
							}
							const cards = [...document.querySelectorAll(".section-card")].filter(visible);
							const zeroGapCards = [];
							for (let i = 1; i < cards.length; i++) {
								if (cards[i - 1].parentElement !== cards[i].parentElement) continue;
								const a = cards[i - 1].getBoundingClientRect(), b = cards[i].getBoundingClientRect();
								if (Math.abs(b.top - a.bottom) < 1 && b.left < a.right && b.right > a.left) zeroGapCards.push(cards[i].className);
							}
							const headings = [...document.querySelectorAll("h1, h2, h3, h4, h5, h6")].filter(visible).map(element => (element.innerText || "").trim()).filter(Boolean);
							const repeatedHeadings = headings.filter((text, index) => headings.indexOf(text) !== index);
							const customParts = [...document.querySelectorAll(".toggle-track, .tile, .segmented-option")].filter(visible).filter(element => {
								const a = element.getBoundingClientRect(), b = element.parentElement.getBoundingClientRect();
								return a.width <= 0 || a.height <= 0 || a.left < b.left - 1 || a.right > b.right + 1 || a.top < b.top - 1 || a.bottom > b.bottom + 1;
							}).map(element => element.tagName + "." + element.className);
							const layoutShift = performance.getEntriesByType("layout-shift").filter(entry => !entry.hadRecentInput).reduce((sum, entry) => sum + entry.value, 0);
							return {width: scrollWidth, viewport, outOfBounds, smallControls, unlabeled, emptySelects, rawText, overlaps: overlaps.slice(0, 8), zeroGapCards, repeatedHeadings, customParts, layoutShift};
						})()`, &report),
					)
					if err != nil {
						t.Fatalf("measuring %s at %dx%d in %s: %v", path, viewport.width, viewport.height, theme, err)
					}
					if report.Width > report.Viewport || len(report.OutOfBounds) > 0 || len(report.SmallControls) > 0 || len(report.Unlabeled) > 0 || len(report.EmptySelects) > 0 || len(report.RawText) > 0 || len(report.Overlaps) > 0 || len(report.ZeroGapCards) > 0 || len(report.RepeatedHeadings) > 0 || len(report.CustomParts) > 0 || report.LayoutShift >= 0.1 {
						t.Errorf("%s %s %dpx layout/accessibility contract failed: %+v", path, theme, viewport.width, report)
					}
					if viewport.width == 320 {
						var violations string
						err = chromedp.Run(ctx,
							chromedp.Evaluate(`window.__axeDone = false; window.__axeViolations = []; axe.run(document, {runOnly: {type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]}}).then(result => { window.__axeViolations = result.violations.map(item => ({id: item.id, impact: item.impact, help: item.help, nodes: item.nodes.slice(0, 5).map(node => node.target)})); window.__axeDone = true; })`, nil),
							chromedp.Poll(`window.__axeDone === true`, nil, chromedp.WithPollingTimeout(20*time.Second)),
							chromedp.Evaluate(`JSON.stringify(window.__axeViolations || [])`, &violations),
						)
						if err != nil || violations != "[]" {
							t.Errorf("axe-core WCAG 2.1 AA violations on %s in %s: %s (%v)", path, theme, violations, err)
						}
					}
				}
			}
			var drawer string
			err = chromedp.Run(ctx,
				emulation.SetDeviceMetricsOverride(375, 812, 1, false),
				chromedp.Evaluate(`(() => { const toggle = document.getElementById("nav-toggle"); if (!toggle) return "missing toggle"; toggle.checked = true; toggle.dispatchEvent(new Event("change", {bubbles: true})); return ""; })()`, nil),
				chromedp.Poll(`document.querySelector(".nav-panel")?.getBoundingClientRect().height === innerHeight`, nil, chromedp.WithPollingTimeout(2*time.Second)),
				chromedp.Evaluate(`(() => { const panel = document.querySelector(".nav-panel"); const primary = document.querySelector(".nav-links"); return JSON.stringify({height: panel?.getBoundingClientRect().height, viewport: innerHeight, drawerLinks: panel?.querySelectorAll("a").length, desktopLinks: primary?.querySelectorAll("a").length, inert: panel?.inert}); })()`, &drawer),
			)
			if err != nil {
				t.Fatalf("checking open drawer on %s: %v", path, err)
			}
			var drawerCheck struct {
				Height, Viewport          float64
				DrawerLinks, DesktopLinks int
				Inert                     bool
			}
			if err := json.Unmarshal([]byte(drawer), &drawerCheck); err != nil || drawerCheck.Height != drawerCheck.Viewport || drawerCheck.DrawerLinks != drawerCheck.DesktopLinks || drawerCheck.Inert {
				t.Errorf("drawer on %s does not cover the viewport or mirror navigation links: %s (%v)", path, drawer, err)
			}
		})
	}
	if errs := browserErrs.list(); len(errs) > 0 {
		t.Errorf("browser reported console or network warnings during accessibility checks: %s", strings.Join(errs, " | "))
	}
}

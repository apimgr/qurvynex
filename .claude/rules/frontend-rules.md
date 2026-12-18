# Frontend Rules (PART 16)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never use client-side rendering, SPA routing, or JavaScript for core functionality.
- Never put business logic in JavaScript or inline CSS/JavaScript.
- Never use placeholder, stub, or “coming soon” server pages.
- Never let long tokens, hashes, or addresses break mobile layouts.
- Keep project CSS in the declared cascade layers; shared components belong in `components.css`, and `public.css` contains page placement only.
- The CSS lint permits `.site-footer p` for the footer's own paragraph rows; other bare-element descendants must follow the component-owned-element exception in AI.md.
- Use token variables for colors and token-bound dimensions, logical properties for directional layout, and only cataloged or hook-only classes.

## CRITICAL - ALWAYS DO
- Render pages with Go templates and progressively enhance forms and interactions.
- Keep the health page usable without JavaScript with a same-URL Refresh link. Its JavaScript-only countdown has Pause/Resume, starts paused for reduced-motion visitors, is not a live region, and never uses meta refresh.
- Keep shared JavaScript to the closed app.js list. Declare project-specific behavior in IDEA.md `### JavaScript features` and place it in the appropriate scoped file unless it belongs on every page.
- Page-only scripts live under `static/js/pages/{page}.js`; component-only scripts live under `static/js/components/{component}.js`; shared `app.js` is loaded on every page. Inventory every non-closed-list feature in IDEA.md with its file, scope, action, and reason.
- Use mobile-first responsive CSS and WCAG 2.1 AA accessible markup.
- Give the shared `<main id="main-content">` the `site-main` class and apply flex layout through `.site-main`, never through its ID.
- Render translated update-banner labels on the banner dock; runtime-created update UI reads those server-rendered labels.
- Use the documented mobile-first breakpoints at 640px, 768px, 1024px, and 1280px.
- Format visible dates with the locale catalog and request-aware timezone helper; Tor pages use UTC.
- Keep touch targets at least 44x44px and provide keyboard-visible focus.
- Render the PWA install control and iOS install instructions only in the page body's install section, never in the header or footer.
- Source about/help content from IDEA.md and render accurate privacy, terms, contact, and status pages.
- Visible text must not look like a missing translation key or placeholder; literal values such as hostnames, filenames, protocol names, config keys, and URLs are allowed only inside `<code>` or an element marked `translate="no"`.
- Ensure all core forms and routes work without JavaScript.
- Apply the single `web.cors` policy across every route: `*` is the default, allows all origins without credentials, and ignores learned hosts; explicit, `fqdn`, and `remote` policies echo matching origins and allow credentials. Preflight replies are 204 with the complete named header list from PART 16.
- Validate vanity names with PART 16's full reserved-name rules before lookup; reserved and already-used names share one public validation response. Normalize case to lowercase and redirect case variants to the canonical URL.
- Protect mutating browser forms with the signed double-submit CSRF token bound to the current owner-cookie context; validate canonical encoding, size, cookie equality, and MAC in constant time.
- Cache only identical public navigation pages when the server marks them `X-Offline-Cache: public`; preserve `Vary: Cookie, Accept-Language` for HTTP caches and use the validated theme/language/consent variant in synthetic Cache API keys, remove every stale variant when a response is ineligible, and synthesize the offline response on a variant miss.
- Retry a failed service-worker navigation once within the original `NAV_TIMEOUT_MS` budget; timeout or retry failure must still resolve through the cached public page or synthesized offline response.
- Make feature rows with sub-content full-width using `:has(.code-block)` on the cataloged `.feature-enabled` and `.feature-disabled` classes; never add a dedicated row class.
- Keep owner and operator credentials out of JavaScript-readable storage; token reveal is an explicit one-use POST flow, and HEAD must not issue, reveal, refresh, or rotate credentials.
- Always generate and link `runtime.css`; it always carries toast-duration tokens and includes accent variables only for a valid configured accent. Never use inline styles to inject branding values.
- Render `data-toast-duration` and `data-toast-warning-duration` on `#toast-container`; toast JavaScript reads that region and never reads duration settings from `<body>`.
- The only runtime style write is CSSOM property `--btn-hold-width` for submit-button width stability; no script writes other inline styles. Named submit controls are `<button>` elements; unnamed `<input type="submit">` controls update their `value` and use busy styling without a pseudo-element spinner.
- Shared component selectors style their own component classes only; never target a descendant component (for example `.search-form-row > .input`). Keep the cataloged `.search-form-input`, `.tag-link`, and `.tag-form` names synchronized across CSS, templates, and tests.
- Error pages use the shared public layout structure from PART 16. Operator-provided Markdown/HTML heading levels are re-leveled without skipped heading ranks and never exceed `h6`.

## PAGE CONTENT SOURCING
| Page | Source |
|---|---|
| About/help | IDEA.md, real routes and examples |
| Privacy | Built-in privacy text plus documented deployment facts/config |
| Terms/contact | Configured page and contact settings with valid defaults |

## QUICK REFERENCE
Any page change requires SSR, no-JS, mobile, keyboard, contrast, and translation review.

---
For complete details, see AI.md PART 16

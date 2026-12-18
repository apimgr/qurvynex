// The AI.md PART 16 "Web Frontend" page handlers: the home page (HTML
// link-creation form, reusing the same business logic as the JSON
// POST /api/{api_version}/links in links.go rather than duplicating it),
// the standard /server/{about,privacy,contact,help,terms} pages, the
// cookie-consent banner endpoint, the CCPA opt-out page, the public
// paginated /list page, and the HTML variants of /server/healthz and
// /{slug}/stats (both of which fall back to their existing JSON/text
// handlers for non-browser clients via detectClientType).
//
// Nav-item decision: IDEA.md "Frontend design reference" describes a nav
// with Home/List/Domains/About, "adapted to this project's actual routes
// and reserved names". Since every link is public (no accounts, no
// per-owner scoping), "List" is a site-wide listing of all created links —
// see listHTMLHandler and partial/public/nav.tmpl. "Domains" stays out of
// the nav: there is no per-tenant custom-domain feature, and none is
// planned (out of IDEA.md's business-logic scope), though
// src/security/slug.go's reservedSlugs still reserves the name.
package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/apimgr/shortner/src/apperr"
	"github.com/apimgr/shortner/src/applog"
	"github.com/apimgr/shortner/src/common/i18n"
	"github.com/apimgr/shortner/src/common/sanitize"
	"github.com/apimgr/shortner/src/config"
	"github.com/apimgr/shortner/src/db"
	"github.com/apimgr/shortner/src/security"
)

// registerFrontendRoutes mounts every PART 16 page route on r. It must be
// called after the /api and /server/healthz routes (so those keep their
// existing JSON/text-first handlers) but the exact position doesn't matter
// for the /server/* and /{slug} routes below — chi's radix tree always
// prefers a more specific static route over the /{slug} wildcard,
// regardless of registration order.
func (fd *frontendDeps) registerFrontendRoutes(r chi.Router, hd *healthDeps, ld *linkDeps) {
	fd.registerDocsThemeRoutes(r)
	r.Get("/", fd.homeHandler)
	r.Post("/", fd.homeHandler)

	r.Get("/server/about", fd.aboutHandler)
	r.Get("/server/privacy", fd.privacyHandler)
	r.Get("/server/help", fd.helpHandler)
	registerHelpPages(r, fd, fd.cfg)
	r.Get("/server/docs/swagger", fd.swaggerPage)
	r.Get("/server/docs/graphql", fd.graphqlPage)
	r.Get("/server/terms", fd.termsHandler)
	r.Get("/server/contact", fd.contactHandler)
	r.Post("/server/contact", fd.contactHandler)
	r.Post("/server/consent", fd.consentHandler)
	r.Get("/server/ccpa", fd.ccpaHandler)
	r.Post("/server/ccpa", fd.ccpaHandler)
	r.Get("/server/security", fd.securityHandler)
	r.Get("/server/security/policy", fd.securityPolicyHandler)
	r.Get("/server/security/thanks", fd.securityThanksHandler)
	r.Get("/server/security/report/{tracking_id}", fd.securityReportStatusHandler)
	r.Get("/server/dpo", fd.dpoHandler)
	r.Post("/server/theme", fd.themeHandler)
	r.Post("/announcements/dismiss", fd.dismissAnnouncementHandler)

	r.Get("/server/healthz", fd.healthzHTMLHandler(hd))
	r.Get("/list", fd.listHTMLHandler(ld))
	if fd.routes == nil {
		r.Get("/{slug}", ld.resolveHandler)
		r.Get("/{slug}/stats", fd.statsHTMLHandler(ld))
		return
	}
	mountContractRoutes(r, fd.routes, func(path string) bool {
		return path == "/{slug}" || path == "/{slug}/stats"
	})
}

func (fd *frontendDeps) dismissAnnouncementHandler(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, t(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	id := r.FormValue("id")
	valid := false
	for _, item := range fd.cfg.Web.Announcements.Messages {
		if validAnnouncementID(id) && item.ID == id && item.Dismissible {
			valid = true
			break
		}
	}
	if !fd.cfg.Web.Announcements.Enabled || !valid {
		http.Error(w, t(r, "errors.not_found"), http.StatusNotFound)
		return
	}
	ids := []string{}
	if cookie, err := r.Cookie("dismissed_announcements"); err == nil {
		value, decodeErr := url.PathUnescape(cookie.Value)
		if decodeErr != nil {
			value = cookie.Value
		}
		ids = strings.Split(value, ",")
	}
	for _, existing := range ids {
		if existing == id {
			fd.redirectAfterAnnouncementDismiss(w, r)
			return
		}
	}
	ids = append(ids, id)
	if !EssentialCookiesOnly(r) {
		http.SetCookie(w, &http.Cookie{
			Name: "dismissed_announcements", Value: strings.Join(ids, ","), Path: "/",
			MaxAge: 365 * 24 * 60 * 60, Secure: requestIsHTTPS(r),
			SameSite: http.SameSiteLaxMode,
		})
	}
	fd.redirectAfterAnnouncementDismiss(w, r)
}

func parseContactAPIForm(r *http.Request) error {
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		return r.ParseForm()
	}
	var fields map[string]json.RawMessage
	body, err := io.ReadAll(io.LimitReader(r.Body, contactFormBodyLimit+1))
	if err != nil {
		return err
	}
	if len(body) > contactFormBodyLimit {
		return fmt.Errorf("contact form exceeds body limit")
	}
	if err := json.Unmarshal(body, &fields); err != nil {
		return err
	}
	values := make(url.Values, len(fields))
	for key, raw := range fields {
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return fmt.Errorf("contact field %q must be a string", key)
		}
		values.Set(key, value)
	}
	r.PostForm = values
	r.Form = values
	return nil
}

func (fd *frontendDeps) redirectAfterAnnouncementDismiss(w http.ResponseWriter, r *http.Request) {
	returnTo := r.FormValue("return_to")
	parsed, err := url.ParseRequestURI(returnTo)
	if err != nil || !strings.HasPrefix(returnTo, "/") || strings.HasPrefix(returnTo, "//") || parsed.IsAbs() || parsed.Host != "" {
		returnTo = "/"
	}
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}

// homeLinkResult is the just-created link's data shown on the home page's
// success state, per home.tmpl.
type homeLinkResult struct {
	ShortURL   string
	OwnerToken string
}

const homeResultCookieName = "shortner_home_result"

type homeResultFlash struct {
	ShortURL string `json:"short_url"`
}

// homePageData is the data bound to page/home.tmpl.
type homePageData struct {
	Base             PageData
	HomeTitle        string
	HomeDescription  string
	Actions          []homepageAction
	Sections         []homepageSection
	Link             *homeLinkResult
	OwnerTokenMasked string
	Error            string
	Destination      string
	CustomSlug       string
}

func (fd *frontendDeps) homeHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		fd.homePost(w, r)
		return
	}
	if r.Method == http.MethodHead {
		data := fd.homepageData(r)
		if err := validateHomepageResponse(homepageResponse{Title: data.HomeTitle, Description: data.HomeDescription, Actions: data.Actions, Sections: data.Sections}); err != nil {
			sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
			return
		}
		_ = renderPage(w, http.StatusOK, "home", data)
		return
	}
	data := fd.homepageData(r)
	if err := validateHomepageResponse(homepageResponse{Title: data.HomeTitle, Description: data.HomeDescription, Actions: data.Actions, Sections: data.Sections}); err != nil {
		sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
		return
	}
	data.Link = fd.takeHomeResult(w, r)
	if data.Link != nil {
		if view, err := r.Cookie(tokenViewCookieName); err == nil {
			card, consumeErr := consumeTokenViewCookie(r.Context(), fd.ld.sqlDB, fd.secretKeys, view.Value)
			clearTokenViewCookie(w, r, fd.resolver, "/")
			if consumeErr != nil {
				sendError(w, r, apperr.Wrap(apperr.CodeServerError, consumeErr))
				return
			}
			if card == "primary" {
				if cookie, exists := ownerTokenCookie(r); exists {
					if token, lookupErr := db.LookupTokenByRaw(r.Context(), fd.ld.sqlDB, cookie.Value, fd.ld.tokenKey); lookupErr == nil && token.Kind == "primary" {
						if raw, revealErr := db.RevealToken(token, fd.ld.tokenKey); revealErr == nil {
							data.Link.OwnerToken = raw
							w.Header().Set("Cache-Control", "no-store")
						}
					}
				}
			}
		}
	}
	_ = renderPage(w, http.StatusOK, "home", data)
}

func (fd *frontendDeps) homepageData(r *http.Request) homePageData {
	data := homePageData{
		Base:            fd.newPageData(r, requestCSRFToken(r, fd.cfg), tf(r, "homepage.title", map[string]string{"project_name": projectInfo.Name}), t(r, "homepage.description")),
		HomeTitle:       tf(r, "homepage.title", map[string]string{"project_name": projectInfo.Name}),
		HomeDescription: t(r, "homepage.description"),
		Actions:         []homepageAction{},
		Sections:        []homepageSection{{ID: "create-link", Component: "Short link creation"}},
	}
	if cookie, exists := ownerTokenCookie(r); exists {
		if security.CompareServerToken(cookie.Value, fd.configuredOperatorToken()) {
			data.OwnerTokenMasked = "adm_••••••••••••••••••••••••" + cookie.Value[len(cookie.Value)-4:]
			return data
		}
		if token, err := db.LookupTokenByRaw(r.Context(), fd.ld.sqlDB, cookie.Value, fd.ld.tokenKey); err == nil && token.Kind == "primary" {
			data.OwnerTokenMasked = db.MaskAPIToken(token)
		}
	}
	return data
}

type homepageSection struct {
	ID          string          `json:"id"`
	Title       string          `json:"title"`
	Description string          `json:"description"`
	Items       *[]homepageItem `json:"items,omitempty"`
	Component   string          `json:"component,omitempty"`
}

type homepageAction struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	URL     string `json:"url"`
	Primary bool   `json:"primary"`
}

type homepageItem struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	URL         string `json:"url"`
	Description string `json:"description"`
}

type homepageResponse struct {
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Actions     []homepageAction  `json:"actions"`
	Sections    []homepageSection `json:"sections"`
}

func (fd *frontendDeps) setHomeResult(w http.ResponseWriter, r *http.Request, result homeResultFlash) error {
	plain, err := json.Marshal(result)
	if err != nil {
		return err
	}
	sealed, err := security.Seal(fd.ld.tokenKey, plain)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: homeResultCookieName, Value: sealed, Path: "/", MaxAge: 60, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
	return nil
}

func (fd *frontendDeps) takeHomeResult(w http.ResponseWriter, r *http.Request) *homeLinkResult {
	cookie, err := r.Cookie(homeResultCookieName)
	if err != nil {
		return nil
	}
	http.SetCookie(w, &http.Cookie{Name: homeResultCookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
	plain, err := security.Open(fd.ld.tokenKey, cookie.Value)
	if err != nil {
		return nil
	}
	var result homeResultFlash
	if err := json.Unmarshal(plain, &result); err != nil || result.ShortURL == "" {
		return nil
	}
	return &homeLinkResult{ShortURL: result.ShortURL}
}

// homePost handles the server-rendered POST / form submission, reusing the
// same validation and owner-scoped db.CreateLink* calls as
// createLinkHandler in links.go (PART 14) instead of duplicating that
// business logic.
func (fd *frontendDeps) homePost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		fd.homeError(w, r, t(r, "errors.form_read_failed"), "", "", http.StatusBadRequest)
		return
	}

	destInput := r.FormValue("url")
	slugInput := strings.ToLower(strings.TrimSpace(r.FormValue("slug")))

	destination, ok := validateDestinationURL(destInput)
	if !ok {
		fd.homeError(w, r, t(r, "errors.invalid_url"), destInput, slugInput, http.StatusBadRequest)
		return
	}
	if slugInput != "" {
		if security.IsReservedSlug(slugInput) {
			fd.homeError(w, r, t(r, "errors.slug_in_use"), destInput, slugInput, http.StatusConflict)
			return
		}
		if !security.ValidateSlugFormat(slugInput) {
			fd.homeError(w, r, t(r, "errors.slug_format"), destInput, slugInput, http.StatusBadRequest)
			return
		}
	}

	ctx := r.Context()
	ownerID, ownerToken, err := fd.ld.ownerForCreate(w, r, true)
	if err != nil {
		if errors.Is(err, errReadOnlyOwnerToken) {
			fd.homeError(w, r, t(r, "errors.forbidden"), destInput, slugInput, http.StatusForbidden)
			return
		}
		fd.homeError(w, r, t(r, "errors.link_create_failed"), destInput, slugInput, http.StatusInternalServerError)
		return
	}
	var link *db.Link

	if slugInput != "" {
		link, err = db.CreateLinkCustomSlugOwned(ctx, fd.ld.sqlDB, ownerID, slugInput, destination, nil)
		if errors.Is(err, db.ErrSlugTaken) {
			if cleanupErr := discardNewOwner(fd.ld.sqlDB, ownerID, ownerToken); cleanupErr != nil {
				fd.homeError(w, r, t(r, "errors.link_create_failed"), destInput, slugInput, http.StatusInternalServerError)
				return
			}
			fd.homeError(w, r, t(r, "errors.slug_in_use"), destInput, slugInput, http.StatusConflict)
			return
		}
	} else {
		link, err = db.CreateLinkAutoCodeOwned(ctx, fd.ld.sqlDB, ownerID, destination, nil)
	}
	if err != nil {
		if cleanupErr := discardNewOwner(fd.ld.sqlDB, ownerID, ownerToken); cleanupErr != nil {
			fd.homeError(w, r, t(r, "errors.link_create_failed"), destInput, slugInput, http.StatusInternalServerError)
			return
		}
		fd.homeError(w, r, t(r, "errors.link_create_failed"), destInput, slugInput, http.StatusInternalServerError)
		return
	}
	fd.ld.auditResourceMutation(r, "link.created", link)

	if ownerToken != "" {
		setOwnerTokenCookie(w, r, fd.cfg, fd.resolver, ownerToken)
		setTokenViewCookie(w, r, fd.resolver, fd.secretKeys, "primary", "/")
	}

	shortURL := fd.ld.resolver.BuildURL(r, "/"+link.ShortCode)
	if err := fd.setHomeResult(w, r, homeResultFlash{ShortURL: shortURL}); err != nil {
		fd.homeError(w, r, t(r, "errors.link_create_failed"), destInput, slugInput, http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (fd *frontendDeps) homeError(w http.ResponseWriter, r *http.Request, msg, dest, slug string, status int) {
	data := fd.homepageData(r)
	if err := validateHomepageResponse(homepageResponse{Title: data.HomeTitle, Description: data.HomeDescription, Actions: data.Actions, Sections: data.Sections}); err != nil {
		sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
		return
	}
	data.Error = msg
	data.Destination = dest
	data.CustomSlug = slug
	_ = renderPage(w, status, "home", data)
}

// aboutPageData is the data bound to page/about.tmpl. AboutContent is an
// optional operator-configured extra block (pages.about.content),
// sanitized via the same formatting-only allow-list as the footer, since
// it comes from the same trust level (operator config file).
type aboutPageData struct {
	Base         PageData
	AboutContent template.HTML
}

func (fd *frontendDeps) aboutHandler(w http.ResponseWriter, r *http.Request) {
	data := aboutPageData{
		Base:         fd.newPageData(r, requestCSRFToken(r, fd.cfg), t(r, "about.title"), fd.cfg.Server.Branding.Description),
		AboutContent: fd.operatorHTML(r, "about", fd.operatorVariables(r)),
	}
	_ = renderPage(w, http.StatusOK, "about", data)
}

// helpPageData is the data bound to page/help.tmpl.
type helpPageData struct {
	Base        PageData
	HelpContent template.HTML
	HelpPages   []preferenceHubEntry
	APIBaseURL  string
	SiteOrigin  string
}

func (fd *frontendDeps) helpHandler(w http.ResponseWriter, r *http.Request) {
	content, _ := fd.cfg.Server.Pages.Help.Content.Resolve(langFromContext(r))
	data := helpPageData{
		Base:        fd.newPageData(r, requestCSRFToken(r, fd.cfg), t(r, "help.title"), fd.cfg.Server.Branding.Description),
		HelpContent: sanitize.RenderMarkdown(content, r.Host),
		HelpPages:   registeredHelpPages(fd.cfg, langFromContext(r)),
		APIBaseURL:  fd.resolver.BuildURL(r, "/api/"+strings.Trim(fd.cfg.Server.APIVersion, "/")),
		SiteOrigin:  strings.TrimSuffix(fd.resolver.BuildURL(r, "/"), "/"),
	}
	_ = renderPage(w, http.StatusOK, "help", data)
}

// termsPageData is the data bound to page/terms.tmpl.
type termsPageData struct {
	Base             PageData
	Content          template.HTML
	HasCustomContent bool
}

func (fd *frontendDeps) termsHandler(w http.ResponseWriter, r *http.Request) {
	entry, hasContent := configuredOperatorContent(fd.branding.load(fd.cfg).Branding.Content, "terms")
	if hasContent {
		_, hasContent = entry.Body.Resolve(langFromContext(r))
	}
	data := termsPageData{
		Base:             fd.newPageData(r, requestCSRFToken(r, fd.cfg), t(r, "terms.title"), fd.cfg.Server.Branding.Description),
		Content:          fd.operatorHTML(r, "terms", fd.operatorVariables(r)),
		HasCustomContent: hasContent,
	}
	_ = renderPage(w, http.StatusOK, "terms", data)
}

// privacyPageData is the data bound to page/privacy.tmpl, sourced from
// server.privacy in server.yml (auto-generated privacy page, per AI.md
// PART 16 "/server/privacy").
type privacyPageData struct {
	Base         PageData
	Extension    template.HTML
	ContactEmail string

	DataCollection template.HTML
	DataUsage      template.HTML
	DataSecurity   template.HTML

	CookieEssentialEnabled       bool
	CookieEssentialDescription   string
	CookiePreferencesEnabled     bool
	CookiePreferencesDescription string
	CookieAnalyticsEnabled       bool
	CookieAnalyticsDescription   string
	TrackingEnabled              bool
	TrackingTypeName             string

	Sold               bool
	CCPAOptedOut       bool
	StoredOnServer     bool
	Sharing            []config.PrivacyDataShare
	ExportAvailable    bool
	DeletionAvailable  bool
	ThirdPartyServices []config.PrivacyThirdPartyService
	RetentionPeriod    string
	OverlayRequest     bool
}

const privacyDataCollectionText = `**We collect only what is necessary to provide our service:**

**Usage Information (with consent):**
- Pages visited and features used
- Browser type and device information
- Approximate location (country/region from IP, not precise)

**Technical Information:**
- IP address (for security and abuse prevention)
- API token identifiers (hashed, never stored in plain text)

**We do NOT collect:**
- Payment information (unless explicitly required by the service)
- Precise location data
- Data from other websites or apps`

const privacyDataUsageText = `**Your data is used solely to:**

- **Provide the service:** Authentication, core functionality
- **Improve the experience:** Performance optimization, bug fixes, feature improvements
- **Ensure security:** Prevent abuse, detect fraud, protect the service
- **Communicate:** Service updates, security alerts, and (with consent) product news

**Your data is NEVER:**
- Sold to third parties
- Used for targeted advertising
- Shared without your explicit consent (except as required by law)`

const privacyDataUsageIfSoldText = `**Your data may be used to:**

- **Provide the service:** Authentication, core functionality
- **Improve the experience:** Performance optimization, bug fixes, feature improvements
- **Ensure security:** Prevent abuse, detect fraud, protect the service
- **Communicate:** Service updates, security alerts, and (with consent) product news
- **Third-party sharing:** Your data may be shared with or sold to third parties for analytics, advertising, or other purposes as described below

**Your rights:**
- You can opt out of data sales with the CCPA opt-out on the preferences page at /server/preferences
- You can delete resources created with your owner token, and request deletion of other data through the privacy contact below
- See the Your Rights section for details`

const privacyDataSecurityText = `**How we protect your data:**

- All data is stored on our servers (not third-party cloud services unless specified)
- API tokens are stored as SHA-256 hashes (never in plain text)
- Regular security audits and updates
- Access controls and audit logging for operator actions`

func (fd *frontendDeps) privacyHandler(w http.ResponseWriter, r *http.Request) {
	priv := fd.cfg.Server.Privacy
	tracking := fd.cfg.Server.Tracking
	lang := langFromContext(r)
	retentionPeriod := priv.Retention.Period.Resolve(lang)
	if retentionPeriod == "" {
		retentionPeriod = t(r, "privacy.retention.period")
	}

	data := privacyPageData{
		Base:         fd.newPageData(r, requestCSRFToken(r, fd.cfg), t(r, "privacy.title"), t(r, "privacy.page_lead")),
		Extension:    fd.operatorHTML(r, "privacy", fd.operatorVariables(r)),
		ContactEmail: fd.operatorContactEmail(r, fd.cfg.Server.Contact.DPO.Email),

		DataCollection: sanitize.RenderMarkdown(translatedPrivacyText(r, "privacy.default_data_collection", privacyDataCollectionText), r.Host),
		DataSecurity:   sanitize.RenderMarkdown(translatedPrivacyText(r, "privacy.default_data_security", privacyDataSecurityText)+privacyTransportDisclosure(r), r.Host),
		DataUsage:      sanitize.RenderMarkdown(privacyUsageContent(r, priv.Data.Sold), r.Host),

		CookieEssentialEnabled:       true,
		CookieEssentialDescription:   i18n.Translate(lang, "privacy.cookies.essential"),
		CookiePreferencesEnabled:     priv.Cookies.PreferencesEnabled,
		CookiePreferencesDescription: i18n.Translate(lang, "privacy.cookies.preferences"),
		CookieAnalyticsEnabled:       priv.Cookies.AnalyticsEnabled,
		CookieAnalyticsDescription:   priv.GetAnalyticsDescription(lang),
		TrackingEnabled:              tracking.Type != "" && tracking.Type != "none",
		TrackingTypeName:             trackingTypeName(tracking.Type),

		Sold:               priv.Data.Sold,
		CCPAOptedOut:       hasCCPAOptOut(r),
		StoredOnServer:     priv.Data.StoredOnServer,
		Sharing:            priv.Data.Sharing,
		ExportAvailable:    priv.Retention.ExportAvailable,
		DeletionAvailable:  priv.Retention.DeletionAvailable,
		ThirdPartyServices: privacyThirdPartyServices(fd.cfg, lang),
		RetentionPeriod:    retentionPeriod,
		OverlayRequest:     fd.resolver.IsOverlay(r),
	}
	_ = renderPage(w, http.StatusOK, "privacy", data)
}

func privacyThirdPartyServices(cfg *config.Config, language string) []config.PrivacyThirdPartyService {
	if cfg == nil {
		return nil
	}
	services := append([]config.PrivacyThirdPartyService(nil), cfg.Server.Privacy.ThirdParty.Services...)
	add := func(service config.PrivacyThirdPartyService) {
		for index, existing := range services {
			if strings.EqualFold(strings.TrimSpace(existing.Name), service.Name) {
				services[index] = service
				return
			}
		}
		services = append(services, service)
	}
	if _, enabled := trackerFor(cfg.Server.Tracking); enabled {
		name := trackingTypeName(cfg.Server.Tracking.Type)
		add(config.PrivacyThirdPartyService{
			Name: name, Purpose: privacyDisclosureTranslation(language, "privacy.third_party.analytics_purpose", "Consent-based visitor analytics"),
			DataSent:  privacyBrowserIPDisclosure(language, privacyDisclosureTranslation(language, "privacy.third_party.analytics_purpose", "Consent-based visitor analytics")),
			PolicyURL: trackingPolicyURL(cfg.Server.Tracking.Type),
		})
	}
	if provider := strings.ToLower(strings.TrimSpace(cfg.Server.Pages.Contact.Captcha)); provider == "recaptcha" || provider == "hcaptcha" {
		if strings.TrimSpace(cfg.Server.Pages.Contact.CaptchaSiteKey) != "" && strings.TrimSpace(cfg.Server.Pages.Contact.CaptchaSecretKey) != "" {
			name, policy := "Google reCAPTCHA", "https://policies.google.com/privacy"
			if provider == "hcaptcha" {
				name, policy = "hCaptcha", "https://www.hcaptcha.com/privacy"
			}
			add(config.PrivacyThirdPartyService{
				Name: name, Purpose: privacyDisclosureTranslation(language, "privacy.third_party.captcha_purpose", "Spam prevention on the contact form"),
				DataSent: privacyBrowserIPDisclosure(language, privacyDisclosureTranslation(language, "privacy.third_party.captcha_purpose", "Spam prevention on the contact form")), PolicyURL: policy,
			})
		}
	}
	return services
}

func privacyDisclosureTranslation(language, key, fallback string) string {
	translated := i18n.Translate(language, key)
	if translated == key || strings.TrimSpace(translated) == "" {
		return fallback
	}
	return translated
}

func privacyBrowserIPDisclosure(language, purpose string) string {
	return i18n.TranslateFormat(language, "privacy.third_party.browser_ip", map[string]string{"purpose": purpose})
}

func trackingPolicyURL(provider string) string {
	switch provider {
	case "google":
		return "https://policies.google.com/privacy"
	case "matomo", "piwik":
		return "https://matomo.org/privacy-policy/"
	case "owa":
		return "https://www.openwebanalytics.com/privacy/"
	case "fathom":
		return "https://usefathom.com/privacy"
	case "plausible":
		return "https://plausible.io/data-policy"
	case "umami":
		return "https://umami.is/privacy"
	case "simple":
		return "https://simpleanalytics.com/privacy"
	case "cloudflare":
		return "https://www.cloudflare.com/privacypolicy/"
	default:
		return ""
	}
}

func trackingTypeName(trackingType string) string {
	switch trackingType {
	case "google":
		return "Google Analytics"
	case "matomo":
		return "Matomo"
	case "piwik":
		return "Piwik"
	case "owa":
		return "Open Web Analytics"
	case "fathom":
		return "Fathom"
	case "plausible":
		return "Plausible"
	case "umami":
		return "Umami"
	case "simple":
		return "Simple Analytics"
	case "cloudflare":
		return "Cloudflare Web Analytics"
	default:
		return ""
	}
}

func privacyUsageContent(r *http.Request, sold bool) string {
	if sold {
		return translatedPrivacyText(r, "privacy.data_usage_if_sold", privacyDataUsageIfSoldText)
	}
	return translatedPrivacyText(r, "privacy.data_usage", privacyDataUsageText)
}

func translatedPrivacyText(r *http.Request, key, fallback string) string {
	value := t(r, key)
	if value == key || strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func privacyTransportDisclosure(r *http.Request) string {
	if requestIsHTTPS(r) {
		return "\n- Connections are encrypted with HTTPS/TLS when the site is served that way"
	}
	return "\n- This site is currently served without TLS"
}

// contactPageData is the data bound to page/contact.tmpl.
type contactPageData struct {
	Base            PageData
	Enabled         bool
	Chooser         bool
	Submitted       bool
	SuccessMessage  string
	Error           string
	Name            string
	Email           string
	Subject         string
	Message         string
	AbuseEmail      string
	Type            string
	Types           []string
	ReportedURL     string
	Reason          string
	Reasons         []string
	CopyrightedWork string
	GoodFaith       bool
	Accuracy        bool
	Signature       string
	RequestKind     string
	RequestKinds    []string
	FormToken       string
	Review          bool
	ReviewToken     string
	ConfirmAfter    int
	Captcha         captchaDescriptor
}

var contactReportTypes = []string{"abuse", "dmca", "privacy"}
var contactAbuseReasons = []string{"illegal_content", "terms_violation", "harassment", "malware_phishing", "other"}
var contactPrivacyKinds = []string{"access", "export", "deletion", "correction", "opt_out", "other"}

// securityContactPageData is the data bound to page/contact_security.tmpl
// — the security-report mode of /server/contact, per AI.md PART 11
// "`/server/contact?security_id={id}` — Mode Switch".
type securityContactPageData struct {
	Base               PageData
	SecurityMode       bool
	SecurityID         string
	FormToken          string
	Review             bool
	ReviewToken        string
	ConfirmAfter       int
	ReviewValues       url.Values
	Captcha            captchaDescriptor
	Severities         []string
	Components         []string
	CreditPrefs        []string
	Form               securityReportForm
	Error              string
	Submitted          bool
	TrackingID         string
	AcknowledgmentSent bool
}

func (fd *frontendDeps) contactHandler(w http.ResponseWriter, r *http.Request) {
	if !fd.cfg.Server.Pages.Contact.Enabled {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, contactFormBodyLimit)
	}
	if fd.securityMode(r) {
		if r.Method == http.MethodPost {
			fd.securityReportPost(w, r)
			return
		}
		captcha, captchaErr := fd.issueCaptcha(r)
		data := securityContactPageData{
			Base:         fd.newPageData(r, requestCSRFToken(r, fd.cfg), t(r, "security_report.title"), fd.cfg.Server.Branding.Description),
			SecurityMode: true,
			SecurityID:   r.FormValue("security_id"),
			FormToken:    fd.contactToken(time.Now()),
			Severities:   securitySeverities,
			Components:   securityComponents,
			CreditPrefs:  securityCreditPrefs,
			Form:         securityReportForm{DisclosureDays: defaultDisclosureDays},
			Captcha:      captcha,
		}
		if captchaErr != nil {
			http.Error(w, t(r, "errors.maintenance"), http.StatusServiceUnavailable)
			return
		}
		_ = renderPage(w, http.StatusOK, "contact_security", data)
		return
	}
	if r.FormValue("security_id") != "" {
		r.Form.Del("security_id")
		r.PostForm.Del("security_id")
	}
	if r.Method == http.MethodPost {
		fd.contactPost(w, r)
		return
	}
	typeValue := r.URL.Query().Get("type")
	if !oneOf(typeValue, contactReportTypes...) {
		data := contactPageData{Base: fd.newPageData(r, requestCSRFToken(r, fd.cfg), t(r, "contact.title"), fd.cfg.Server.Branding.Description), Enabled: true, Chooser: true, Types: contactReportTypes, AbuseEmail: fd.operatorContactEmail(r, fd.contactAbuseEmail())}
		_ = renderPage(w, http.StatusOK, "contact", data)
		return
	}
	captcha, captchaErr := fd.issueCaptcha(r)
	if captchaErr != nil {
		http.Error(w, t(r, "errors.maintenance"), http.StatusServiceUnavailable)
		return
	}
	data := contactPageData{
		Base:         fd.newPageData(r, requestCSRFToken(r, fd.cfg), t(r, "contact.title"), fd.cfg.Server.Branding.Description),
		Enabled:      true,
		Type:         typeValue,
		Reasons:      contactAbuseReasons,
		RequestKinds: contactPrivacyKinds,
		FormToken:    fd.contactToken(time.Now()),
		Captcha:      captcha,
	}
	if r.URL.Query().Get("submitted") == "1" {
		data.Submitted = true
		data.SuccessMessage = fd.contactSuccessMessage(r)
	}
	_ = renderPage(w, http.StatusOK, "contact", data)
}

// contactPost validates and submits the contact form. A validated message
// is relayed to the operator's contact address through the AI.md PART 17
// notifier; per that PART's SMTP Requirement the relay is best-effort, so
// the visitor is shown success either way and nothing is ever queued.
func (fd *frontendDeps) contactPost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, contactFormBodyLimit)
	base := fd.newPageData(r, requestCSRFToken(r, fd.cfg), t(r, "contact.title"), fd.cfg.Server.Branding.Description)
	if !fd.cfg.Server.Pages.Contact.Enabled {
		http.NotFound(w, r)
		return
	}

	if err := r.ParseForm(); err != nil {
		captcha, issueErr := fd.issueCaptcha(r)
		if issueErr != nil {
			http.Error(w, t(r, "errors.maintenance"), http.StatusServiceUnavailable)
			return
		}
		data := fd.newContactPageData(r, base, t(r, "errors.form_read_failed"), captcha)
		_ = renderPage(w, http.StatusBadRequest, "contact", data)
		return
	}
	if !fd.contactOriginValid(r) {
		fd.contactSpamBlock(r, "origin")
		captcha, issueErr := fd.issueCaptcha(r)
		if issueErr != nil {
			http.Error(w, t(r, "errors.maintenance"), http.StatusServiceUnavailable)
			return
		}
		_ = renderPage(w, http.StatusBadRequest, "contact", fd.newContactPageData(r, base, t(r, "errors.bad_request"), captcha))
		return
	}
	if reason, valid := contactShapeValid(r.PostForm, false, false); !valid {
		fd.contactSpamBlock(r, reason)
		captcha, issueErr := fd.issueCaptcha(r)
		if issueErr != nil {
			http.Error(w, t(r, "errors.maintenance"), http.StatusServiceUnavailable)
			return
		}
		_ = renderPage(w, http.StatusBadRequest, "contact", fd.newContactPageData(r, base, t(r, "errors.form_read_failed"), captcha))
		return
	}

	name := strings.TrimSpace(r.FormValue("name"))
	email := strings.TrimSpace(r.FormValue("email"))
	subject := strings.TrimSpace(r.FormValue("subject"))
	message := strings.TrimSpace(r.FormValue("message"))
	data := fd.newContactPageData(r, base, "", captchaDescriptor{})
	data.Name, data.Email, data.Subject, data.Message = name, email, subject, message
	data.Type = r.FormValue("type")
	data.ReportedURL = r.FormValue("reported_url")
	data.Reason = r.FormValue("reason")
	data.CopyrightedWork = r.FormValue("copyrighted_work")
	data.GoodFaith = r.FormValue("good_faith_statement") == "true"
	data.Accuracy = r.FormValue("accuracy_statement") == "true"
	data.Signature = r.FormValue("signature")
	data.RequestKind = r.FormValue("request_kind")
	now := time.Now()
	step := r.FormValue("step")
	if step == "" {
		step = "submit"
	}
	decoy := fd.contactAntispam().Honeypot && r.FormValue("website") != ""
	if decoy {
		fd.contactSpamBlock(r, "honeypot")
	}

	if step == "submit" {
		if reason := fd.contactTokenValidationReason(r.FormValue("form_token"), now); reason != "" {
			fd.contactSpamBlock(r, reason)
			fd.renderContactFailure(w, r, http.StatusBadRequest, &data, t(r, "contact.fill_wait"))
			return
		}
	}
	switch {
	case name == "" || email == "" || subject == "" || message == "":
		fd.renderContactFailure(w, r, http.StatusBadRequest, &data, t(r, "errors.all_fields_required"))
		return
	case step == "submit" && !fd.verifyCaptcha(r, r.PostForm):
		fd.contactSpamBlock(r, "captcha")
		fd.renderContactFailure(w, r, http.StatusBadRequest, &data, t(r, "errors.captcha_failed"))
		return
	}
	if step == "edit" {
		data.FormToken = fd.contactToken(now)
		captcha, err := fd.issueCaptcha(r)
		if err != nil {
			http.Error(w, t(r, "errors.maintenance"), http.StatusServiceUnavailable)
			return
		}
		data.Captcha = captcha
		_ = renderPage(w, http.StatusOK, "contact", data)
		return
	}
	if step != "submit" && step != "confirm" {
		fd.renderContactFailure(w, r, http.StatusBadRequest, &data, t(r, "errors.form_read_failed"))
		return
	}
	if step == "submit" {
		if reason, blocked := fd.contactRateReason(r, email, now); blocked {
			fd.contactSpamBlock(r, reason)
			fd.setContactRetryAfter(w, r, reason)
			fd.renderContactFailure(w, r, http.StatusTooManyRequests, &data, t(r, "errors.captcha_failed"))
			return
		}
		if !decoy {
			if reason := fd.contactContentReason(r, r.PostForm); reason != "" {
				fd.contactSpamBlock(r, reason)
				fd.renderContactFailure(w, r, http.StatusBadRequest, &data, "Your message could not be sent")
				return
			}
			if !fd.validReportTarget(r, r.PostForm) {
				fd.contactSpamBlock(r, "content")
				fd.renderContactFailure(w, r, http.StatusBadRequest, &data, "Your message could not be sent")
				return
			}
		}
		flags := ""
		if decoy {
			flags = "d"
		}
		data.Review, data.ReviewToken, data.ConfirmAfter = true, issueContactReviewToken(fd.installSecret, r.PostForm, now, flags), fd.contactAntispam().ReviewMinSeconds
		_ = renderPage(w, http.StatusOK, "contact", data)
		return
	}
	settings := fd.contactAntispam()
	nonce, valid := verifyContactReviewToken(fd.installSecret, r.FormValue("review_token"), r.PostForm, now, settings.ReviewMinSeconds, settings.ReviewMaxSeconds)
	if !valid || r.FormValue("confirmed") != "true" {
		fd.contactSpamBlock(r, "review")
		data.Error = "Please read the details and confirm"
		data.Review, data.ReviewToken, data.ConfirmAfter = true, issueContactReviewToken(fd.installSecret, r.PostForm, now, contactReviewFlags(r.FormValue("review_token"))), settings.ReviewMinSeconds
		_ = renderPage(w, http.StatusBadRequest, "contact", data)
		return
	}
	if !fd.consumeContactNonce(nonce, now) {
		fd.contactSpamBlock(r, "replay")
		data.Error = "Please read the details and confirm"
		data.Review, data.ReviewToken, data.ConfirmAfter = true, issueContactReviewToken(fd.installSecret, r.PostForm, now, contactReviewFlags(r.FormValue("review_token"))), settings.ReviewMinSeconds
		_ = renderPage(w, http.StatusBadRequest, "contact", data)
		return
	}
	if strings.Contains(r.FormValue("review_token"), ".d.") {
		http.Redirect(w, r, contactSuccessLocation(fd.resolver, r), http.StatusSeeOther)
		return
	}
	if reason, blocked := fd.contactRateReason(r, email, now); blocked {
		fd.contactSpamBlock(r, reason)
		fd.setContactRetryAfter(w, r, reason)
		fd.renderContactFailure(w, r, http.StatusTooManyRequests, &data, t(r, "errors.captcha_failed"))
		return
	}
	if reason, blocked := fd.contactRecordAccepted(r, email, subject, message, now, true); blocked {
		fd.contactSpamBlock(r, reason)
		if reason == "duplicate" {
			http.Redirect(w, r, contactSuccessLocation(fd.resolver, r), http.StatusSeeOther)
			return
		}
		fd.setContactRetryAfter(w, r, reason)
		fd.renderContactFailure(w, r, http.StatusTooManyRequests, &data, t(r, "errors.captcha_failed"))
		return
	}

	fd.relayReportMessage(r.PostForm)

	http.Redirect(w, r, contactSuccessLocation(fd.resolver, r), http.StatusSeeOther)
}

func contactSuccessLocation(resolver *ProxyResolver, r *http.Request) string {
	query := url.Values{"submitted": {"1"}}
	if reportType := r.FormValue("type"); oneOf(reportType, contactReportTypes...) {
		query.Set("type", reportType)
	}
	return resolver.BuildURL(r, "/server/contact?"+query.Encode())
}

func (fd *frontendDeps) consumeContactNonce(nonce string, now time.Time) bool {
	state := contactSpamStateFor(fd.installSecret)
	state.mu.Lock()
	defer state.mu.Unlock()
	for key, expires := range state.usedTokens {
		if !expires.After(now) {
			delete(state.usedTokens, key)
		}
	}
	if _, exists := state.usedTokens[nonce]; exists {
		return false
	}
	if len(state.usedTokens) >= 50000 {
		for key := range state.usedTokens {
			delete(state.usedTokens, key)
			break
		}
	}
	state.usedTokens[nonce] = now.Add(15 * time.Minute)
	return true
}

func (fd *frontendDeps) newContactPageData(r *http.Request, base PageData, message string, captcha captchaDescriptor) contactPageData {
	return contactPageData{
		Base: base, Enabled: true, AbuseEmail: fd.operatorContactEmail(r, fd.contactAbuseEmail()),
		Reasons: contactAbuseReasons, RequestKinds: contactPrivacyKinds,
		FormToken: fd.contactToken(time.Now()), Captcha: captcha, Error: message,
		Type: r.FormValue("type"), ReportedURL: r.FormValue("reported_url"), Reason: r.FormValue("reason"),
		CopyrightedWork: r.FormValue("copyrighted_work"), GoodFaith: r.FormValue("good_faith_statement") == "true",
		Accuracy: r.FormValue("accuracy_statement") == "true", Signature: r.FormValue("signature"), RequestKind: r.FormValue("request_kind"),
	}
}

func (fd *frontendDeps) contactAbuseEmail() string {
	return firstNonEmpty(fd.cfg.Server.Contact.Abuse.Email, fd.cfg.Server.Contact.General.Email)
}

func (fd *frontendDeps) operatorContactEmail(r *http.Request, email string) string {
	if fd.resolver.OverlayOf(r) != OverlayNone {
		return ""
	}
	return strings.TrimSpace(email)
}

func (fd *frontendDeps) contactSuccessMessage(r *http.Request) string {
	if message := fd.cfg.Server.Pages.Contact.SuccessMessage; message != "" {
		return message
	}
	return t(r, "contact.success")
}

func (fd *frontendDeps) contactAPIHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if !fd.cfg.Server.Pages.Contact.Enabled {
		sendError(w, r, apperr.New(apperr.CodeNotFound))
		return
	}
	if r.Method == http.MethodGet {
		securityMode := fd.securityMode(r)
		captcha, err := fd.issueCaptcha(r)
		if err != nil {
			fd.writeAPIContactFailure(w, r, http.StatusServiceUnavailable, "Service unavailable", false)
			return
		}
		fields := []map[string]any{
			{"name": "name", "type": "text", "required": true, "max_length": 100},
			{"name": "email", "type": "email", "required": true, "max_length": 254},
			{"name": "subject", "type": "text", "required": true, "max_length": 200},
			{"name": "message", "type": "textarea", "required": true, "max_length": 5000},
			{"name": "captcha", "type": "captcha", "required": true, "max_length": nil},
		}
		types := contactReportTypes
		if securityMode {
			types = []string{"security"}
			fields = append(fields,
				map[string]any{"name": "security_id", "type": "hidden", "required": true, "max_length": 100},
				map[string]any{"name": "researcher_gpg", "type": "text", "required": false, "max_length": 16384, "max_length_when": []map[string]any{{"prefix": "https://", "max_length": 2048}}},
				map[string]any{"name": "component", "type": "enum", "required": true, "max_length": 255, "enum": securityComponents},
				map[string]any{"name": "endpoint", "type": "text", "required": false, "max_length": 2048},
				map[string]any{"name": "severity", "type": "enum", "required": true, "max_length": nil, "enum": securitySeverities},
				map[string]any{"name": "summary", "type": "text", "required": true, "max_length": 200},
				map[string]any{"name": "steps", "type": "textarea", "required": true, "max_length": 10000},
				map[string]any{"name": "impact", "type": "textarea", "required": true, "max_length": 5000},
				map[string]any{"name": "suggested_fix", "type": "textarea", "required": false, "max_length": 5000},
				map[string]any{"name": "cve_requested", "type": "checkbox", "required": false, "max_length": nil},
				map[string]any{"name": "disclosure_days", "type": "number", "required": false, "max_length": nil},
				map[string]any{"name": "credit_preference", "type": "enum", "required": true, "max_length": nil, "enum": securityCreditPrefs},
				map[string]any{"name": "credit_handle", "type": "text", "required": false, "max_length": 100, "required_when": map[string]string{"field": "credit_preference", "equals": "handle"}},
				map[string]any{"name": "agreed_disclosure", "type": "checkbox", "required": true, "max_length": nil},
				map[string]any{"name": "app_version", "type": "hidden", "required": false, "max_length": nil},
				map[string]any{"name": "commit_hash", "type": "hidden", "required": false, "max_length": nil},
				map[string]any{"name": "timestamp", "type": "hidden", "required": false, "max_length": nil},
				map[string]any{"name": "request_user_agent", "type": "hidden", "required": false, "max_length": nil},
			)
		} else {
			fields = append(fields, contactReportFieldDescriptors()...)
		}
		apperr.SendOK(w, map[string]any{
			"fields":       fields,
			"types":        types,
			"captcha":      captcha,
			"form_token":   fd.contactToken(time.Now()),
			"security_url": fd.resolver.BuildURL(r, "/server/security"),
			"abuse_email":  fd.contactAbuseEmail(),
		})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, contactFormBodyLimit)
	if err := parseContactAPIForm(r); err != nil {
		fd.writeAPIContactFailure(w, r, http.StatusBadRequest, "invalid form", true)
		return
	}
	if fd.securityMode(r) {
		fd.securityReportAPIPost(w, r)
		return
	}
	if r.FormValue("security_id") != "" {
		r.Form.Del("security_id")
		r.PostForm.Del("security_id")
	}
	if reason, valid := contactShapeValid(r.PostForm, false, true); !valid {
		fd.contactSpamBlock(r, reason)
		fd.writeAPIContactFailure(w, r, http.StatusBadRequest, "invalid form", true)
		return
	}
	if r.FormValue("step") == "edit" {
		challenge, err := fd.issueCaptcha(r)
		if err != nil {
			fd.writeAPIContactFailure(w, r, http.StatusServiceUnavailable, "Service unavailable", false)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"fields": contactReviewValues(r.PostForm), "form_token": fd.contactToken(time.Now()), "captcha": challenge}})
		return
	}
	step := r.FormValue("step")
	if step == "" {
		step = "submit"
	}
	decoy := fd.contactAntispam().Honeypot && r.FormValue("website") != ""
	if decoy {
		fd.contactSpamBlock(r, "honeypot")
	}
	now := time.Now()
	if step == "submit" {
		if reason := fd.contactTokenValidationReason(r.FormValue("form_token"), now); reason != "" {
			fd.contactSpamBlock(r, reason)
			fd.writeAPIContactFailure(w, r, http.StatusBadRequest, t(r, "contact.fill_wait"), true)
			return
		}
	}
	if step == "submit" && !fd.verifyCaptcha(r, r.PostForm) {
		fd.contactSpamBlock(r, "captcha")
		fd.writeAPIContactFailure(w, r, http.StatusBadRequest, "validation failed", true)
		return
	}
	email := strings.TrimSpace(r.FormValue("email"))
	subject, message := strings.TrimSpace(r.FormValue("subject")), strings.TrimSpace(r.FormValue("message"))
	if step == "submit" {
		if reason, blocked := fd.contactRateReason(r, email, now); blocked {
			fd.contactSpamBlock(r, reason)
			fd.setContactRetryAfter(w, r, reason)
			fd.writeAPIContactFailure(w, r, http.StatusTooManyRequests, "rate limited", true)
			return
		}
		if !decoy {
			if reason := fd.contactContentReason(r, r.PostForm); reason != "" {
				fd.contactSpamBlock(r, reason)
				fd.writeAPIContactFailure(w, r, http.StatusBadRequest, "Your message could not be sent", true)
				return
			}
			if !fd.validReportTarget(r, r.PostForm) {
				fd.contactSpamBlock(r, "content")
				fd.writeAPIContactFailure(w, r, http.StatusBadRequest, "Your message could not be sent", true)
				return
			}
		}
		flags := ""
		if decoy {
			flags = "d"
		}
		token := issueContactReviewToken(fd.installSecret, r.PostForm, now, flags)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"review": map[string]string{"type": r.FormValue("type"), "email": email, "subject": subject}, "review_token": token, "confirm_after_seconds": fd.contactAntispam().ReviewMinSeconds}})
		return
	}
	settings := fd.contactAntispam()
	nonce, valid := verifyContactReviewToken(fd.installSecret, r.FormValue("review_token"), r.PostForm, now, settings.ReviewMinSeconds, settings.ReviewMaxSeconds)
	if step != "confirm" || !valid || r.FormValue("confirmed") != "true" {
		fd.contactSpamBlock(r, "review")
		fd.writeAPIContactFailure(w, r, http.StatusBadRequest, "Please read the details and confirm", true)
		return
	}
	if !fd.consumeContactNonce(nonce, now) {
		fd.contactSpamBlock(r, "replay")
		fd.writeAPIContactFailure(w, r, http.StatusBadRequest, "Please read the details and confirm", true)
		return
	}
	if strings.Contains(r.FormValue("review_token"), ".d.") {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"message": fd.contactSuccessMessage(r)}})
		return
	}
	if reason, blocked := fd.contactRateReason(r, email, now); blocked {
		fd.contactSpamBlock(r, reason)
		fd.setContactRetryAfter(w, r, reason)
		fd.writeAPIContactFailure(w, r, http.StatusTooManyRequests, "rate limited", true)
		return
	}
	if reason, blocked := fd.contactRecordAccepted(r, email, subject, message, now, true); blocked {
		fd.contactSpamBlock(r, reason)
		if reason == "duplicate" {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"message": fd.contactSuccessMessage(r)}})
			return
		}
		fd.setContactRetryAfter(w, r, reason)
		fd.writeAPIContactFailure(w, r, http.StatusTooManyRequests, "rate limited", true)
		return
	}
	fd.relayReportMessage(r.PostForm)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"message": fd.contactSuccessMessage(r)}})
}

func contactReportFieldDescriptors() []map[string]any {
	return []map[string]any{
		{"name": "type", "type": "enum", "required": true, "max_length": nil, "enum": contactReportTypes},
		{"name": "reported_url", "type": "url", "required": false, "max_length": 2048, "required_when": map[string]any{"field": "type", "in": []string{"abuse", "dmca"}}},
		{"name": "reason", "type": "enum", "required": false, "max_length": nil, "enum": contactAbuseReasons, "required_when": map[string]string{"field": "type", "equals": "abuse"}},
		{"name": "copyrighted_work", "type": "textarea", "required": false, "max_length": 2000, "required_when": map[string]string{"field": "type", "equals": "dmca"}},
		{"name": "good_faith_statement", "type": "checkbox", "required": false, "max_length": nil, "required_when": map[string]string{"field": "type", "equals": "dmca"}},
		{"name": "accuracy_statement", "type": "checkbox", "required": false, "max_length": nil, "required_when": map[string]string{"field": "type", "equals": "dmca"}},
		{"name": "signature", "type": "text", "required": false, "max_length": 100, "required_when": map[string]string{"field": "type", "equals": "dmca"}},
		{"name": "request_kind", "type": "enum", "required": false, "max_length": nil, "enum": contactPrivacyKinds, "required_when": map[string]string{"field": "type", "equals": "privacy"}},
	}
}

func (fd *frontendDeps) writeAPIContactFailure(w http.ResponseWriter, r *http.Request, status int, message string, refresh bool) {
	code := apperr.CodeValidationFailed
	if status == http.StatusTooManyRequests {
		code = apperr.CodeRateLimited
	} else if status == http.StatusServiceUnavailable {
		code = apperr.CodeMaintenance
	} else if status >= http.StatusInternalServerError {
		code = apperr.CodeServerError
	}
	apiErr := apperr.New(code)
	apiErr.HTTPStatus = status
	apiErr.Message = message
	if refresh {
		details := map[string]any{"form_token": fd.contactToken(time.Now())}
		challenge, err := fd.issueCaptcha(r)
		if err != nil {
			maintenanceErr := apperr.New(apperr.CodeMaintenance)
			apperr.SendError(w, maintenanceErr)
			return
		}
		details["captcha"] = challenge
		apiErr.Details = details
	}
	apperr.SendError(w, apiErr)
}

func (fd *frontendDeps) renderContactFailure(w http.ResponseWriter, r *http.Request, status int, data *contactPageData, message string) {
	data.Error = message
	data.FormToken = fd.contactToken(time.Now())
	challenge, err := fd.issueCaptcha(r)
	if err != nil {
		http.Error(w, t(r, "errors.maintenance"), http.StatusServiceUnavailable)
		return
	}
	data.Captcha = challenge
	_ = renderPage(w, status, "contact", *data)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.WriteHeader(status)
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	_ = encoder.Encode(value)
}

func setContactRetryAfter(w http.ResponseWriter, window string) {
	duration, err := time.ParseDuration(window)
	if err != nil || duration <= 0 {
		duration = time.Hour
	}
	seconds := int(duration.Seconds())
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
}

// relayReportMessage sends one accepted report to the role selected by its type.
// Delivery is best-effort; the SMTP layer never queues or logs the report body.
func (fd *frontendDeps) relayReportMessage(values url.Values) {
	if fd.notifier == nil {
		return
	}
	var to string
	role := "general"
	switch values.Get("type") {
	case "abuse", "dmca":
		role = "abuse"
		to = firstNonEmpty(fd.cfg.Server.Contact.Abuse.Email, fd.cfg.Server.Contact.General.Email, fd.cfg.Server.Contact.Admin.Email)
	case "privacy":
		to = firstNonEmpty(fd.cfg.Server.Contact.DPO.Email, fd.cfg.Server.Contact.General.Email, fd.cfg.Server.Contact.Admin.Email)
	}
	var body strings.Builder
	fmt.Fprintf(&body, "A %s report was submitted through the report form.\n\nFrom: %s <%s>\nSubject: %s\n",
		values.Get("type"), values.Get("name"), values.Get("email"), values.Get("subject"))
	for _, field := range []struct{ key, label string }{
		{"reported_url", "Reported URL"}, {"reason", "Reason"}, {"copyrighted_work", "Copyrighted work"},
		{"good_faith_statement", "Good-faith statement"}, {"accuracy_statement", "Accuracy statement"},
		{"signature", "Signature"}, {"request_kind", "Privacy request"},
	} {
		if value := values.Get(field.key); value != "" {
			fmt.Fprintf(&body, "%s: %s\n", field.label, value)
		}
	}
	fmt.Fprintf(&body, "\n%s\n", values.Get("message"))
	appName := strings.TrimSpace(fd.branding.load(fd.cfg).Branding.Title)
	if appName == "" {
		appName = "Shortner"
	}
	subject := "[" + appName + " contact] " + values.Get("subject")
	webhookSubject := "A " + values.Get("type") + " report was received"
	fd.notifier.DispatchWebhook(role, "contact.report_received", webhookSubject, webhookSubject+". Review it through the operator's configured secure workflow.", "warning", "")
	if to != "" && fd.notifier.Enabled() {
		_ = fd.notifier.SendRawReplyTo([]string{to}, values.Get("email"), subject, body.String())
	}
}

// consentCookieName is the granular cookie-consent cookie, per AI.md
// PART 16 "Cookie Consent Banner" -> "Implementation".
const consentCookieName = "cookie_consent"

// consentChoice is the JSON value stored in consentCookieName.
type consentChoice struct {
	Essential   bool  `json:"essential"`
	Preferences bool  `json:"preferences"`
	Analytics   bool  `json:"analytics"`
	Timestamp   int64 `json:"timestamp"`
}

// consentHandler handles the cookie-consent banner and preferences dialog.
// Both post a choice of accept, decline, or save.
func (fd *frontendDeps) consentHandler(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	previous := readConsent(r)
	previousSet := hasConsentCookie(r)
	choice := consentChoice{Essential: true, Timestamp: time.Now().Unix()}
	choiceAction := r.FormValue("choice")
	switch choiceAction {
	case "accept":
		choice.Preferences = fd.cfg.Server.Privacy.Cookies.PreferencesEnabled
		choice.Analytics = fd.cfg.Server.Privacy.Cookies.AnalyticsEnabled
	case "decline":
	case "save":
		// Every boolean source goes through config.IsTruthy, per AI.md
		// PART 5 "Boolean Parsing" — an unchecked box submits nothing,
		// which parses as false.
		choice.Preferences = config.IsTruthy(r.FormValue("consent_preferences")) && fd.cfg.Server.Privacy.Cookies.PreferencesEnabled
		choice.Analytics = config.IsTruthy(r.FormValue("consent_analytics")) && fd.cfg.Server.Privacy.Cookies.AnalyticsEnabled
	default:
		http.Error(w, t(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	if EssentialCookiesOnly(r) {
		choice.Preferences = false
		choice.Analytics = false
	}
	if choiceAction == "decline" || (previous.Preferences && !choice.Preferences) || (previous.Analytics && !choice.Analytics) {
		clearSiteData(w, fd.cfg, "consent_withdrawal")
	}

	raw, err := json.Marshal(choice)
	if err == nil {
		setConsentCookie(w, r, raw)
		fd.auditConsentChange(r, previous, choice, previousSet)
	}

	dest := r.FormValue("return_to")
	if dest == "" {
		dest = localRefererPath(r)
	}
	if !isSafeLocalRedirect(dest) {
		dest = "/"
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (fd *frontendDeps) auditConsentChange(r *http.Request, previous, next consentChoice, previousSet bool) {
	if fd.audit == nil || previousSet && previous.Essential == next.Essential && previous.Preferences == next.Preferences && previous.Analytics == next.Analytics {
		return
	}
	values := map[string]bool{}
	if previous.Essential != next.Essential {
		values["essential"] = next.Essential
	}
	if previous.Preferences != next.Preferences {
		values["preferences"] = next.Preferences
	}
	if previous.Analytics != next.Analytics {
		values["analytics"] = next.Analytics
	}
	if !previousSet {
		values["essential"] = next.Essential
		values["preferences"] = next.Preferences
		values["analytics"] = next.Analytics
	}
	actor := applog.Actor{Type: "anonymous"}
	if cookie, ok := ownerTokenCookie(r); ok && fd.ld != nil && fd.ld.sqlDB != nil {
		if security.CompareServerToken(cookie.Value, fd.configuredOperatorToken()) {
			actor.Type = "owner"
			actor.ID = "system"
		} else if token, err := db.LookupTokenForRateLimit(r.Context(), fd.ld.sqlDB, cookie.Value); err == nil && token.Kind == "primary" {
			actor.Type = "owner"
			actor.ID = token.OwnerID
		}
	}
	if fd.resolver != nil {
		actor.IP = fd.resolver.OverlayClientIdentity(r)
		if actor.IP == "" {
			actor.IP = fd.resolver.ResolveClientIP(r)
		}
	}
	_ = fd.audit.Write(applog.Entry{
		Time:     time.Now().UTC(),
		Event:    "compliance.consent_updated",
		Category: "compliance",
		Severity: applog.SeverityInfo,
		Actor:    actor,
		Details: map[string]any{
			"consent_type":   "cookie",
			"new_value":      values,
			"policy_version": fd.cfg.Server.Privacy.Consent.PolicyVersion,
		},
		Result: applog.ResultSuccess,
	})
}

// isSafeLocalRedirect reports whether dest is a same-site, path-only
// redirect target — rejecting scheme-bearing, protocol-relative
// ("//evil.com"), and backslash-disguised ("/\evil.com") targets that
// browsers or proxies could interpret as pointing off-site.
func isSafeLocalRedirect(dest string) bool {
	if dest == "" || !strings.HasPrefix(dest, "/") || strings.HasPrefix(dest, "//") || strings.HasPrefix(dest, "/\\") {
		return false
	}
	parsed, err := url.Parse(dest)
	if err != nil {
		return false
	}
	return parsed.Scheme == "" && parsed.Host == "" && strings.HasPrefix(parsed.Path, "/")
}

func (fd *frontendDeps) ccpaHandler(w http.ResponseWriter, r *http.Request) {
	if !fd.cfg.Server.Privacy.Data.Sold {
		sendError(w, r, apperr.New(apperr.CodeNotFound))
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, t(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
		cookie := &http.Cookie{Name: "ccpa_opt_out", Value: "true", Path: "/", MaxAge: preferenceCookieMaxAge, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(r)}
		if r.FormValue("choice") == "opt-in" {
			cookie.Value = ""
			cookie.MaxAge = -1
		} else if r.FormValue("choice") != "opt-out" {
			http.Error(w, t(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
		http.SetCookie(w, cookie)
		destination := localRefererPath(r)
		if destination == "" {
			destination = "/server/privacy#ccpa-opt-out"
		}
		http.Redirect(w, r, destination, http.StatusSeeOther)
		return
	}
	optedOut := false
	if cookie, err := r.Cookie("ccpa_opt_out"); err == nil && cookie.Value == "true" {
		optedOut = true
	}
	data := struct {
		Base     PageData
		OptedOut bool
	}{Base: fd.newPageData(r, requestCSRFToken(r, fd.cfg), t(r, "ccpa.do_not_sell"), fd.cfg.Server.Branding.Description), OptedOut: optedOut}
	_ = renderPage(w, http.StatusOK, "ccpa", data)
}

func localRefererPath(r *http.Request) string {
	if r == nil || r.Referer() == "" {
		return ""
	}
	ref, err := url.Parse(r.Referer())
	if err != nil || ref.User != nil || ref.Fragment != "" || strings.HasPrefix(ref.Path, "//") || strings.HasPrefix(ref.Path, "/\\") {
		return ""
	}
	if ref.IsAbs() && !strings.EqualFold(ref.Host, r.Host) {
		return ""
	}
	if !strings.HasPrefix(ref.Path, "/") {
		return ""
	}
	return ref.RequestURI()
}

// healthzPageData is the data bound to page/healthz.tmpl.
type healthzPageData struct {
	Base                  PageData
	Health                HealthResponse
	UptimeHuman           string
	TimestampHuman        string
	BuildDateHuman        string
	MaintenanceSinceHuman string
	LastAttemptHuman      string
	NextRetryHuman        string
	RequestsTotal         string
	Requests24h           string
	ActiveConns           string
}

// healthzHTMLHandler renders the HTML health page for browsers, per AI.md
// PART 16 "/server/ Frontend Routes" -> "/server/healthz | Health page
// (HTML)"; every other client type falls through to hd.healthHandler's
// existing JSON/text negotiation unchanged.
func (fd *frontendDeps) healthzHTMLHandler(hd *healthDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if detectClientType(r) != clientHTML {
			hd.healthHandler()(w, r)
			return
		}
		resp := hd.buildHealthResponse(r.Context())
		status := http.StatusOK
		if resp.Status == "unhealthy" || resp.Status == "maintenance" || resp.Status == "shutting_down" {
			status = http.StatusServiceUnavailable
		}
		data := healthzPageData{
			Base:           fd.newPageData(r, requestCSRFToken(r, fd.cfg), t(r, "health.title"), fd.cfg.Server.Branding.Description),
			Health:         resp,
			UptimeHuman:    formatHumanUptime(parseCompactUptime(resp.Uptime)),
			TimestampHuman: i18n.FormatTime(r, resp.Timestamp, langFromContext(r)),
			BuildDateHuman: formatRequestHealthTimestamp(r, resp.Build.Date, langFromContext(r)),
			RequestsTotal:  groupHealthCount(resp.Stats.RequestsTotal, langFromContext(r)),
			Requests24h:    groupHealthCount(resp.Stats.Requests24h, langFromContext(r)),
			ActiveConns:    groupHealthCount(int64(resp.Stats.ActiveConns), langFromContext(r)),
		}
		if resp.Maintenance != nil {
			data.MaintenanceSinceHuman = formatRequestHealthTimestamp(r, resp.Maintenance.Since, langFromContext(r))
			if resp.Maintenance.SelfHealing.LastAttempt != nil {
				data.LastAttemptHuman = i18n.FormatTime(r, *resp.Maintenance.SelfHealing.LastAttempt, langFromContext(r))
			}
			if resp.Maintenance.SelfHealing.NextAttempt != nil {
				data.NextRetryHuman = i18n.FormatTime(r, *resp.Maintenance.SelfHealing.NextAttempt, langFromContext(r))
			}
		}
		_ = renderPage(w, status, "healthz", data)
	}
}

func formatRequestHealthTimestamp(r *http.Request, value, lang string) string {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return value
	}
	return i18n.FormatTime(r, parsed, lang)
}

// statsPageData is the data bound to page/stats.tmpl.
type statsPageData struct {
	Base           PageData
	Stats          StatsResponse
	DestinationURL string
}

// statsHTMLHandler renders the HTML click-analytics page for browsers at
// GET /{slug}/stats, per AI.md PART 16 frontend-rules.md "Nested
// sub-resource pattern"; every other client type falls through to
// ld.statsHandler's existing JSON/text negotiation unchanged, reusing the
// exact same lookupLink/db.ClicksForLink/buildStatsResponse machinery
// rather than duplicating it.
func (fd *frontendDeps) statsHTMLHandler(ld *linkDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if detectClientType(r) != clientHTML {
			ld.statsHandler(w, r)
			return
		}

		slug := chi.URLParam(r, "slug")
		link, err := lookupLink(r.Context(), ld.sqlDB, slug)
		if err != nil {
			sendError(w, r, mapLookupErr(err))
			return
		}
		if ld.contentRestricted(r, link.ID) {
			sendError(w, r, apperr.New(apperr.CodeForbidden))
			return
		}
		if redirectCanonicalSlug(w, r, ld, slug, "/stats", link) {
			return
		}
		clicks, err := db.ClicksForLink(r.Context(), ld.sqlDB, link.ID, statsMaxRows)
		if err != nil {
			sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
			return
		}
		resp := buildStatsResponse(link, clicks)
		for i := range resp.TimeSeries {
			if day, err := time.Parse("2006-01-02", resp.TimeSeries[i].Date); err == nil {
				resp.TimeSeries[i].Date = i18n.FormatDateInZone(day, langFromContext(r))
			}
		}
		for i := range resp.Recent {
			if stamp, err := time.Parse(time.RFC3339, resp.Recent[i].Timestamp); err == nil {
				resp.Recent[i].Timestamp = i18n.FormatTime(r, stamp, langFromContext(r))
			}
		}
		data := statsPageData{
			Base:           fd.newPageData(r, requestCSRFToken(r, fd.cfg), tf(r, "stats.title_short", map[string]string{"code": resp.ShortCode}), fd.cfg.Server.Branding.Description),
			Stats:          resp,
			DestinationURL: link.DestinationURL,
		}
		_ = renderPage(w, http.StatusOK, "stats", data)
	}
}

// listPageData is the data bound to page/list.tmpl.
type listPageData struct {
	Base         PageData
	Links        []LinkResponse
	Pagination   paginationResponse
	Query        string
	Expiry       string
	ExpiryLabel  string
	Sort         string
	Limit        int
	FilterCount  int
	HasQuery     bool
	HasExpiry    bool
	HasFilters   bool
	QueryTagURL  string
	ExpiryTagURL string
	ResetURL     string
	PrevURL      string
	NextURL      string
	PrevPage     int
	NextPage     int
	HasPrev      bool
	HasNext      bool
}

// listHTMLHandler renders the public, paginated "all created links" page at
// GET /list, per IDEA.md "Endpoints": "List all created links (public,
// paginated)" — every client type gets the same page, since this is a
// browse page, not a resource with its own JSON/text representations
// distinct from the JSON API's GET /api/{api_version}/links (which
// non-browser clients should use directly).
func (fd *frontendDeps) listHTMLHandler(ld *linkDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if detectClientType(r) != clientHTML {
			ld.listLinksHandler(w, r)
			return
		}

		page, limit := parsePagination(r)
		query, expiry, sortBy := parseLinkListOptions(r)
		resp, err := ld.buildListLinksResponse(r.Context(), r, page, limit)
		if err != nil {
			sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
			return
		}
		links := append([]LinkResponse(nil), resp.Data...)
		for i := range links {
			if createdAt, err := time.Parse(time.RFC3339, links[i].CreatedAt); err == nil {
				links[i].CreatedAt = i18n.FormatTime(r, createdAt, langFromContext(r))
			}
			if links[i].ExpiresAt != nil {
				if expiresAt, err := time.Parse(time.RFC3339, *links[i].ExpiresAt); err == nil {
					formatted := i18n.FormatTime(r, expiresAt, langFromContext(r))
					links[i].ExpiresAt = &formatted
				}
			}
		}
		filterCount := 0
		if expiry != "" {
			filterCount++
		}
		queryURL := func(targetPage int, includeQuery, includeExpiry bool) string {
			values := url.Values{}
			if targetPage > 1 {
				values.Set("page", strconv.Itoa(targetPage))
			}
			if limit != defaultPageLimit {
				values.Set("limit", strconv.Itoa(limit))
			}
			if includeQuery && query != "" {
				values.Set("q", query)
			}
			if includeExpiry && expiry != "" {
				values.Set("expiry", expiry)
			}
			if sortBy != "newest" {
				values.Set("sort", sortBy)
			}
			encoded := values.Encode()
			if encoded != "" {
				return "/list?" + encoded
			}
			return "/list"
		}

		data := listPageData{
			Base:         fd.newPageData(r, requestCSRFToken(r, fd.cfg), t(r, "list.title"), fd.cfg.Server.Branding.Description),
			Links:        links,
			Pagination:   resp.Pagination,
			Query:        query,
			Expiry:       expiry,
			ExpiryLabel:  t(r, "list.expiry_"+map[string]string{"active": "active", "expired": "expired", "never": "never"}[expiry]),
			Sort:         sortBy,
			Limit:        limit,
			FilterCount:  filterCount,
			HasQuery:     query != "",
			HasExpiry:    expiry != "",
			HasFilters:   query != "" || expiry != "",
			QueryTagURL:  queryURL(1, false, true),
			ExpiryTagURL: queryURL(1, true, false),
			ResetURL:     "/list",
			PrevURL:      queryURL(page-1, true, true),
			NextURL:      queryURL(page+1, true, true),
			PrevPage:     page - 1,
			NextPage:     page + 1,
			HasPrev:      page > 1,
			HasNext:      page < resp.Pagination.Pages,
		}
		_ = renderPage(w, http.StatusOK, "list", data)
	}
}

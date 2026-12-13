package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/apimgr/shortner/src/apperr"
	"github.com/apimgr/shortner/src/common/i18n"
)

const preferenceCookieMaxAge = 31536000

var preferenceKeyPattern = regexp.MustCompile(`^shortner_pref_[a-z][a-z0-9_]{0,63}$`)

type preferenceSnapshot struct {
	Theme         string            `json:"theme"`
	Lang          string            `json:"lang"`
	LangAutomatic bool              `json:"-"`
	LangName      string            `json:"-"`
	Prefs         map[string]string `json:"prefs"`
	URL           string            `json:"url,omitempty"`
	Code          string            `json:"code,omitempty"`
}

type preferencePageData struct {
	Base        PageData
	State       preferenceSnapshot
	Preferences bool
	Analytics   bool
	CCPA        bool
	ShowCCPA    bool
	CancelURL   string
	MorePages   []preferenceHubEntry
}

type preferenceApplyResult struct {
	State           preferenceSnapshot
	Applied         []string
	Ignored         []string
	Valid           int
	ConsentRequired bool
}

type preferenceAPIResponse struct {
	Theme           string            `json:"theme"`
	Lang            string            `json:"lang"`
	Prefs           map[string]string `json:"prefs"`
	Applied         []string          `json:"applied"`
	Ignored         []string          `json:"ignored"`
	ConsentRequired bool              `json:"consent_required,omitempty"`
}

func (fd *frontendDeps) preferencesHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		fd.savePreferences(w, r)
		return
	}
	fd.renderPreferences(w, r, http.StatusOK)
}

func (fd *frontendDeps) renderPreferences(w http.ResponseWriter, r *http.Request, status int) {
	state := readPreferences(r, fd.defaultLanguage())
	if lang := langFromContext(r); lang != "" {
		state.Lang = lang
		state.LangName = i18n.MetaFor(lang).NativeName
	}
	consent := readConsent(r)
	if !fd.cfg.Server.Privacy.Cookies.Preferences.Enabled {
		consent.Preferences = false
	}
	data := preferencePageData{
		Base:        fd.newPageData(r, requestCSRFToken(r, fd.cfg), t(r, "common.preferences"), fd.cfg.Server.Branding.Description),
		State:       state,
		Preferences: consent.Preferences, Analytics: consent.Analytics,
		CCPA: hasCCPAOptOut(r), ShowCCPA: fd.cfg.Server.Privacy.Data.Sold,
		CancelURL: preferenceRedirectTarget(r.URL.Query().Get("redirect"), r.Referer(), r),
		MorePages: registeredPreferencePages(fd.cfg, langFromContext(r)),
	}
	if err := renderPage(w, status, "preferences", data); err != nil {
		sendError(w, r, apperr.New(apperr.CodeServerError))
	}
}

func (fd *frontendDeps) savePreferences(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, preferenceRedirectTarget("", r.Referer(), r), http.StatusSeeOther)
		return
	}
	if r.FormValue("action") == "reset" {
		resetPreferenceCookies(w, preferenceRequest(r, fd.resolver))
		clearSiteData(w, fd.cfg, "consent_withdrawal")
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, preferenceRedirectTarget(r.FormValue("redirect"), r.Referer(), r), http.StatusSeeOther)
		return
	}
	values := cloneValues(r.Form)
	secureRequest := preferenceRequest(r, fd.resolver)
	if r.FormValue("consent_form") == "1" {
		secureRequest = preferenceRequestWithPreferenceConsent(secureRequest, lastValue(values, "consent_preferences") == "on" && fd.cfg.Server.Privacy.Cookies.Preferences.Enabled)
	}
	if !isThemeOnlyPost(values) {
		result := applyPreferences(w, secureRequest, values, fd.defaultLanguage())
		if r.FormValue("consent_form") == "1" {
			fd.applyConsentPreferences(w, secureRequest, values, fd.cfg.Server.Privacy.Cookies.Analytics.Enabled, fd.cfg.Server.Privacy.Data.Sold)
		}
		if result.ConsentRequired {
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, withConsentRequired(preferenceRedirectTarget(r.FormValue("redirect"), r.Referer(), r)), http.StatusSeeOther)
			return
		}
	} else if theme := values.Get("theme"); isValidTheme(theme) {
		if readConsent(secureRequest).Preferences {
			setPreferenceCookie(w, secureRequest, "theme", theme)
		} else {
			w.Header().Set("Cache-Control", "no-store")
			target := withConsentRequired(preferenceRedirectTarget(r.FormValue("redirect"), r.Referer(), r))
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, preferenceRedirectTarget(r.FormValue("redirect"), r.Referer(), r), http.StatusSeeOther)
}

func (fd *frontendDeps) preferenceAPISnapshotHandler(w http.ResponseWriter, r *http.Request) {
	state := readPreferences(r, fd.defaultLanguage())
	w.Header().Set("Cache-Control", "no-store")
	apperr.SendOK(w, state)
}

func (fd *frontendDeps) preferenceAPISaveHandler(w http.ResponseWriter, r *http.Request) {
	values := make(url.Values)
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var input map[string]any
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&input); err != nil {
			sendError(w, r, requestBodyDecodeError(err))
			return
		}
		for key, value := range input {
			if str, ok := value.(string); ok {
				values.Set(key, str)
			} else {
				values.Set(key, "")
			}
		}
	} else if err := r.ParseForm(); err == nil {
		values = cloneValues(r.Form)
	}
	result := applyPreferences(w, preferenceRequest(r, fd.resolver), values, fd.defaultLanguage())
	if result.Valid == 0 && len(values) > 0 {
		sendError(w, r, apperr.New(apperr.CodeValidationFailed))
		return
	}
	response := preferenceAPIResponse{result.State.Theme, result.State.Lang, result.State.Prefs, result.Applied, result.Ignored, result.ConsentRequired}
	w.Header().Set("Cache-Control", "no-store")
	apperr.SendOK(w, response)
}

func (fd *frontendDeps) preferenceExport(r *http.Request, state preferenceSnapshot) (string, string) {
	query := canonicalPreferenceQuery(state)
	code := base64.RawURLEncoding.EncodeToString([]byte(query))
	path := "/server/preferences/sync/import?" + query
	if fd.resolver != nil {
		proto, host, _ := fd.resolver.GetURLVars(r)
		if host != "" && (proto == "http" || proto == "https") {
			return fd.resolver.BuildURL(r, path), code
		}
	}
	return "", code
}

func readPreferences(r *http.Request, configuredDefault ...string) preferenceSnapshot {
	theme := "dark"
	consented := readConsent(r).Preferences
	if cookie, err := r.Cookie("theme"); consented && err == nil && isValidTheme(cookie.Value) {
		theme = cookie.Value
	}
	defaultLang := preferenceDefaultLanguage(configuredDefault)
	languageRequest := r
	if !consented {
		languageRequest = r.Clone(r.Context())
		languageRequest.Header = r.Header.Clone()
		var kept []string
		for _, cookie := range r.Cookies() {
			if cookie.Name != i18n.CookieName {
				kept = append(kept, cookie.Name+"="+cookie.Value)
			}
		}
		languageRequest.Header.Del("Cookie")
		if len(kept) > 0 {
			languageRequest.Header.Set("Cookie", strings.Join(kept, "; "))
		}
	}
	lang := i18n.LangFromRequest(languageRequest, i18n.CookieName, defaultLang)
	automatic := i18n.QueryLang(r) == ""
	if cookie, err := r.Cookie(i18n.CookieName); consented && err == nil && i18n.QueryLang(r) == "" && r.URL.Query().Get("lang") == "" {
		if normalizePreferenceLang(cookie.Value) != "" {
			automatic = false
		}
	}
	prefs := map[string]string{}
	for _, cookie := range r.Cookies() {
		if consented && preferenceKeyPattern.MatchString(cookie.Name) && validPreferenceValue(cookie.Value) {
			prefs[strings.TrimPrefix(cookie.Name, "shortner_pref_")] = cookie.Value
		}
	}
	return preferenceSnapshot{Theme: theme, Lang: lang, LangAutomatic: automatic, LangName: i18n.MetaFor(lang).NativeName, Prefs: prefs}
}

func applyPreferences(w http.ResponseWriter, r *http.Request, values url.Values, configuredDefault ...string) preferenceApplyResult {
	result := preferenceApplyResult{Applied: []string{}, Ignored: []string{}}
	keys := sortedQueryKeys(values)
	if len(keys) > 32 {
		keys = keys[:32]
	}
	type acceptedPreference struct {
		key, name, value string
	}
	var accepted []acceptedPreference
	for _, key := range keys {
		if isPreferenceControl(key) {
			continue
		}
		value := ""
		if len(values[key]) > 0 {
			value = values[key][0]
		}
		name, canonical, ok := validatePreference(key, value)
		if !ok {
			result.Ignored = append(result.Ignored, key)
			continue
		}
		accepted = append(accepted, acceptedPreference{key: key, name: name, value: canonical})
	}
	result.Valid = len(accepted)
	if len(accepted) > 0 && EssentialCookiesOnly(r) {
		for _, item := range accepted {
			result.Ignored = append(result.Ignored, item.key)
		}
		result.State = readPreferences(r, configuredDefault...)
	} else if len(accepted) > 0 && !readConsent(r).Preferences {
		result.ConsentRequired = true
		for _, item := range accepted {
			result.Ignored = append(result.Ignored, item.key)
		}
		result.State = readPreferences(r, configuredDefault...)
	} else {
		for _, item := range accepted {
			if item.name == "lang" && item.value == "auto" {
				expirePreferenceCookie(w, r, i18n.CookieName)
			} else {
				setPreferenceCookie(w, r, item.name, item.value)
			}
			result.Applied = append(result.Applied, item.key)
		}
		result.State = readPreferencesWithValues(r, values, configuredDefault...)
	}
	sort.Strings(result.Applied)
	sort.Strings(result.Ignored)
	return result
}

func withConsentRequired(target string) string {
	parsed, err := url.Parse(target)
	if err != nil || parsed.IsAbs() || parsed.Host != "" {
		parsed = &url.URL{Path: "/"}
	}
	query := parsed.Query()
	query.Set("consent_required", "1")
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func preferenceRequestWithPreferenceConsent(r *http.Request, granted bool) *http.Request {
	clone := r.Clone(r.Context())
	clone.Header = r.Header.Clone()
	var kept []string
	for _, cookie := range r.Cookies() {
		if cookie.Name != consentCookieName {
			kept = append(kept, cookie.Name+"="+cookie.Value)
		}
	}
	if granted {
		choice := consentChoice{Essential: true, Preferences: true}
		raw, _ := json.Marshal(choice)
		kept = append(kept, consentCookieName+"="+url.PathEscape(string(raw)))
	}
	clone.Header.Del("Cookie")
	if len(kept) > 0 {
		clone.Header.Set("Cookie", strings.Join(kept, "; "))
	}
	return clone
}

func readPreferencesWithValues(r *http.Request, values url.Values, configuredDefault ...string) preferenceSnapshot {
	state := readPreferences(r, configuredDefault...)
	if value := values.Get("theme"); isValidTheme(value) {
		state.Theme = value
	}
	if value := values.Get("lang"); value != "" {
		if value == "auto" {
			state.LangAutomatic = true
			state.Lang = i18n.FromAcceptLanguage(r.Header.Get("Accept-Language"))
			if state.Lang == "" {
				state.Lang = preferenceDefaultLanguage(configuredDefault)
			}
		} else if lang := normalizePreferenceLang(value); lang != "" {
			state.Lang = lang
			state.LangAutomatic = false
		}
	}
	state.LangName = i18n.MetaFor(state.Lang).NativeName
	for key, value := range values {
		if preferenceKeyPattern.MatchString(key) && len(value) > 0 && validPreferenceValue(value[0]) {
			state.Prefs[strings.TrimPrefix(key, "shortner_pref_")] = value[0]
		}
	}
	return state
}

func preferenceDefaultLanguage(configured []string) string {
	if len(configured) > 0 {
		if normalized := normalizePreferenceLang(configured[0]); normalized != "" {
			return normalized
		}
	}
	return i18n.DefaultLanguage
}

func (fd *frontendDeps) defaultLanguage() string {
	if fd == nil || fd.cfg == nil {
		return ""
	}
	return fd.cfg.Server.I18N.DefaultLanguage
}

func validatePreference(key, value string) (string, string, bool) {
	switch key {
	case "theme":
		return key, value, isValidTheme(value)
	case "lang":
		if value == "auto" {
			return key, value, true
		}
		lang := normalizePreferenceLang(value)
		return key, lang, lang != ""
	default:
		return key, value, preferenceKeyPattern.MatchString(key) && validPreferenceValue(value)
	}
}

func normalizePreferenceLang(value string) string {
	value = strings.TrimSpace(value)
	if i18n.IsSupported(value) {
		return i18n.Normalize(value)
	}
	if i := strings.IndexAny(value, "-_"); i > 0 && i18n.IsSupported(value[:i]) {
		return i18n.Normalize(value[:i])
	}
	return ""
}

func validPreferenceValue(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for _, r := range value {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', strings.ContainsRune("_.-", r):
		default:
			return false
		}
	}
	return true
}

func setPreferenceCookie(w http.ResponseWriter, r *http.Request, name, value string) {
	if EssentialCookiesOnly(r) {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: preferenceCookieMaxAge, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(r)})
}

func expirePreferenceCookie(w http.ResponseWriter, r *http.Request, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(r)})
}

func canonicalPreferenceQuery(state preferenceSnapshot) string {
	values := url.Values{}
	values.Set("theme", state.Theme)
	values.Set("lang", state.Lang)
	for key, value := range state.Prefs {
		if preferenceKeyPattern.MatchString("shortner_pref_"+key) && validPreferenceValue(value) {
			values.Set("shortner_pref_"+key, value)
		}
	}
	return values.Encode()
}

func decodePreferenceCode(code string) url.Values {
	code = strings.TrimSpace(code)
	if len(code) > 2048 {
		return url.Values{}
	}
	if i := strings.Index(code, "?"); i >= 0 {
		code = code[i+1:]
	}
	if strings.Contains(strings.TrimRight(code, "="), "=") {
		values, err := url.ParseQuery(code)
		if err != nil {
			return url.Values{}
		}
		return values
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(code, "="))
	if err != nil {
		return url.Values{}
	}
	values, err := url.ParseQuery(string(decoded))
	if err != nil {
		return url.Values{}
	}
	return values
}

func safePreferenceRedirect(redirect, referer string) string {
	for _, candidate := range []string{redirect, referer} {
		if candidate == "" || strings.ContainsAny(candidate, "\r\n") {
			continue
		}
		if !isSafeLocalRedirect(candidate) || strings.HasPrefix(candidate, "/server/preferences/sync/import") || candidate == "/server/preferences/sync" || candidate == "/server/preferences" {
			continue
		}
		return candidate
	}
	return "/"
}

func sortedQueryKeys(values url.Values) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func cloneValues(values url.Values) url.Values {
	copy := make(url.Values, len(values))
	for key, entries := range values {
		copy[key] = append([]string(nil), entries...)
	}
	return copy
}

func isPreferenceControl(key string) bool {
	switch key {
	case "csrf_token", "code", "redirect", "action", "consent_form", "consent_preferences", "consent_analytics", "ccpa_opt_out":
		return true
	default:
		return false
	}
}

func isThemeOnlyPost(values url.Values) bool {
	for key := range values {
		if key != "theme" && key != "csrf_token" && key != "redirect" {
			return false
		}
	}
	return true
}

func readConsent(r *http.Request) consentChoice {
	if cookie, err := r.Cookie(consentCookieName); err == nil {
		if raw, err := url.PathUnescape(cookie.Value); err == nil {
			var choice consentChoice
			if json.Unmarshal([]byte(raw), &choice) == nil {
				choice.Essential = true
				return choice
			}
		}
	}
	return consentChoice{Essential: true}
}

func hasCCPAOptOut(r *http.Request) bool {
	cookie, err := r.Cookie("ccpa_opt_out")
	return err == nil && cookie.Value == "true"
}

func (fd *frontendDeps) applyConsentPreferences(w http.ResponseWriter, r *http.Request, values url.Values, analyticsEnabled, ccpaEnabled bool) {
	previous := readConsent(r)
	previousSet := hasConsentCookie(r)
	choice := consentChoice{Essential: true, Preferences: lastValue(values, "consent_preferences") == "on" && fd.cfg.Server.Privacy.Cookies.Preferences.Enabled, Analytics: lastValue(values, "consent_analytics") == "on" && analyticsEnabled, Timestamp: time.Now().Unix()}
	if EssentialCookiesOnly(r) {
		choice.Preferences = false
		choice.Analytics = false
	}
	if (!choice.Preferences && !choice.Analytics) || (previous.Preferences && !choice.Preferences) || (previous.Analytics && !choice.Analytics) {
		clearSiteData(w, fd.cfg, "consent_withdrawal")
	}
	raw, err := json.Marshal(choice)
	if err == nil {
		setConsentCookie(w, r, raw)
		fd.auditConsentChange(r, previous, choice, previousSet)
	}
	if ccpaEnabled && lastValue(values, "ccpa_opt_out") == "on" {
		http.SetCookie(w, &http.Cookie{Name: "ccpa_opt_out", Value: "true", Path: "/", MaxAge: preferenceCookieMaxAge, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(r)})
	} else if ccpaEnabled {
		deletePreferenceCookie(w, r, "ccpa_opt_out")
	}
}

func lastValue(values url.Values, key string) string {
	items := values[key]
	if len(items) == 0 {
		return ""
	}
	return items[len(items)-1]
}

func setConsentCookie(w http.ResponseWriter, r *http.Request, raw []byte) {
	http.SetCookie(w, &http.Cookie{Name: consentCookieName, Value: url.PathEscape(string(raw)), Path: "/", MaxAge: preferenceCookieMaxAge, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(r)})
}

func requestIsHTTPS(r *http.Request) bool {
	trusted, _ := r.Context().Value(preferenceSecureContextKey{}).(bool)
	return r.TLS != nil || trusted
}

type preferenceSecureContextKey struct{}

func preferenceRequest(r *http.Request, resolver *ProxyResolver) *http.Request {
	secure := r.TLS != nil
	if resolver != nil {
		proto, _, _ := resolver.GetURLVars(r)
		secure = secure || proto == "https"
	}
	return r.WithContext(context.WithValue(r.Context(), preferenceSecureContextKey{}, secure))
}

func resetPreferenceCookies(w http.ResponseWriter, r *http.Request) {
	for _, name := range []string{"theme", i18n.CookieName, consentCookieName, "ccpa_opt_out", "shortner_build", "dismissed_announcements"} {
		deletePreferenceCookie(w, r, name)
	}
	for _, cookie := range r.Cookies() {
		if preferenceKeyPattern.MatchString(cookie.Name) || cookie.Name == "shortner_build" {
			deletePreferenceCookie(w, r, cookie.Name)
		}
	}
}

func deletePreferenceCookie(w http.ResponseWriter, r *http.Request, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(r)})
}

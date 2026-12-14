package i18n

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestIsSupported(t *testing.T) {
	for _, lang := range []string{"en", "es", "zh", "fr", "ar", "de", "it", "ja", "EN", " fr ", "es-MX"} {
		if !IsSupported(lang) {
			t.Errorf("IsSupported(%q) = false, want true", lang)
		}
	}
	for _, lang := range []string{"", "kl", "not-a-language"} {
		if IsSupported(lang) {
			t.Errorf("IsSupported(%q) = true, want false", lang)
		}
	}
}

var interpolationToken = regexp.MustCompile(`\{[a-z_][a-z0-9_]*\}`)

// TestLocaleFilesMatchRegistry ensures the runtime language list and the
// embedded locale files are exactly the set declared by the registry.
func TestLocaleFilesMatchRegistry(t *testing.T) {
	if len(localeRegistry) != len(catalog) || len(localeRegistry) < 6 {
		t.Fatalf("registry has %d entries and catalog has %d locales; want the same set and at least six", len(localeRegistry), len(catalog))
	}
	entries, err := localeFS.ReadDir("locales")
	if err != nil {
		t.Fatalf("read embedded locale directory: %v", err)
	}
	actualFiles := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") {
			actualFiles = append(actualFiles, strings.TrimSuffix(entry.Name(), ".json"))
		}
	}
	expectedFiles := make([]string, 0, len(localeRegistry))
	for _, spec := range localeRegistry {
		expectedFiles = append(expectedFiles, spec.code)
	}
	sort.Strings(actualFiles)
	sort.Strings(expectedFiles)
	if strings.Join(actualFiles, "\n") != strings.Join(expectedFiles, "\n") {
		t.Fatalf("embedded locale files = %v, want registry files %v", actualFiles, expectedFiles)
	}
	for _, spec := range localeRegistry {
		if _, ok := catalog[spec.code]; !ok {
			t.Errorf("registry locale %q has no embedded catalog", spec.code)
		}
		raw, err := localeFS.ReadFile("locales/" + spec.code + ".json")
		if err != nil {
			t.Errorf("read locale %q: %v", spec.code, err)
			continue
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Errorf("locale %q is invalid JSON: %v", spec.code, err)
			continue
		}
		flat := map[string]string{}
		flatten("", doc, flat)
		meta := metaFrom(spec.code, flat)
		if meta.Language != spec.code || meta.Name != spec.name || meta.NativeName != spec.nativeName || meta.Direction != spec.direction {
			t.Errorf("locale %q metadata does not match registry: %+v", spec.code, meta)
		}
		for key, want := range map[string]string{
			"meta.language":    spec.code,
			"meta.name":        spec.name,
			"meta.native_name": spec.nativeName,
			"meta.direction":   spec.direction,
		} {
			if got := flat[key]; got != want {
				t.Errorf("locale %q metadata %s = %q, want %q", spec.code, key, got, want)
			}
		}
	}
}

// TestLocaleCatalogParity compares message keys and interpolation tokens with
// English while allowing the language-specific categories of plural messages.
func TestLocaleCatalogParity(t *testing.T) {
	base := messageKeys(catalog[DefaultLanguage])
	pluralBases := make(map[string]map[string]string)
	for key, value := range catalog[DefaultLanguage] {
		if !strings.HasPrefix(key, "plurals.") || strings.Count(key, ".") != 2 {
			continue
		}
		baseKey := key[:strings.LastIndexByte(key, '.')]
		if pluralBases[baseKey] == nil {
			pluralBases[baseKey] = make(map[string]string)
		}
		pluralBases[baseKey][key[strings.LastIndexByte(key, '.')+1:]] = value
	}
	for _, code := range Codes() {
		got := messageKeys(catalog[code])
		if strings.Join(base, "\n") != strings.Join(got, "\n") {
			t.Errorf("locale %q message keys differ from English", code)
		}
		for key, source := range catalog[DefaultLanguage] {
			if strings.HasPrefix(key, "plurals.") {
				continue
			}
			if source == "" {
				t.Errorf("English key %q is empty", key)
			}
			translated, ok := catalog[code][key]
			if !ok {
				continue
			}
			if translated == "" {
				t.Errorf("locale %q key %q is empty", code, key)
			}
			if !sameTokens(interpolationToken.FindAllString(source, -1), interpolationToken.FindAllString(translated, -1)) {
				t.Errorf("locale %q key %q has different interpolation tokens", code, key)
			}
		}
		for baseKey, sourceCategories := range pluralBases {
			var sourceTokens []string
			for category, source := range sourceCategories {
				if source == "" {
					t.Errorf("English plural key %q.%s is empty", baseKey, category)
				}
				tokens := withoutCountTokens(interpolationToken.FindAllString(source, -1))
				if sourceTokens == nil {
					sourceTokens = tokens
				} else if !sameTokens(sourceTokens, tokens) {
					t.Errorf("English plural message %q has different non-count placeholders across categories", baseKey)
				}
			}
			foundCategory := false
			for key, translated := range catalog[code] {
				if !strings.HasPrefix(key, baseKey+".") {
					continue
				}
				foundCategory = true
				if translated == "" {
					t.Errorf("locale %q plural key %q is empty", code, key)
				}
				translatedTokens := withoutCountTokens(interpolationToken.FindAllString(translated, -1))
				if !sameTokens(sourceTokens, translatedTokens) {
					t.Errorf("locale %q plural key %q has different non-count interpolation tokens", code, key)
				}
			}
			if !foundCategory {
				t.Errorf("locale %q plural message %q has no categories", code, baseKey)
			}
		}
	}
}

func withoutCountTokens(tokens []string) []string {
	out := make([]string, 0, len(tokens))
	for _, token := range tokens {
		if token != "{count}" {
			out = append(out, token)
		}
	}
	return out
}

func TestPrivacyRetentionDisclosureIncludesSpecifiedPeriods(t *testing.T) {
	wants := map[string][]string{
		"ar": {"30 يومًا", "12 شهرًا", "التحليلات مجهولة الهوية"},
		"de": {"30 Tage", "12 Monate", "Anonymisierte Analysedaten"},
		"en": {"30 days", "12 months", "Anonymized analytics data"},
		"es": {"30 días", "12 meses", "datos analíticos anonimizados"},
		"fr": {"30 jours", "12 mois", "données analytiques anonymisées"},
		"it": {"30 giorni", "12 mesi", "dati analitici anonimizzati"},
		"ja": {"30日", "12か月", "匿名化された分析データ"},
		"zh": {"30 天", "12 个月", "匿名化分析数据"},
	}
	for language, fragments := range wants {
		text := Translate(language, "privacy.retention.period")
		for _, fragment := range fragments {
			if !strings.Contains(text, fragment) {
				t.Errorf("privacy.retention.period for %s = %q, missing %q", language, text, fragment)
			}
		}
	}
}

func TestPrivacyCookieDescriptionsExistInEveryLocale(t *testing.T) {
	keys := []string{
		"privacy.cookies.essential",
		"privacy.cookies.preferences",
		"privacy.cookies.analytics",
		"privacy.cookies.analytics_suffix_sold",
		"privacy.cookies.analytics_suffix_not_sold",
	}
	for _, code := range Codes() {
		for _, key := range keys {
			if value := catalog[code][key]; value == "" || value == key {
				t.Errorf("locale %q key %q = %q, want a translated description", code, key, value)
			}
		}
	}
}

// TestLocalepluralCategories checks each plural message against its
// registry-defined CLDR categories. An explicit zero category is optional.
func TestLocalepluralCategories(t *testing.T) {
	for _, spec := range localeRegistry {
		for key := range catalog[spec.code] {
			if !strings.HasPrefix(key, "plurals.") || strings.Count(key, ".") != 2 {
				continue
			}
			category := key[strings.LastIndexByte(key, '.')+1:]
			if !contains(spec.pluralCategories, category) && category != "zero" {
				t.Errorf("locale %q plural key %q has unregistered category", spec.code, key)
			}
		}
		for key := range catalog[DefaultLanguage] {
			if !strings.HasPrefix(key, "plurals.") || strings.Count(key, ".") != 2 {
				continue
			}
			base := key[:strings.LastIndexByte(key, '.')]
			for _, category := range spec.pluralCategories {
				if _, ok := catalog[spec.code][base+"."+category]; !ok {
					t.Errorf("locale %q is missing plural category %q for %q", spec.code, category, base)
				}
			}
		}
	}
}

func messageKeys(flat map[string]string) []string {
	keys := make([]string, 0, len(flat))
	for key := range flat {
		if strings.HasPrefix(key, "plurals.") {
			if i := strings.LastIndexByte(key, '.'); i > len("plurals.") {
				key = key[:i]
			}
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	unique := keys[:0]
	for _, key := range keys {
		if len(unique) == 0 || unique[len(unique)-1] != key {
			unique = append(unique, key)
		}
	}
	return unique
}

func sameTokens(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	sort.Strings(a)
	sort.Strings(b)
	return strings.Join(a, "\n") == strings.Join(b, "\n")
}

func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func TestTranslate(t *testing.T) {
	if got := Translate("en", "common.close"); got == "" || got == "common.close" {
		t.Fatalf("Translate(en, common.close) = %q, want a real translation", got)
	}
	// Every supported language must carry its own value for a core key.
	for _, lang := range Codes() {
		if got := Translate(lang, "common.close"); got == "" {
			t.Errorf("Translate(%q, common.close) is empty", lang)
		}
	}
}

// TestTranslateFallsBackToEnglish covers both fallback paths AI.md PART 30
// requires: an unsupported language silently uses English, and a key that
// exists nowhere is returned verbatim instead of erroring.
func TestTranslateFallsBackToEnglish(t *testing.T) {
	if got, want := Translate("kl", "common.close"), Translate("en", "common.close"); got != want {
		t.Errorf("Translate(kl, common.close) = %q, want English %q", got, want)
	}
	spanish := catalog["es"]["common.close"]
	delete(catalog["es"], "common.close")
	if got, want := Translate("es", "common.close"), Translate("en", "common.close"); got != want {
		t.Errorf("Translate(es, missing active key) = %q, want English %q", got, want)
	}
	catalog["es"]["common.close"] = spanish
	if got := Translate("es", "no.such.key.anywhere"); got != "no.such.key.anywhere" {
		t.Errorf("Translate(es, missing) = %q, want the key itself", got)
	}
}

func TestLoadCatalogFallsBackForCorruptAndMissingLocales(t *testing.T) {
	filesystem := fstest.MapFS{
		"locales/en.json": &fstest.MapFile{Data: []byte(`{"meta":{"language":"en","name":"English","native_name":"English","direction":"ltr","version":"1"},"common":{"save":"Save"}}`)},
		"locales/es.json": &fstest.MapFile{Data: []byte("not-json")},
	}
	loaded, loadedMeta, loadedCodes := loadCatalog(filesystem)
	for _, lang := range []string{"es", "fr", "ja"} {
		if got := loaded[lang]["common.save"]; got != "Save" {
			t.Errorf("fallback catalog %q common.save = %q, want English Save", lang, got)
		}
	}
	if got := loadedMeta["ar"].Direction; got != "rtl" {
		t.Errorf("fallback Arabic direction = %q, want rtl", got)
	}
	if len(loadedCodes) != len(localeRegistry) {
		t.Errorf("loaded locale count = %d, want %d", len(loadedCodes), len(localeRegistry))
	}
}

func TestTranslateFormat(t *testing.T) {
	got := TranslateFormat("en", "cli.running_pid", map[string]string{
		"project_name": "shortner",
		"pid":          "1234",
	})
	if !strings.Contains(got, "shortner") || !strings.Contains(got, "1234") {
		t.Errorf("TranslateFormat() = %q, want both values substituted", got)
	}
	if strings.Contains(got, "{") {
		t.Errorf("TranslateFormat() = %q, want no leftover placeholders", got)
	}
}

// TestTranslateFormatIsLiteral pins the rule that interpolation is plain
// string replacement: a value containing a percent verb must survive
// untouched, since a translation is never used as a fmt format string.
func TestTranslateFormatIsLiteral(t *testing.T) {
	got := TranslateFormat("en", "cli.not_running", map[string]string{
		"project_name": "100%s %d %%",
	})
	if !strings.Contains(got, "100%s %d %%") {
		t.Errorf("TranslateFormat() = %q, want the %% characters preserved verbatim", got)
	}
	if strings.Contains(got, "MISSING") || strings.Contains(got, "!(") {
		t.Errorf("TranslateFormat() = %q, want no fmt error verbs", got)
	}
}

// TestTranslateFormatKeepsUnsuppliedTokens keeps an unfilled placeholder
// visible rather than blanking it, so the bug is obvious in output.
func TestTranslateFormatKeepsUnsuppliedTokens(t *testing.T) {
	got := TranslateFormat("en", "cli.running_pid", map[string]string{"pid": "7"})
	if !strings.Contains(got, "{project_name}") {
		t.Errorf("TranslateFormat() = %q, want the unsupplied token left visible", got)
	}
}

func TestTranslatePlural(t *testing.T) {
	tests := []struct {
		lang  string
		count int
		want  string
	}{
		{"en", 0, "No clicks"},
		{"en", 1, "1 click"},
		{"en", 5, "5 clicks"},
	}
	for _, tt := range tests {
		if got := TranslatePlural(tt.lang, "plurals.clicks", tt.count); got != tt.want {
			t.Errorf("TranslatePlural(%q, %d) = %q, want %q", tt.lang, tt.count, got, tt.want)
		}
	}

	// Languages with a single cardinal category still resolve, via "other".
	for _, lang := range []string{"zh", "ja"} {
		for _, count := range []int{0, 1, 2, 11} {
			got := TranslatePlural(lang, "plurals.links", count)
			if got == "" || got == "plurals.links" {
				t.Errorf("TranslatePlural(%q, %d) = %q, want a real form", lang, count, got)
			}
		}
	}

	// Arabic exercises all six categories without falling through to the key.
	for _, count := range []int{0, 1, 2, 3, 11, 100} {
		got := TranslatePlural("ar", "plurals.days", count)
		if got == "" || got == "plurals.days" {
			t.Errorf("TranslatePlural(ar, %d) = %q, want a real form", count, got)
		}
	}

	if got := TranslatePlural("en", "plurals.nope", 2); got != "plurals.nope" {
		t.Errorf("TranslatePlural(en, missing) = %q, want the key itself", got)
	}
}

// TestPluralCountSubstitution verifies {count} is replaced in every
// language's plural forms, not only English.
func TestPluralCountSubstitution(t *testing.T) {
	for _, lang := range Codes() {
		got := TranslatePlural(lang, "plurals.results", 7)
		if strings.Contains(got, "{count}") {
			t.Errorf("TranslatePlural(%q, 7) = %q, want {count} substituted", lang, got)
		}
	}
}

func TestDirection(t *testing.T) {
	if got := Direction("ar"); got != "rtl" {
		t.Errorf("Direction(ar) = %q, want rtl", got)
	}
	for _, lang := range []string{"en", "es", "zh", "fr", "de", "it", "ja", "kl"} {
		if got := Direction(lang); got != "ltr" {
			t.Errorf("Direction(%q) = %q, want ltr", lang, got)
		}
	}
}

func TestLangFromRequest(t *testing.T) {
	tests := []struct {
		name  string
		build func() *http.Request
		want  string
	}{
		{
			name:  "query param wins over cookie and header",
			build: func() *http.Request { return httptest.NewRequest(http.MethodGet, "/?lang=fr", nil) },
			want:  "fr",
		},
		{
			name: "cookie beats Accept-Language",
			build: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/", nil)
				r.AddCookie(&http.Cookie{Name: "lang", Value: "de"})
				r.Header.Set("Accept-Language", "es")
				return r
			},
			want: "de",
		},
		{
			name: "Accept-Language is used when nothing else is set",
			build: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/", nil)
				r.Header.Set("Accept-Language", "es-MX,es;q=0.9,en;q=0.5")
				return r
			},
			want: "es",
		},
		{
			name:  "no signal falls back to the default",
			build: func() *http.Request { return httptest.NewRequest(http.MethodGet, "/", nil) },
			want:  "en",
		},
		{
			name:  "unsupported query language falls back to the default",
			build: func() *http.Request { return httptest.NewRequest(http.MethodGet, "/?lang=kl", nil) },
			want:  "en",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := LangFromRequest(tt.build(), "lang", "en"); got != tt.want {
				t.Fatalf("LangFromRequest() = %q, want %q", got, tt.want)
			}
		})
	}
	invalid := httptest.NewRequest(http.MethodGet, "/?lang=invalid", nil)
	invalid.AddCookie(&http.Cookie{Name: "lang", Value: "de"})
	invalid.Header.Set("Accept-Language", "es")
	if got := LangFromRequest(invalid, "lang", "fr"); got != "fr" {
		t.Fatalf("invalid query fallback = %q, want configured default fr", got)
	}
}

func TestSetLanguageCookie(t *testing.T) {
	w := httptest.NewRecorder()
	SetLanguageCookie(w, httptest.NewRequest(http.MethodGet, "/", nil), "lang", "fr", 3600)
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("got %d cookies, want 1", len(cookies))
	}
	c := cookies[0]
	if c.Name != "lang" || c.Value != "fr" || c.Path != "/" || c.MaxAge != 3600 {
		t.Errorf("cookie = %+v, want lang=fr path=/ max-age=3600", c)
	}
}

func TestCLILanguage(t *testing.T) {
	tests := []struct {
		name       string
		flagLang   string
		configLang string
		env        map[string]string
		want       string
	}{
		{"flag wins over everything", "fr", "de", map[string]string{"LANG": "ja_JP.UTF-8"}, "fr"},
		{"config used when no flag", "", "de", map[string]string{"LANG": "ja_JP.UTF-8"}, "de"},
		{"config auto falls through to env", "", "auto", map[string]string{"LANG": "ja_JP.UTF-8"}, "ja"},
		{"LC_ALL beats LANG", "", "", map[string]string{"LC_ALL": "es_ES.UTF-8", "LANG": "ja_JP.UTF-8"}, "es"},
		{"nothing set means English", "", "", nil, "en"},
		{"unsupported flag falls back to English", "kl", "", nil, "en"},
		{"unsupported flag does not fall through", "kl", "de", map[string]string{"LANG": "ja_JP.UTF-8"}, "en"},
		{"C locale is not a language", "", "", map[string]string{"LANG": "C"}, "en"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("LC_ALL", "")
			t.Setenv("LANG", "")
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			if got := CLILanguage(tt.flagLang, tt.configLang); got != tt.want {
				t.Errorf("CLILanguage(%q, %q) = %q, want %q", tt.flagLang, tt.configLang, got, tt.want)
			}
		})
	}
}

// TestLanguagesMetadata verifies every shipped locale advertises the
// metadata the language selector renders.
func TestLanguagesMetadata(t *testing.T) {
	langs := Languages()
	if len(langs) != len(Codes()) {
		t.Fatalf("Languages() returned %d entries, want %d", len(langs), len(Codes()))
	}
	for _, l := range langs {
		if l.Code == "" || l.Name == "" || l.NativeName == "" {
			t.Errorf("language %+v has empty metadata", l)
		}
	}
}

func TestFormatTimeUsesLocaleZoneAndTorUTC(t *testing.T) {
	instant := time.Date(2025, time.January, 2, 0, 0, 0, 0, time.UTC)
	if got, want := FormatTimeInZone(instant, "en", "America/New_York"), "January 01, 2025 at 19:00:00 EST"; got != want {
		t.Errorf("FormatTimeInZone() = %q, want %q", got, want)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://example.onion/", nil)
	if got, want := FormatTime(req, instant, "en"), "January 02, 2025 at 00:00:00 UTC"; got != want {
		t.Errorf("FormatTime(Tor) = %q, want %q", got, want)
	}
	if got, want := FormatDateInZone(instant, "de"), "02.01.2025"; got != want {
		t.Errorf("FormatDateInZone() = %q, want %q", got, want)
	}
	if got, want := FormatDateInZone(instant, "ar"), "٠٢/٠١/٢٠٢٥"; got != want {
		t.Errorf("FormatDateInZone(Arabic) = %q, want %q", got, want)
	}
}

func TestFormatNumbersUseLocaleSeparatorsAndDigits(t *testing.T) {
	if got, want := FormatInt(1234, "en"), "1,234"; got != want {
		t.Errorf("FormatInt(en) = %q, want %q", got, want)
	}
	if got, want := FormatInt(1234, "de"), "1.234"; got != want {
		t.Errorf("FormatInt(de) = %q, want %q", got, want)
	}
	if got, want := FormatNumber(1234.5, "de"), "1.234,50"; got != want {
		t.Errorf("FormatNumber(de) = %q, want %q", got, want)
	}
	if got, want := FormatInt(1234, "ar"), "١٬٢٣٤"; got != want {
		t.Errorf("FormatInt(ar) = %q, want %q", got, want)
	}
}

package security

import (
	"strings"
	"testing"
)

func TestGenerateTokenFormat(t *testing.T) {
	tok, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken() error = %v", err)
	}
	if !strings.HasPrefix(tok, "own_") {
		t.Errorf("token = %q, want own_ prefix", tok)
	}
	if len(tok) != 4+TokenLength {
		t.Errorf("len(token) = %d, want %d", len(tok), 4+TokenLength)
	}
}

func TestGenerateTokenUnique(t *testing.T) {
	a, _ := GenerateToken()
	b, _ := GenerateToken()
	if a == b {
		t.Errorf("two generated tokens were identical: %q", a)
	}
}

func TestHashTokenDeterministic(t *testing.T) {
	first := HashToken("abc")
	second := HashToken("abc")
	if first != second {
		t.Errorf("HashToken not deterministic")
	}
	if HashToken("abc") == HashToken("abd") {
		t.Errorf("HashToken collision for different input")
	}
}

func TestTokenPrefix(t *testing.T) {
	tokenPrefix := strings.Join([]string{"own", ""}, "_")
	tokenSuffix := strings.Join([]string{"abcdefgh", "ijklmno"}, "")
	if got := TokenPrefix(tokenPrefix + tokenSuffix); got != tokenPrefix+tokenSuffix[:8] {
		t.Errorf("TokenPrefix = %q, want configured prefix and first eight token characters", got)
	}
	if got := TokenPrefix("short"); got != "short" {
		t.Errorf("TokenPrefix(short) = %q, want short", got)
	}
}

func TestCompareTokenHash(t *testing.T) {
	raw := "example-token-value"
	hash := HashToken(raw)
	if !CompareTokenHash(raw, hash) {
		t.Errorf("CompareTokenHash(raw, hash) = false, want true")
	}
	if CompareTokenHash("wrong", hash) {
		t.Errorf("CompareTokenHash(wrong, hash) = true, want false")
	}
	if CompareTokenHash(raw, "not-a-valid-hash") {
		t.Errorf("CompareTokenHash with malformed stored hash = true, want false")
	}
}

func TestCompareServerToken(t *testing.T) {
	prefix := strings.Join([]string{"ad", "m"}, "") + "_"
	configured := prefix + strings.Repeat("o", TokenLength)
	matching := prefix + strings.Repeat("x", TokenLength)
	wrong := prefix + strings.Repeat("y", TokenLength)
	if !CompareServerToken(matching, matching) {
		t.Errorf("CompareServerToken matching = false, want true")
	}
	if CompareServerToken(wrong, configured) {
		t.Errorf("CompareServerToken mismatch = true, want false")
	}
	if CompareServerToken("anything", "") {
		t.Errorf("CompareServerToken with empty server token = true, want false")
	}
	if CompareServerToken("adm_test-token", "adm_test-token") {
		t.Error("CompareServerToken accepted a malformed configured operator token")
	}
}

func TestGenerateSecretLength(t *testing.T) {
	secret, err := GenerateSecret(32)
	if err != nil {
		t.Fatalf("GenerateSecret() error = %v", err)
	}
	if len(secret) != 32 {
		t.Errorf("len(secret) = %d, want 32", len(secret))
	}
}

func TestHashAndVerifyPassword(t *testing.T) {
	encoded, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword() error = %v", err)
	}
	ok, err := VerifyPassword("correct horse battery staple", encoded)
	if err != nil {
		t.Fatalf("VerifyPassword() error = %v", err)
	}
	if !ok {
		t.Errorf("VerifyPassword(correct) = false, want true")
	}

	ok, err = VerifyPassword("wrong password", encoded)
	if err != nil {
		t.Fatalf("VerifyPassword(wrong) error = %v", err)
	}
	if ok {
		t.Errorf("VerifyPassword(wrong) = true, want false")
	}
}

func TestVerifyPasswordRejectsMalformedEncoding(t *testing.T) {
	if _, err := VerifyPassword("x", "not-argon2id"); err == nil {
		t.Errorf("VerifyPassword() error = nil, want error for malformed encoding")
	}
}

func TestGenerateShortCodeFormat(t *testing.T) {
	code, err := GenerateShortCode()
	if err != nil {
		t.Fatalf("GenerateShortCode() error = %v", err)
	}
	if len(code) != ShortCodeLength {
		t.Errorf("len(code) = %d, want %d", len(code), ShortCodeLength)
	}
	if !ValidateSlugFormat(code) {
		t.Errorf("generated code %q fails ValidateSlugFormat", code)
	}
	if code != strings.ToLower(code) {
		t.Errorf("generated code %q is not lowercase", code)
	}
}

func TestGenerateShortCodeSkipsReservedNames(t *testing.T) {
	candidates := []string{"config", "abc123"}
	got, err := generateShortCode(func(string, int) (string, error) {
		candidate := candidates[0]
		candidates = candidates[1:]
		return candidate, nil
	})
	if err != nil {
		t.Fatalf("generateShortCode() error = %v", err)
	}
	if got != "abc123" {
		t.Fatalf("generateShortCode() = %q, want abc123", got)
	}
	if len(candidates) != 0 {
		t.Fatalf("generateShortCode() did not reject reserved candidate")
	}
}

func TestValidateSlugFormat(t *testing.T) {
	cases := map[string]bool{
		"abc":                                  true,
		"my-link":                              true,
		"a1-b2-c3":                             true,
		"ab":                                   false, // too short
		"this-slug-is-way-too-long-for-limits": false,
		"has space":                            false,
		"has_underscore":                       false,
	}
	for slug, want := range cases {
		if got := ValidateSlugFormat(slug); got != want {
			t.Errorf("ValidateSlugFormat(%q) = %v, want %v", slug, got, want)
		}
	}
}

func TestIsReservedSlug(t *testing.T) {
	reserved := strings.Fields(`
		api server static assets healthz health status metrics version webhook webhooks internal private public well-known cgi-bin tmp temp backup backups debug test dev staging null undefined nil true false default index home main admin administrator administration root superuser sysadmin sysop system sys operator owner staff moderator mod manager management manage console panel cpanel backend config configuration wp-admin wp-login phpmyadmin adminer webmaster postmaster hostmaster abuse noreply no-reply bot bots anonymous guest everyone nobody me self www mail ftp smtp imap pop ns ns1 ns2 localhost login logout register signup signin signout auth oauth callback account accounts profile settings dashboard user users org orgs organization organizations team teams group groups password reset verify invite invites preferences search explore discover trending help support docs documentation about contact terms privacy legal security info new edit delete create update all download downloads upload billing sales hello graphql mcp swagger rest rpc ws websocket cdn media uploads files images css js fonts img .well-known robots.txt sitemap.xml feed.xml rss.xml atom.xml favicon.ico manifest.json humans.txt security.txt llms.txt ads.txt feed rss atom sitemap robots favicon manifest browserconfig.xml sw.js service-worker.js list
	`)
	for _, slug := range reserved {
		for _, candidate := range []string{slug, strings.ToUpper(slug)} {
			if !IsReservedSlug(candidate) {
				t.Errorf("IsReservedSlug(%q) = false, want true", candidate)
			}
		}
	}

	for _, candidate := range []string{"  @ＡＰＩ  ", ".hidden", "_private", "admin1", "root2", "wp-admin42", "photo.svg", "backup.zip"} {
		if !IsReservedSlug(candidate) {
			t.Errorf("IsReservedSlug(%q) = false, want true", candidate)
		}
	}
	for _, extension := range reservedSlugExtensions {
		candidate := "report" + extension
		if !IsReservedSlug(candidate) {
			t.Errorf("IsReservedSlug(%q) = false, want true", candidate)
		}
	}
	for _, name := range privilegedReservedSlugs {
		if !IsReservedSlug(name + "9") {
			t.Errorf("IsReservedSlug(%q) = false, want true", name+"9")
		}
	}
	for _, candidate := range []string{"my-custom-link", "admin-one", "my-admin1", "@@api", "report.tar.gz", "domains", "stats"} {
		if IsReservedSlug(candidate) {
			t.Errorf("IsReservedSlug(%q) = true, want false", candidate)
		}
	}
}

// TestRandomStringIsUnbiased guards the rejection sampling in
// RandomString. Mapping a raw crypto/rand byte with `%% len(alphabet)`
// is only uniform when the alphabet size divides 256; for base62 it does
// not (256 = 4*62 + 8), which over-selects the first 8 characters by 25%%.
// A chi-squared-style spread check catches a regression to modulo mapping.
func TestRandomStringIsUnbiased(t *testing.T) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	const draws = 200000

	out, err := RandomString(alphabet, draws)
	if err != nil {
		t.Fatalf("RandomString() error = %v", err)
	}
	if len(out) != draws {
		t.Fatalf("len = %d, want %d", len(out), draws)
	}

	counts := map[rune]int{}
	for _, r := range out {
		counts[r]++
	}
	if len(counts) != len(alphabet) {
		t.Errorf("distinct characters = %d, want %d", len(counts), len(alphabet))
	}

	expected := float64(draws) / float64(len(alphabet))
	// Modulo bias would push the first 8 characters to ~1.25x expected;
	// 10% is comfortably inside sampling noise at this sample size but
	// well below that.
	for r, n := range counts {
		deviation := (float64(n) - expected) / expected
		if deviation > 0.10 || deviation < -0.10 {
			t.Errorf("character %q drawn %d times, expected ~%.0f (deviation %.2f)", r, n, expected, deviation)
		}
	}
}

func TestRandomStringRejectsBadAlphabet(t *testing.T) {
	if _, err := RandomString("", 4); err == nil {
		t.Error("RandomString(empty alphabet) error = nil, want error")
	}
}

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/qurvynex/src/cache"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
	"github.com/apimgr/qurvynex/src/metrics"
	"github.com/apimgr/qurvynex/src/security"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestTokenRestoreRevealAndPrimaryOnlyAPI(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	fd.resolver = NewProxyResolver(nil)
	ownerID, err := db.CreateOwner(context.Background(), ld.sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	primaryRaw, primary, err := db.CreatePrimaryToken(context.Background(), ld.sqlDB, ownerID, ld.tokenKey)
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(time.Hour)
	linkedRaw, linked, err := db.CreateLinkedToken(context.Background(), ld.sqlDB, ownerID, "integration", &expiry, 25, ld.tokenKey)
	if err != nil {
		t.Fatal(err)
	}

	form := "token=" + primaryRaw
	restoreRequest := httptest.NewRequest(http.MethodPost, "/server/preferences/token/restore", strings.NewReader(form))
	restoreRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	restoreRequest.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: primaryRaw})
	restoreResponse := httptest.NewRecorder()
	fd.tokenRestoreHandler(restoreResponse, restoreRequest)
	if restoreResponse.Code != http.StatusSeeOther {
		t.Fatalf("restore status = %d, body = %q", restoreResponse.Code, restoreResponse.Body.String())
	}
	setCookie := restoreResponse.Header().Get("Set-Cookie")
	if !strings.Contains(setCookie, ownerTokenCookieName+"="+primaryRaw) || !strings.Contains(setCookie, "HttpOnly") || !strings.Contains(setCookie, "Secure") || !strings.Contains(setCookie, "SameSite=Strict") {
		t.Errorf("restore cookie missing required attributes: %q", setCookie)
	}

	pageRequest := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	pageRequest.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: primaryRaw})
	pageResponse := httptest.NewRecorder()
	fd.tokenPageHandler(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK {
		t.Fatalf("token page status = %d, body = %s", pageResponse.Code, pageResponse.Body.String())
	}
	if strings.Contains(pageResponse.Body.String(), primaryRaw) || strings.Contains(pageResponse.Body.String(), linkedRaw) {
		t.Error("masked token page exposed a raw token")
	}
	if got := pageResponse.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("token page Cache-Control = %q, want no-store", got)
	}

	revealRequest := httptest.NewRequest(http.MethodPost, "/server/preferences/token/reveal", nil)
	revealRequest.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: primaryRaw})
	revealResponse := httptest.NewRecorder()
	fd.tokenPrimaryRevealHandler(revealResponse, revealRequest)
	if revealResponse.Code != http.StatusSeeOther || revealResponse.Header().Get("Location") != "/server/preferences/tokens#primary" {
		t.Fatalf("primary reveal did not redirect after POST: %d, %q", revealResponse.Code, revealResponse.Header().Get("Location"))
	}
	if got := revealResponse.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("reveal Cache-Control = %q, want no-store", got)
	}
	var viewCookie *http.Cookie
	for _, cookie := range revealResponse.Result().Cookies() {
		if cookie.Name == tokenViewCookieName {
			viewCookie = cookie
		}
	}
	if viewCookie == nil || verifyTokenViewCookie(fd.secretKeys, viewCookie.Value) != "primary" || viewCookie.MaxAge != 60 || viewCookie.Path != "/server/preferences/tokens" || !viewCookie.HttpOnly || !viewCookie.Secure || viewCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("primary reveal view cookie = %+v", viewCookie)
	}
	revealPageRequest := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	revealPageRequest.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: primaryRaw})
	revealPageRequest.AddCookie(viewCookie)
	revealPageResponse := httptest.NewRecorder()
	fd.tokenPageHandler(revealPageResponse, revealPageRequest)
	if revealPageResponse.Code != http.StatusOK || !strings.Contains(revealPageResponse.Body.String(), primaryRaw) {
		t.Fatalf("one-use reveal page did not show primary token: %d, %s", revealPageResponse.Code, revealPageResponse.Body.String())
	}
	if strings.Contains(revealPageResponse.Body.String(), "data-copy=\""+primaryRaw+"\"") {
		t.Fatal("revealed token was copied into an HTML attribute")
	}
	clearedView := false
	for _, cookie := range revealPageResponse.Result().Cookies() {
		clearedView = clearedView || (cookie.Name == tokenViewCookieName && cookie.MaxAge <= 0)
	}
	if !clearedView {
		t.Fatal("one-use reveal cookie was not cleared by the page GET")
	}
	maskedPageRequest := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	maskedPageRequest.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: primaryRaw})
	maskedPageResponse := httptest.NewRecorder()
	fd.tokenPageHandler(maskedPageResponse, maskedPageRequest)
	if strings.Contains(maskedPageResponse.Body.String(), primaryRaw) {
		t.Fatal("reloaded token page exposed a previously revealed token")
	}

	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/tokens", nil)
	apiRequest.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: primaryRaw})
	apiRequest.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: primaryRaw})
	apiResponse := httptest.NewRecorder()
	fd.tokenAPISnapshotHandler(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusUnauthorized {
		t.Errorf("cookie-only API status = %d, want 401", apiResponse.Code)
	}

	apiRequest = httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/tokens", nil)
	apiRequest.Header.Set("Authorization", "Bearer "+primaryRaw)
	apiResponse = httptest.NewRecorder()
	fd.tokenAPISnapshotHandler(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || strings.Contains(apiResponse.Body.String(), primaryRaw) || strings.Contains(apiResponse.Body.String(), linkedRaw) {
		t.Fatalf("primary API list exposed tokens or failed: %d, %s", apiResponse.Code, apiResponse.Body.String())
	}

	apiRequest = httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/tokens", nil)
	apiRequest.Header.Set("Authorization", "Bearer "+linkedRaw)
	apiResponse = httptest.NewRecorder()
	fd.tokenAPISnapshotHandler(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusForbidden {
		t.Errorf("linked-token management status = %d, want 403", apiResponse.Code)
	}

	if primary.OwnerID != linked.OwnerID {
		t.Fatal("test tokens do not share an owner")
	}
}

func TestTokenRestoreMergesSavedOwnerAndKeepsNoScriptPageControls(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	fd.resolver = NewProxyResolver(nil)
	ctx := context.Background()
	sourceOwner, err := db.CreateOwner(ctx, ld.sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	targetOwner, err := db.CreateOwner(ctx, ld.sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	sourceRaw, _, err := db.CreatePrimaryToken(ctx, ld.sqlDB, sourceOwner, ld.tokenKey)
	if err != nil {
		t.Fatal(err)
	}
	targetRaw, _, err := db.CreatePrimaryToken(ctx, ld.sqlDB, targetOwner, ld.tokenKey)
	if err != nil {
		t.Fatal(err)
	}
	linkedRaw, _, err := db.CreateLinkedToken(ctx, ld.sqlDB, sourceOwner, "automation", nil, 25, ld.tokenKey)
	if err != nil {
		t.Fatal(err)
	}
	fd.tokenCache = cache.NewMemory()
	for _, tokenRaw := range []string{sourceRaw, linkedRaw} {
		fd.tokenCache.Set(ctx, ownerTokenLookupCacheKey(security.HashToken(tokenRaw)), map[string]any{"owner_id": sourceOwner, "expires_at": float64(0)}, cache.TTLTokenOwnerLookup)
	}
	if _, err := db.CreateLinkAutoCodeOwned(ctx, ld.sqlDB, sourceOwner, "https://example.com", nil); err != nil {
		t.Fatal(err)
	}

	restoreRequest := httptest.NewRequest(http.MethodPost, "/server/preferences/token/restore", strings.NewReader("token="+targetRaw))
	restoreRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	restoreRequest.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: sourceRaw})
	restoreResponse := httptest.NewRecorder()
	fd.tokenRestoreHandler(restoreResponse, restoreRequest)
	if restoreResponse.Code != http.StatusSeeOther || !strings.Contains(restoreResponse.Header().Get("Location"), "#primary") {
		t.Fatalf("restore response = %d, %q; want redirect to primary", restoreResponse.Code, restoreResponse.Header().Get("Location"))
	}
	if _, err := db.GetOwner(ctx, ld.sqlDB, sourceOwner); err == nil {
		t.Fatal("previous owner still exists after restore merge")
	}
	for _, tokenRaw := range []string{sourceRaw, linkedRaw} {
		if _, ok := fd.tokenCache.Get(ctx, ownerTokenLookupCacheKey(security.HashToken(tokenRaw))); ok {
			t.Fatal("merged token owner lookup remained cached")
		}
	}
	merged, err := db.LookupTokenByRaw(ctx, ld.sqlDB, sourceRaw)
	if err != nil || merged.OwnerID != targetOwner || merged.Kind != "linked" {
		t.Fatalf("previous primary after merge = %#v, %v; want linked token of pasted owner", merged, err)
	}
	noticeCookieSet := false
	for _, cookie := range restoreResponse.Result().Cookies() {
		if cookie.Name == tokenPageNoticeCookieName {
			noticeCookieSet = true
		}
	}
	if !noticeCookieSet {
		t.Fatal("merge redirect did not set the one-use page notice")
	}

	pageRequest := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	pageRequest.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: targetRaw})
	for _, cookie := range restoreResponse.Result().Cookies() {
		if cookie.Name == tokenPageNoticeCookieName {
			pageRequest.AddCookie(cookie)
		}
	}
	pageResponse := httptest.NewRecorder()
	fd.tokenPageHandler(pageResponse, pageRequest)
	body := pageResponse.Body.String()
	if !strings.Contains(html.UnescapeString(body), "This browser's previous token is now linked to this one") {
		t.Error("token page omitted the owner-merge notice")
	}
	for _, required := range []string{"<ul class=\"hub-list\"", "<li class=\"hub-item\"", "name=\"csrf_token\"", "Use an existing token", "class=\"alert alert-success\""} {
		if !strings.Contains(body, required) {
			t.Errorf("token page missing %q", required)
		}
	}
	if strings.Contains(body, sourceRaw) || strings.Contains(body, targetRaw) {
		t.Error("ordinary merged token page exposed a raw token")
	}
}

func TestOperatorTokenRestoresSystemOwnerWithoutPersistence(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	fd.resolver = NewProxyResolver(nil)
	ctx := context.Background()
	operator, err := security.GenerateTokenWithPrefix("adm")
	if err != nil {
		t.Fatal(err)
	}
	fd.operatorToken = func() string { return operator }
	previousOwner, err := db.CreateOwner(ctx, ld.sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	previousToken, _, err := db.CreatePrimaryToken(ctx, ld.sqlDB, previousOwner, ld.tokenKey)
	if err != nil {
		t.Fatal(err)
	}
	restore := httptest.NewRequest(http.MethodPost, "/server/preferences/token/restore", strings.NewReader("token="+operator))
	restore.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	restore.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: previousToken})
	restored := httptest.NewRecorder()
	fd.tokenRestoreHandler(restored, restore)
	if restored.Code != http.StatusSeeOther {
		t.Fatalf("operator restore status = %d, body = %q", restored.Code, restored.Body.String())
	}
	if _, err := db.GetOwner(ctx, ld.sqlDB, previousOwner); err != nil {
		t.Fatalf("operator restore merged or removed previous owner: %v", err)
	}
	var persisted int
	if err := ld.sqlDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE token_hash=?`, security.HashToken(operator)).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if persisted != 0 {
		t.Fatal("operator credential was persisted in api_tokens")
	}
	var systemCount int
	if err := ld.sqlDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM owners WHERE id='system'`).Scan(&systemCount); err != nil || systemCount != 1 {
		t.Fatalf("system owner count = %d, err = %v; want 1", systemCount, err)
	}
	page := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	page.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: operator})
	response := httptest.NewRecorder()
	fd.tokenPageHandler(response, page)
	body := response.Body.String()
	for _, required := range []string{"adm_••••", "Linked tokens remain available here"} {
		if !strings.Contains(body, required) {
			t.Errorf("operator token page missing %q", required)
		}
	}
	for _, forbidden := range []string{"/server/preferences/token/reveal", "/server/preferences/token/rotate", "revoke-primary-confirm"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("operator token page exposed primary management control %q", forbidden)
		}
	}
	if strings.Contains(body, operator) {
		t.Error("operator token page exposed the raw operator credential")
	}
	issue := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil)
	issue.Header.Set("Authorization", "Bearer "+operator)
	issueResponse := httptest.NewRecorder()
	fd.tokenAPIIssueHandler(issueResponse, issue)
	if issueResponse.Code != http.StatusConflict {
		t.Errorf("operator token issue status = %d, want conflict", issueResponse.Code)
	}
	create := httptest.NewRequest(http.MethodPost, "/api/v1/tokens/linked", strings.NewReader(`{"name":"system-client","scope":"read"}`))
	create.Header.Set("Authorization", "Bearer "+operator)
	create.Header.Set("Content-Type", "application/json")
	created := httptest.NewRecorder()
	fd.tokenAPICreateHandler(created, create)
	if created.Code != http.StatusCreated {
		t.Fatalf("operator linked-token create status = %d, body = %q", created.Code, created.Body.String())
	}
	var createdResponse struct {
		Data struct {
			LinkedToken string `json:"linked_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdResponse); err != nil || createdResponse.Data.LinkedToken == "" {
		t.Fatalf("operator linked-token response = %q, err %v", created.Body.String(), err)
	}
	var owner string
	if err := ld.sqlDB.QueryRowContext(ctx, `SELECT owner_id FROM api_tokens WHERE name='system-client'`).Scan(&owner); err != nil || owner != "system" {
		t.Fatalf("operator linked token owner = %q, err = %v; want system", owner, err)
	}
	blockedCreate := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens", strings.NewReader(`{"name":"must-not-create","scope":"read-write"}`))
	blockedCreate.Header.Set("Authorization", "Bearer "+createdResponse.Data.LinkedToken)
	blockedCreate.Header.Set("Content-Type", "application/json")
	blocked := httptest.NewRecorder()
	fd.tokenAPICreateHandler(blocked, blockedCreate)
	if blocked.Code != http.StatusForbidden {
		t.Errorf("system linked-token management status = %d, want forbidden", blocked.Code)
	}
	targetOwner, err := db.CreateOwner(ctx, ld.sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	targetToken, _, err := db.CreatePrimaryToken(ctx, ld.sqlDB, targetOwner, ld.tokenKey)
	if err != nil {
		t.Fatal(err)
	}
	restoreOwner := httptest.NewRequest(http.MethodPost, "/server/preferences/token/restore", strings.NewReader("token="+targetToken))
	restoreOwner.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	restoreOwner.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: operator})
	restoredOwner := httptest.NewRecorder()
	fd.tokenRestoreHandler(restoredOwner, restoreOwner)
	if restoredOwner.Code != http.StatusSeeOther {
		t.Fatalf("restore owner while using operator cookie status = %d", restoredOwner.Code)
	}
	if _, err := db.GetOwner(ctx, ld.sqlDB, "system"); err != nil {
		t.Errorf("restoring another owner removed the reserved system owner: %v", err)
	}
}

func TestTokenManagementPageRoutesMounted(t *testing.T) {
	sqlDB := openTestDB(t)
	if err := db.EnsureSchema(context.Background(), sqlDB); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	cfg := config.Default(":memory:")
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	srv := New(Options{Config: cfg, DB: sqlDB, Version: "test", CommitID: "123456789"})
	t.Cleanup(func() {
		if err := srv.Shutdown(); err != nil {
			t.Errorf("server.Shutdown(): %v", err)
		}
	})
	req := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Use an existing token") || !strings.Contains(rec.Body.String(), "/server/preferences/token/create") {
		t.Fatalf("token route status/body = %d, %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Set-Cookie") == "" {
		t.Error("page GET did not issue the CSRF cookie required by its forms")
	}
}

func TestLinkedTokenAPIUsesCanonicalUUIDAndScopeContract(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	ownerID, err := db.CreateOwner(context.Background(), ld.sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	primary, _, err := db.CreatePrimaryToken(context.Background(), ld.sqlDB, ownerID, ld.tokenKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens", strings.NewReader(`{"name":"readonly","scope":"read","expires":"never"}`))
	req.Header.Set("Authorization", "Bearer "+primary)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	fd.tokenAPICreateHandler(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status/body = %d, %s", rec.Code, rec.Body.String())
	}
	var response struct {
		Data struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			Kind        string `json:"kind"`
			Scope       string `json:"scope"`
			Masked      string `json:"token_masked"`
			LinkedToken string `json:"linked_token"`
			Created     string `json:"created_at"`
			Status      string `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Data.ID == "" || response.Data.Name != "readonly" || response.Data.Kind != "linked" || response.Data.Scope != "read" || response.Data.Masked == "" || response.Data.LinkedToken == "" || response.Data.Created == "" || response.Data.Status != "active" {
		t.Fatalf("create response does not match token contract: %s", rec.Body.String())
	}
	if _, err := db.GetTokenByPublicID(context.Background(), ld.sqlDB, response.Data.ID); err != nil {
		t.Fatalf("UUID token id lookup: %v", err)
	}
}

func TestNewPrimaryTokenUsesOneUseViewAndCurrentCookie(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	fd.resolver = NewProxyResolver(nil)
	req := httptest.NewRequest(http.MethodPost, "/server/preferences/token/create", nil)
	rec := httptest.NewRecorder()
	fd.tokenIssueHandler(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/server/preferences/tokens#primary" {
		t.Fatalf("issue status/location = %d, %q", rec.Code, rec.Header().Get("Location"))
	}
	var ownerCookie, viewCookie *http.Cookie
	for _, cookie := range rec.Result().Cookies() {
		switch cookie.Name {
		case ownerTokenCookieName:
			ownerCookie = cookie
		case tokenViewCookieName:
			viewCookie = cookie
		}
	}
	if ownerCookie == nil || ownerCookie.Value == "" || viewCookie == nil || verifyTokenViewCookie(fd.secretKeys, viewCookie.Value) != "primary" {
		t.Fatalf("issue cookies = %+v", rec.Result().Cookies())
	}
	if strings.Contains(rec.Header().Get("Location"), ownerCookie.Value) || strings.Contains(rec.Body.String(), ownerCookie.Value) {
		t.Fatal("issued token was exposed in the redirect or POST body")
	}
	pageReq := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	pageReq.AddCookie(ownerCookie)
	pageReq.AddCookie(viewCookie)
	pageRec := httptest.NewRecorder()
	fd.tokenPageHandler(pageRec, pageReq)
	if pageRec.Code != http.StatusOK || !strings.Contains(pageRec.Body.String(), ownerCookie.Value) {
		t.Fatalf("one-use issue page did not show token: %d, %s", pageRec.Code, pageRec.Body.String())
	}
}

func TestAPIPrimaryIssueIgnoresBothOwnerCookies(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil)
	req.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: "own_invalid"})
	req.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: "own_legacy"})
	rec := httptest.NewRecorder()
	fd.tokenAPIIssueHandler(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("API primary issue status/body = %d, %s", rec.Code, rec.Body.String())
	}
	var issued struct {
		Data struct {
			OwnerToken string `json:"owner_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil || issued.Data.OwnerToken == "" {
		t.Fatalf("API issue payload = %s, %v", rec.Body.String(), err)
	}
	if len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Fatalf("API primary issue emitted browser cookies: %q", rec.Header().Values("Set-Cookie"))
	}
	conflictReq := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil)
	conflictReq.Header.Set("Authorization", "Bearer "+issued.Data.OwnerToken)
	conflictRec := httptest.NewRecorder()
	fd.tokenAPIIssueHandler(conflictRec, conflictReq)
	if conflictRec.Code != http.StatusConflict {
		t.Fatalf("API issue with valid token status = %d, want 409", conflictRec.Code)
	}
}

func TestPrimaryRevokeRequiresLastFourAndClearsOwnerCookies(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	fd.resolver = NewProxyResolver(nil)
	ownerID, err := db.CreateOwner(context.Background(), ld.sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	raw, token, err := db.CreatePrimaryToken(context.Background(), ld.sqlDB, ownerID, ld.tokenKey)
	if err != nil {
		t.Fatal(err)
	}
	link, err := db.CreateLinkAutoCodeOwned(context.Background(), ld.sqlDB, ownerID, "https://example.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.RecordClick(context.Background(), ld.sqlDB, link.ID, "192.0.2.1", "test", "", "", ""); err != nil {
		t.Fatal(err)
	}
	fd.tokenCache = cache.NewMemory()
	badReq := httptest.NewRequest(http.MethodPost, "/server/preferences/token/revoke", strings.NewReader("confirm=!!!!"))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badReq.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: raw})
	badRec := httptest.NewRecorder()
	fd.tokenPrimaryRevokeHandler(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("bad revoke status = %d, want 400", badRec.Code)
	}
	if _, err := db.LookupTokenByRaw(context.Background(), ld.sqlDB, raw); err != nil {
		t.Fatalf("wrong last4 revoked token: %v", err)
	}
	goodReq := httptest.NewRequest(http.MethodPost, "/server/preferences/token/revoke", strings.NewReader("confirm="+token.TokenLast4))
	goodReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	goodReq.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: raw})
	fd.tokenCache.Set(context.Background(), ownerTokenLookupCacheKey(token.TokenHash), map[string]any{"owner_id": ownerID, "expires_at": float64(0)}, cache.TTLTokenOwnerLookup)
	goodRec := httptest.NewRecorder()
	fd.tokenPrimaryRevokeHandler(goodRec, goodReq)
	if goodRec.Code != http.StatusSeeOther {
		t.Fatalf("valid revoke status = %d", goodRec.Code)
	}
	if _, ok := fd.tokenCache.Get(context.Background(), ownerTokenLookupCacheKey(token.TokenHash)); ok {
		t.Fatal("revoked owner token lookup remained cached")
	}
	if _, err := db.LookupTokenByRaw(context.Background(), ld.sqlDB, raw); err == nil {
		t.Fatal("primary token remained valid after owner deletion")
	}
	if _, err := db.GetOwner(context.Background(), ld.sqlDB, ownerID); err == nil {
		t.Fatal("owner remained after primary token revocation")
	}
	if _, err := db.GetLinkByID(context.Background(), ld.sqlDB, link.ID); err == nil {
		t.Fatal("owner resource remained after primary token revocation")
	}
	setCookies := strings.Join(goodRec.Header().Values("Set-Cookie"), "\n")
	if !strings.Contains(setCookies, ownerTokenCookieName+"=; Path=/; Max-Age=0") {
		t.Errorf("primary revoke did not clear owner cookie: %q", setCookies)
	}
}

func TestHeadTokenPageDoesNotRefreshCookieOrConsumeReveal(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	fd.resolver = NewProxyResolver(nil)
	ownerID, err := db.CreateOwner(context.Background(), ld.sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	raw, primary, err := db.CreatePrimaryToken(context.Background(), ld.sqlDB, ownerID, ld.tokenKey)
	if err != nil {
		t.Fatal(err)
	}
	revealRequest := httptest.NewRequest(http.MethodPost, "/server/preferences/token/reveal", nil)
	revealRequest.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: raw})
	revealResponse := httptest.NewRecorder()
	fd.tokenPrimaryRevealHandler(revealResponse, revealRequest)
	var viewCookie *http.Cookie
	for _, cookie := range revealResponse.Result().Cookies() {
		if cookie.Name == tokenViewCookieName {
			viewCookie = cookie
		}
	}
	if viewCookie == nil {
		t.Fatal("explicit reveal did not issue a view cookie")
	}
	before, err := db.GetTokenByID(context.Background(), ld.sqlDB, primary.ID)
	if err != nil {
		t.Fatal(err)
	}
	handler := headMethodMiddleware(http.HandlerFunc(fd.tokenPageHandler))
	headRequest := httptest.NewRequest(http.MethodHead, "/server/preferences/tokens", nil)
	headRequest.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: raw})
	headRequest.AddCookie(viewCookie)
	headResponse := httptest.NewRecorder()
	handler.ServeHTTP(headResponse, headRequest)
	if headResponse.Code != http.StatusOK || headResponse.Body.Len() != 0 {
		t.Fatalf("HEAD token page = %d body %q, want 200 and empty", headResponse.Code, headResponse.Body.String())
	}
	if len(headResponse.Header().Values("Set-Cookie")) != 0 {
		t.Fatalf("HEAD token page refreshed cookies: %q", headResponse.Header().Values("Set-Cookie"))
	}
	stored, err := db.GetTokenByID(context.Background(), ld.sqlDB, primary.ID)
	if err != nil {
		t.Fatal(err)
	}
	if (stored.LastUsedAt == nil) != (before.LastUsedAt == nil) || (stored.LastUsedAt != nil && !stored.LastUsedAt.Equal(*before.LastUsedAt)) {
		t.Errorf("HEAD token page changed last_used_at from %v to %v", before.LastUsedAt, stored.LastUsedAt)
	}

	getRequest := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	getRequest.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: raw})
	getRequest.AddCookie(viewCookie)
	getResponse := httptest.NewRecorder()
	fd.tokenPageHandler(getResponse, getRequest)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), raw) {
		t.Fatalf("GET after HEAD did not consume and show the pending reveal: %d, %s", getResponse.Code, getResponse.Body.String())
	}
}

func TestTokenCardDoesNotDecryptOrdinaryPageMetadata(t *testing.T) {
	card := tokenCardFor(&db.APIToken{TokenPrefix: "own_abcdefgh", TokenEnc: "", TokenLast4: ""}, "", nil)
	if card.Last4Available || card.RevealAvailable || card.Masked != "own_••••••••••••••••••••••••" {
		t.Fatalf("hash-only token card falsely advertises recoverable data: %+v", card)
	}
	card = tokenCardFor(&db.APIToken{TokenPrefix: "own_abcdefgh", TokenHash: "expected-hash", TokenEnc: "not-valid-ciphertext", TokenLast4: ""}, "", make([]byte, 32))
	if !card.RevealAvailable || card.Last4Available {
		t.Fatalf("ordinary token card did not trust nonempty encrypted metadata without decrypting it: %+v", card)
	}
	encoded, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"id":""`) || !strings.Contains(string(encoded), `"token_masked"`) || strings.Contains(string(encoded), `"masked"`) || strings.Contains(string(encoded), `last4_available`) {
		t.Fatalf("token object did not use the canonical JSON fields: %s", encoded)
	}
}

func TestAPIPrimaryRevokeRequiresBearerAndIgnoresCookies(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	ownerID, err := db.CreateOwner(context.Background(), ld.sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	raw, token, err := db.CreatePrimaryToken(context.Background(), ld.sqlDB, ownerID, ld.tokenKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/server/preferences/tokens/primary", nil)
	req.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: raw})
	req.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: raw})
	unauthorized := httptest.NewRecorder()
	fd.tokenAPIActionHandler(unauthorized, req)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("cookie-only API revoke status = %d", unauthorized.Code)
	}
	for _, body := range []string{"", `{"confirm":"xxxx"}`} {
		req = httptest.NewRequest(http.MethodDelete, "/api/v1/server/preferences/tokens/primary", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+raw)
		rec := httptest.NewRecorder()
		fd.tokenAPIActionHandler(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("API primary revoke with confirmation %q status/body = %d, %s", body, rec.Code, rec.Body.String())
		}
		if _, err := db.GetOwner(context.Background(), ld.sqlDB, ownerID); err != nil {
			t.Fatalf("invalid API confirmation deleted owner: %v", err)
		}
	}
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/server/preferences/tokens/primary", strings.NewReader(`{"confirm":"`+token.TokenLast4+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+raw)
	req.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: "own_invalid"})
	req.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: "own_legacy"})
	rec := httptest.NewRecorder()
	fd.tokenAPIActionHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("bearer API revoke status/body = %d, %s", rec.Code, rec.Body.String())
	}
	if _, err := db.GetOwner(context.Background(), ld.sqlDB, ownerID); err == nil {
		t.Fatal("API primary revoke did not delete owner")
	}
	if len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Fatalf("API revoke emitted browser cookies: %q", rec.Header().Values("Set-Cookie"))
	}
}

func TestUnconfiguredLegacyOwnerCookieIsIgnored(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	fd.metrics = metrics.New(config.Default("").Server.Metrics)
	ownerID, err := db.CreateOwner(context.Background(), ld.sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	legacyRaw, _, err := db.CreatePrimaryToken(context.Background(), ld.sqlDB, ownerID, ld.tokenKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	req.AddCookie(&http.Cookie{Name: "qurvynex_owner_token_Lu2YwQRQ", Value: legacyRaw})
	rec := httptest.NewRecorder()
	if _, _, ok := fd.webPrimaryOwner(rec, req); ok {
		t.Fatal("unconfigured legacy cookie was accepted")
	}
	if got := testutil.ToFloat64(fd.metrics.AuthAttemptsTotal.WithLabelValues("owner_token", "failed")); got != 0 {
		t.Errorf("failed owner token attempts = %v, want 0 for an unrecognized cookie name", got)
	}
}

func TestPrimaryRotationIssuesOnlyCurrentCookieName(t *testing.T) {
	fd, ld := testFrontendDeps(t)
	fd.resolver = NewProxyResolver(nil)
	ownerID, err := db.CreateOwner(context.Background(), ld.sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	primaryRaw, primary, err := db.CreatePrimaryToken(context.Background(), ld.sqlDB, ownerID, ld.tokenKey)
	if err != nil {
		t.Fatal(err)
	}
	fd.tokenCache = cache.NewMemory()
	fd.tokenCache.Set(context.Background(), ownerTokenLookupCacheKey(primary.TokenHash), map[string]any{"owner_id": ownerID, "expires_at": float64(0)}, cache.TTLTokenOwnerLookup)
	req := httptest.NewRequest(http.MethodPost, "/server/preferences/token/rotate", strings.NewReader("confirm=rotate"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: primaryRaw})
	rec := httptest.NewRecorder()
	fd.tokenPrimaryRotateHandler(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/server/preferences/tokens#primary" {
		t.Fatalf("rotation status = %d, body = %q", rec.Code, rec.Body.String())
	}
	if _, ok := fd.tokenCache.Get(context.Background(), ownerTokenLookupCacheKey(primary.TokenHash)); ok {
		t.Fatal("rotated token owner lookup remained cached")
	}
	var rotatedRaw string
	for _, line := range rec.Header().Values("Set-Cookie") {
		if !strings.HasPrefix(line, ownerTokenCookieName+"=") {
			continue
		}
		value := strings.SplitN(strings.TrimPrefix(line, ownerTokenCookieName+"="), ";", 2)[0]
		if value != "" {
			rotatedRaw = value
		}
	}
	if rotatedRaw == "" || rotatedRaw == primaryRaw {
		t.Fatalf("rotation did not issue a new current cookie value: %q", rec.Header().Values("Set-Cookie"))
	}
	viewSet := false
	for _, cookie := range rec.Result().Cookies() {
		viewSet = viewSet || (cookie.Name == tokenViewCookieName && verifyTokenViewCookie(fd.secretKeys, cookie.Value) == "primary" && cookie.MaxAge == 60)
	}
	if !viewSet {
		t.Fatalf("rotation did not set one-use primary view cookie: %q", rec.Header().Values("Set-Cookie"))
	}
	if _, err := db.LookupTokenByRaw(context.Background(), ld.sqlDB, primaryRaw); err == nil {
		t.Error("rotated-away token remained valid")
	}
	if _, err := db.LookupTokenByRaw(context.Background(), ld.sqlDB, rotatedRaw); err != nil {
		t.Errorf("new rotated token is invalid: %v", err)
	}
}

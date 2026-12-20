package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/apimgr/qurvynex/src/db"
)

func testLinkDeps(t *testing.T) (*linkDeps, *sql.DB) {
	t.Helper()
	sqlDB := openTestDB(t)
	if err := db.EnsureSchema(context.Background(), sqlDB); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	return &linkDeps{sqlDB: sqlDB, tokenKey: make([]byte, 32), resolver: NewProxyResolver(nil)}, sqlDB
}

func testOwnerCount(t *testing.T, sqlDB db.Handle) int {
	t.Helper()
	var count int
	if err := sqlDB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM owners`).Scan(&count); err != nil {
		t.Fatalf("count owners: %v", err)
	}
	return count
}

func newChiRequest(method, target string, body []byte, slug string) *http.Request {
	var req *http.Request
	if body != nil {
		req = httptest.NewRequest(method, target, bytes.NewReader(body))
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	rctx := chi.NewRouteContext()
	if slug != "" {
		rctx.URLParams.Add("slug", slug)
	}
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	// API routes default to JSON when the User-Agent is empty; tests that need
	// the text path set a recognized HTTP-tool User-Agent explicitly.
	req.Header.Set("User-Agent", "Mozilla/5.0")
	return req
}

func TestLinkedReadScopeCannotCreateLink(t *testing.T) {
	ld := &linkDeps{}
	request := newChiRequest(http.MethodPost, "/api/v1/links", []byte(`{"url":"https://example.com"}`), "")
	request = request.WithContext(context.WithValue(request.Context(), authTokenContextKey{}, &db.APIToken{Kind: "linked", Scope: "read"}))
	response := httptest.NewRecorder()
	ld.requireLinkWriteScope(ld.createLinkHandler)(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%s", response.Code, response.Body.String())
	}
	if got := response.Header().Get("WWW-Authenticate"); got != `Bearer error="insufficient_scope"` {
		t.Fatalf("WWW-Authenticate = %q, want insufficient_scope", got)
	}
}

func TestGeoIPContentRestrictionUsesCanonicalLinkID(t *testing.T) {
	restrictions := map[string][]string{"UNKNOWN": {"link:42"}}
	if !contentIDRestricted(restrictions, "UNKNOWN", "link:42") {
		t.Fatal("UNKNOWN content restriction did not deny the canonical link ID")
	}
	if contentIDRestricted(restrictions, "UNKNOWN", "link:43") {
		t.Fatal("restriction matched a different canonical link ID")
	}
}

func TestCreateLinkHandler_AutoCode(t *testing.T) {
	ld, _ := testLinkDeps(t)
	body := []byte(`{"url":"https://example.com/page"}`)
	req := newChiRequest(http.MethodPost, "/api/v1/links", body, "")
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()

	ld.createLinkHandler(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK   bool               `json:"ok"`
		Data CreateLinkResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !resp.OK {
		t.Fatal("expected ok=true")
	}
	if resp.Data.ShortCode == "" {
		t.Error("expected a generated short code")
	}
	if resp.Data.OwnerToken == "" {
		t.Error("expected an owner token")
	}
	if resp.Data.DestinationURL != "https://example.com/page" {
		t.Errorf("destination = %q", resp.Data.DestinationURL)
	}
}

func TestAPILinkCreateIgnoresOwnerCookie(t *testing.T) {
	ld, sqlDB := testLinkDeps(t)
	ownerID, err := db.CreateOwner(context.Background(), sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	currentRaw, _, err := db.CreatePrimaryToken(context.Background(), sqlDB, ownerID, ld.tokenKey)
	if err != nil {
		t.Fatal(err)
	}
	// Browser state must never attach an API-created resource to an existing owner.
	req := newChiRequest(http.MethodPost, "/api/v1/links", []byte(`{"url":"https://example.com/new"}`), "")
	req.Header.Set("Accept", "application/json")
	req.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: currentRaw})
	rec := httptest.NewRecorder()
	ld.createLinkHandler(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("API create status/body = %d, %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Data CreateLinkResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	created, err := db.LookupTokenByRaw(context.Background(), sqlDB, resp.Data.OwnerToken)
	if err != nil {
		t.Fatal(err)
	}
	if created.OwnerID == ownerID {
		t.Fatal("API link creation used browser owner cookies")
	}
}

func TestSystemLinkedTokenHasScopedGlobalResourceAuthority(t *testing.T) {
	ld, sqlDB := testLinkDeps(t)
	ctx := context.Background()
	owner, err := db.CreateOwner(ctx, sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	link, err := db.CreateLinkAutoCodeOwned(ctx, sqlDB, owner, "https://example.com/private", nil)
	if err != nil {
		t.Fatal(err)
	}
	readRaw, _, err := db.CreateLinkedToken(ctx, sqlDB, "system", "reader", nil, 25, ld.tokenKey, "read")
	if err != nil {
		t.Fatal(err)
	}
	writeRaw, _, err := db.CreateLinkedToken(ctx, sqlDB, "system", "writer", nil, 25, ld.tokenKey, "read-write")
	if err != nil {
		t.Fatal(err)
	}
	readRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/links/"+link.ShortCode, nil)
	readRequest.Header.Set("Authorization", "Bearer "+readRaw)
	if ld.authorized(httptest.NewRecorder(), readRequest, link.ID) {
		t.Fatal("system read token authorized a resource write")
	}
	writeRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/links/"+link.ShortCode, nil)
	writeRequest.Header.Set("Authorization", "Bearer "+writeRaw)
	if !ld.authorized(httptest.NewRecorder(), writeRequest, link.ID) {
		t.Fatal("system read-write token did not authorize another owner's resource")
	}
	readCreate := httptest.NewRequest(http.MethodPost, "/api/v1/links", nil)
	readCreate.Header.Set("Authorization", "Bearer "+readRaw)
	if _, _, err := ld.ownerForCreate(httptest.NewRecorder(), readCreate, false); !errors.Is(err, errReadOnlyOwnerToken) {
		t.Fatalf("system read token resource creation error = %v; want forbidden", err)
	}
	writeCreate := httptest.NewRequest(http.MethodPost, "/api/v1/links", nil)
	writeCreate.Header.Set("Authorization", "Bearer "+writeRaw)
	createdOwner, _, err := ld.ownerForCreate(httptest.NewRecorder(), writeCreate, false)
	if err != nil || createdOwner != "system" {
		t.Fatalf("system read-write token creates under %q, err %v; want system", createdOwner, err)
	}
}

func TestCreateLinkHandler_CustomSlug(t *testing.T) {
	ld, _ := testLinkDeps(t)
	body := []byte(`{"url":"https://example.com","slug":"MyLink"}`)
	req := newChiRequest(http.MethodPost, "/api/v1/links", body, "")
	rec := httptest.NewRecorder()

	ld.createLinkHandler(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Data CreateLinkResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if resp.Data.ShortCode != "mylink" {
		t.Errorf("short_code = %q, want normalized lowercase mylink", resp.Data.ShortCode)
	}
}

func TestCreateLinkHandler_DuplicateSlugConflict(t *testing.T) {
	ld, sqlDB := testLinkDeps(t)
	body := []byte(`{"url":"https://example.com","slug":"dup"}`)

	req1 := newChiRequest(http.MethodPost, "/api/v1/links", body, "")
	rec1 := httptest.NewRecorder()
	ld.createLinkHandler(rec1, req1)
	if rec1.Code != http.StatusCreated {
		t.Fatalf("first create status = %d", rec1.Code)
	}
	ownerCountAfterFirst := testOwnerCount(t, sqlDB)

	req2 := newChiRequest(http.MethodPost, "/api/v1/links", body, "")
	rec2 := httptest.NewRecorder()
	ld.createLinkHandler(rec2, req2)
	if rec2.Code != http.StatusConflict {
		t.Fatalf("second create status = %d, want 409", rec2.Code)
	}
	var duplicateError struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &duplicateError); err != nil {
		t.Fatalf("decode duplicate slug error: %v", err)
	}
	reservedReq := newChiRequest(http.MethodPost, "/api/v1/links", []byte(`{"url":"https://example.com","slug":"api"}`), "")
	reservedRec := httptest.NewRecorder()
	ld.createLinkHandler(reservedRec, reservedReq)
	if reservedRec.Code != http.StatusConflict {
		t.Fatalf("reserved slug status = %d, want 409", reservedRec.Code)
	}
	var reservedError struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(reservedRec.Body.Bytes(), &reservedError); err != nil {
		t.Fatalf("decode reserved slug error: %v", err)
	}
	if duplicateError != reservedError {
		t.Errorf("duplicate slug error = %+v, reserved slug error = %+v; want indistinguishable public errors", duplicateError, reservedError)
	}
	if got := testOwnerCount(t, sqlDB); got != ownerCountAfterFirst {
		t.Errorf("owner count after duplicate slug = %d, want %d", got, ownerCountAfterFirst)
	}
}

func TestCreateLinkHandler_ReservedSlug(t *testing.T) {
	ld, sqlDB := testLinkDeps(t)
	body := []byte(`{"url":"https://example.com","slug":"@ＡＰＩ"}`)
	req := newChiRequest(http.MethodPost, "/api/v1/links", body, "")
	rec := httptest.NewRecorder()

	ld.createLinkHandler(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}
	if got := testOwnerCount(t, sqlDB); got != 1 {
		t.Errorf("owner count after reserved slug = %d, want only the reserved system owner", got)
	}
}

func TestPageOffsetAvoidsIntegerOverflow(t *testing.T) {
	maxInt := int(^uint(0) >> 1)
	tests := []struct {
		name  string
		page  int
		limit int
		want  int
	}{
		{name: "first page", page: 1, limit: 250, want: 0},
		{name: "second page", page: 2, limit: 10, want: 10},
		{name: "overflow saturates", page: maxInt, limit: 250, want: maxInt},
		{name: "invalid limit", page: 3, limit: 0, want: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := pageOffset(tt.page, tt.limit); got != tt.want {
				t.Errorf("pageOffset(%d, %d) = %d, want %d", tt.page, tt.limit, got, tt.want)
			}
		})
	}
}

func TestCreateLinkHandler_InvalidURL(t *testing.T) {
	ld, _ := testLinkDeps(t)
	body := []byte(`{"url":"not-a-url"}`)
	req := newChiRequest(http.MethodPost, "/api/v1/links", body, "")
	rec := httptest.NewRecorder()

	ld.createLinkHandler(rec, req)

	if rec.Code != http.StatusUnprocessableEntity && rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want a validation error status; body=%s", rec.Code, rec.Body.String())
	}
}

func TestCreateLinkHandler_BadJSON(t *testing.T) {
	ld, _ := testLinkDeps(t)
	req := newChiRequest(http.MethodPost, "/api/v1/links", []byte("{not json"), "")
	rec := httptest.NewRecorder()

	ld.createLinkHandler(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestCreateLinkHandlerLeavesTextNegotiationToAPIMiddleware(t *testing.T) {
	ld, _ := testLinkDeps(t)
	body := []byte(`{"url":"https://example.com"}`)
	req := newChiRequest(http.MethodPost, "/api/v1/links", body, "")
	req.Header.Set("User-Agent", "curl/8.0")
	rec := httptest.NewRecorder()

	ld.createLinkHandler(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
}

func createTestLink(t *testing.T, ld *linkDeps) (slug, ownerToken string) {
	t.Helper()
	body := []byte(`{"url":"https://example.com/original"}`)
	req := newChiRequest(http.MethodPost, "/api/v1/links", body, "")
	rec := httptest.NewRecorder()
	ld.createLinkHandler(rec, req)
	var resp struct {
		Data CreateLinkResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	return resp.Data.ShortCode, resp.Data.OwnerToken
}

func TestGetLinkHandler(t *testing.T) {
	ld, _ := testLinkDeps(t)
	slug, _ := createTestLink(t, ld)

	req := newChiRequest(http.MethodGet, "/api/v1/links/"+slug, nil, slug)
	rec := httptest.NewRecorder()
	ld.getLinkHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK   bool         `json:"ok"`
		Data LinkResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !resp.OK {
		t.Errorf("ok = false, want true")
	}
	body := rec.Body.String()
	if !strings.Contains(body, "\n  \"data\": {") {
		t.Errorf("body is not indented with 2 spaces per PART 14: %s", body)
	}
	if !strings.HasSuffix(body, "}\n") || strings.HasSuffix(body, "\n\n") {
		t.Errorf("body must end with exactly one trailing newline: %q", body)
	}
	if resp.Data.ShortCode != slug {
		t.Errorf("short_code = %q, want %q", resp.Data.ShortCode, slug)
	}
}

func TestGetLinkHandler_NotFound(t *testing.T) {
	ld, _ := testLinkDeps(t)
	req := newChiRequest(http.MethodGet, "/api/v1/links/missing", nil, "missing")
	rec := httptest.NewRecorder()
	ld.getLinkHandler(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestListLinksHandler(t *testing.T) {
	ld, _ := testLinkDeps(t)
	var slugs []string
	for i := 0; i < 3; i++ {
		slug, _ := createTestLink(t, ld)
		slugs = append(slugs, slug)
	}

	req := newChiRequest(http.MethodGet, "/api/v1/links", nil, "")
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	ld.listLinksHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var resp listLinksResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Data) != 3 {
		t.Fatalf("len(data) = %d, want 3", len(resp.Data))
	}
	if resp.Pagination.Total != 3 {
		t.Errorf("pagination.total = %d, want 3", resp.Pagination.Total)
	}
	if resp.Pagination.Page != 1 || resp.Pagination.Pages != 1 {
		t.Errorf("pagination = %+v, want page=1 pages=1", resp.Pagination)
	}
	// Newest-first: the most recently created link is first.
	if resp.Data[0].ShortCode != slugs[2] {
		t.Errorf("data[0].short_code = %q, want %q (newest first)", resp.Data[0].ShortCode, slugs[2])
	}
	body := rec.Body.String()
	if !strings.Contains(body, "\n  \"data\": [") {
		t.Errorf("body is not indented with 2 spaces per PART 14: %s", body)
	}
}

func TestListLinksHandler_Pagination(t *testing.T) {
	ld, _ := testLinkDeps(t)
	for i := 0; i < 3; i++ {
		createTestLink(t, ld)
	}

	req := newChiRequest(http.MethodGet, "/api/v1/links?page=2&limit=2", nil, "")
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	ld.listLinksHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var resp listLinksResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Data) != 1 {
		t.Fatalf("len(data) = %d, want 1", len(resp.Data))
	}
	if resp.Pagination.Page != 2 || resp.Pagination.Limit != 2 || resp.Pagination.Pages != 2 {
		t.Errorf("pagination = %+v, want page=2 limit=2 pages=2", resp.Pagination)
	}
}

func TestListLinksHandlerSupportsDocumentedFilters(t *testing.T) {
	ld, _ := testLinkDeps(t)
	for _, destination := range []string{"https://example.test/alpha", "https://example.test/beta"} {
		if _, err := db.CreateLinkAutoCode(context.Background(), ld.sqlDB, destination, nil); err != nil {
			t.Fatalf("CreateLinkAutoCode: %v", err)
		}
	}
	req := newChiRequest(http.MethodGet, "/api/v1/links?q=ALPHA&expiry=never&sort=slug", nil, "")
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	ld.listLinksHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var resp listLinksResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Data) != 1 || resp.Pagination.Total != 1 || !strings.HasSuffix(resp.Data[0].DestinationURL, "/alpha") {
		t.Fatalf("filtered response = %+v, want alpha only", resp)
	}
}

func TestListLinksHandlerLeavesTextNegotiationToAPIMiddleware(t *testing.T) {
	ld, _ := testLinkDeps(t)
	createTestLink(t, ld)

	req := newChiRequest(http.MethodGet, "/api/v1/links", nil, "")
	req.Header.Set("User-Agent", "curl/8.0")
	rec := httptest.NewRecorder()
	ld.listLinksHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if !strings.Contains(rec.Body.String(), `"short_code"`) {
		t.Errorf("body missing short_code field: %s", rec.Body.String())
	}
}

func TestUpdateLinkHandler_WithOwnerToken(t *testing.T) {
	ld, _ := testLinkDeps(t)
	slug, ownerToken := createTestLink(t, ld)

	body := []byte(`{"url":"https://example.com/updated"}`)
	req := newChiRequest(http.MethodPatch, "/api/v1/links/"+slug, body, slug)
	req.Header.Set("Authorization", ownerToken)
	rec := httptest.NewRecorder()

	ld.updateLinkHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
}

func TestUpdateLinkHandler_Unauthorized(t *testing.T) {
	ld, _ := testLinkDeps(t)
	slug, ownerToken := createTestLink(t, ld)

	body := []byte(`{"url":"https://example.com/updated"}`)
	req := newChiRequest(http.MethodPatch, "/api/v1/links/"+slug, body, slug)
	req.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: ownerToken})
	rec := httptest.NewRecorder()

	ld.updateLinkHandler(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestUpdateLinkHandler_OperatorBypass(t *testing.T) {
	ld, _ := testLinkDeps(t)
	slug, _ := createTestLink(t, ld)

	body := []byte(`{"url":"https://example.com/updated"}`)
	req := newChiRequest(http.MethodPatch, "/api/v1/links/"+slug, body, slug)
	req = req.WithContext(context.WithValue(req.Context(), ctxKeyOperator, true))
	rec := httptest.NewRecorder()

	ld.updateLinkHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
}

func TestUpdateLinkHandler_ClearExpiry(t *testing.T) {
	ld, _ := testLinkDeps(t)
	slug, ownerToken := createTestLink(t, ld)

	body := []byte(`{"expires_at":""}`)
	req := newChiRequest(http.MethodPatch, "/api/v1/links/"+slug, body, slug)
	req.Header.Set("Authorization", ownerToken)
	rec := httptest.NewRecorder()

	ld.updateLinkHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
}

func TestUpdateLinkHandler_InvalidExpiresAt(t *testing.T) {
	ld, _ := testLinkDeps(t)
	slug, ownerToken := createTestLink(t, ld)

	body := []byte(`{"expires_at":"not-a-date"}`)
	req := newChiRequest(http.MethodPatch, "/api/v1/links/"+slug, body, slug)
	req.Header.Set("Authorization", ownerToken)
	rec := httptest.NewRecorder()

	ld.updateLinkHandler(rec, req)
	if rec.Code != http.StatusUnprocessableEntity && rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want validation error; body=%s", rec.Code, rec.Body.String())
	}
}

func TestDeleteLinkHandler(t *testing.T) {
	ld, _ := testLinkDeps(t)
	slug, ownerToken := createTestLink(t, ld)

	req := newChiRequest(http.MethodDelete, "/api/v1/links/"+slug, nil, slug)
	req.Header.Set("Authorization", ownerToken)
	rec := httptest.NewRecorder()

	ld.deleteLinkHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	req2 := newChiRequest(http.MethodGet, "/api/v1/links/"+slug, nil, slug)
	rec2 := httptest.NewRecorder()
	ld.getLinkHandler(rec2, req2)
	if rec2.Code != http.StatusNotFound {
		t.Fatalf("after delete status = %d, want 404", rec2.Code)
	}
}

func TestDeleteLinkHandler_Unauthorized(t *testing.T) {
	ld, _ := testLinkDeps(t)
	slug, ownerToken := createTestLink(t, ld)

	req := newChiRequest(http.MethodDelete, "/api/v1/links/"+slug, nil, slug)
	req.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: ownerToken})
	rec := httptest.NewRecorder()
	ld.deleteLinkHandler(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestResolveHandler_Redirects(t *testing.T) {
	ld, _ := testLinkDeps(t)
	slug, _ := createTestLink(t, ld)

	req := newChiRequest(http.MethodGet, "/"+slug, nil, slug)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	rec := httptest.NewRecorder()

	ld.resolveHandler(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "https://example.com/original" {
		t.Errorf("Location = %q", loc)
	}
}

func TestResolveHandler_BotSkipsClickTracking(t *testing.T) {
	ld, sqlDB := testLinkDeps(t)
	slug, _ := createTestLink(t, ld)

	req := newChiRequest(http.MethodGet, "/"+slug, nil, slug)
	req.Header.Set("User-Agent", "Googlebot/2.1")
	rec := httptest.NewRecorder()
	ld.resolveHandler(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	link, err := db.GetLinkByShortCode(context.Background(), sqlDB, slug)
	if err != nil {
		t.Fatalf("GetLinkByShortCode: %v", err)
	}
	if link.ClickCount != 0 {
		t.Errorf("click_count = %d, want 0 for bot UA", link.ClickCount)
	}
}

func TestResolveHandler_HEADSkipsClickTracking(t *testing.T) {
	ld, sqlDB := testLinkDeps(t)
	slug, _ := createTestLink(t, ld)

	handler := headMethodMiddleware(http.HandlerFunc(ld.resolveHandler))
	req := newChiRequest(http.MethodHead, "/"+slug, nil, slug)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "https://example.com/original" {
		t.Errorf("Location = %q", got)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("body = %q, want empty", rec.Body.String())
	}
	link, err := db.GetLinkByShortCode(context.Background(), sqlDB, slug)
	if err != nil {
		t.Fatalf("GetLinkByShortCode: %v", err)
	}
	if link.ClickCount != 0 {
		t.Errorf("click_count = %d, want 0 for HEAD", link.ClickCount)
	}
}

func TestResolveHandler_NotFound(t *testing.T) {
	ld, _ := testLinkDeps(t)
	req := newChiRequest(http.MethodGet, "/missing", nil, "missing")
	rec := httptest.NewRecorder()
	ld.resolveHandler(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestResolveHandler_Expired(t *testing.T) {
	ld, sqlDB := testLinkDeps(t)
	past := time.Now().Add(-time.Hour)
	link, err := db.CreateLinkCustomSlug(context.Background(), sqlDB, "expired", "https://example.com", &past)
	if err != nil {
		t.Fatalf("CreateLinkCustomSlug: %v", err)
	}

	req := newChiRequest(http.MethodGet, "/"+link.ShortCode, nil, link.ShortCode)
	rec := httptest.NewRecorder()
	ld.resolveHandler(rec, req)

	if rec.Code != http.StatusGone {
		t.Fatalf("status = %d, want 410", rec.Code)
	}
}

func TestStatsHandler(t *testing.T) {
	ld, _ := testLinkDeps(t)
	slug, _ := createTestLink(t, ld)

	req := newChiRequest(http.MethodGet, "/"+slug, nil, slug)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Referer", "https://ref.example.com")
	rec := httptest.NewRecorder()
	ld.resolveHandler(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("resolve status = %d", rec.Code)
	}

	statsReq := newChiRequest(http.MethodGet, "/"+slug+"/stats", nil, slug)
	statsRec := httptest.NewRecorder()
	ld.statsHandler(statsRec, statsReq)

	if statsRec.Code != http.StatusOK {
		t.Fatalf("stats status = %d, want 200; body=%s", statsRec.Code, statsRec.Body.String())
	}
	if strings.Contains(statsRec.Body.String(), `"ip"`) {
		t.Fatalf("public click statistics exposed a client IP: %s", statsRec.Body.String())
	}
	var envelope struct {
		OK   bool          `json:"ok"`
		Data StatsResponse `json:"data"`
	}
	if err := json.Unmarshal(statsRec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	resp := envelope.Data
	if !envelope.OK {
		t.Errorf("ok = false, want true")
	}
	if resp.TotalClicks != 1 {
		t.Errorf("total_clicks = %d, want 1", resp.TotalClicks)
	}
	if resp.Referrers["https://ref.example.com"] != 1 {
		t.Errorf("referrers = %v", resp.Referrers)
	}
	if len(resp.TimeSeries) != 1 {
		t.Errorf("time_series = %v, want 1 entry", resp.TimeSeries)
	}
}

func TestStatsHandlerLeavesTextNegotiationToAPIMiddleware(t *testing.T) {
	ld, _ := testLinkDeps(t)
	slug, _ := createTestLink(t, ld)

	req := newChiRequest(http.MethodGet, "/"+slug+"/stats", nil, slug)
	req.Header.Set("User-Agent", "curl/8.0")
	rec := httptest.NewRecorder()
	ld.statsHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var response struct {
		Data struct {
			ShortCode string `json:"short_code"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode JSON response: %v; body=%q", err, rec.Body.String())
	}
	if response.Data.ShortCode != slug {
		t.Errorf("short_code = %q, want %q", response.Data.ShortCode, slug)
	}
}

func TestValidateDestinationURL(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"https://example.com", true},
		{"http://example.com/path?x=1", true},
		{"", false},
		{"ftp://example.com", false},
		{"not-a-url", false},
		{"https://", false},
	}
	for _, c := range cases {
		_, ok := validateDestinationURL(c.in)
		if ok != c.want {
			t.Errorf("validateDestinationURL(%q) ok = %v, want %v", c.in, ok, c.want)
		}
	}
}

func TestIsBotUserAgent(t *testing.T) {
	cases := map[string]bool{
		"":                         true,
		"Mozilla/5.0":              false,
		"Googlebot/2.1":            true,
		"curl/8.0":                 true,
		"facebookexternalhit/1.1":  true,
		"Mozilla/5.0 (X11; Linux)": false,
	}
	for ua, want := range cases {
		if got := isBotUserAgent(ua); got != want {
			t.Errorf("isBotUserAgent(%q) = %v, want %v", ua, got, want)
		}
	}
}

func TestValidateDestinationURLLength(t *testing.T) {
	long := "https://example.com/" + strings.Repeat("a", maxDestinationURLLen)
	if _, ok := validateDestinationURL(long); ok {
		t.Errorf("validateDestinationURL(%d bytes) ok = true, want false", len(long))
	}

	atLimit := "https://example.com/" + strings.Repeat("a", maxDestinationURLLen-len("https://example.com/"))
	if _, ok := validateDestinationURL(atLimit); !ok {
		t.Errorf("validateDestinationURL(%d bytes) ok = false, want true", len(atLimit))
	}
}

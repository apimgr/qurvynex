package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/qurvynex/src/db"
)

func TestResolveHandlerCanonicalizesSlugCase(t *testing.T) {
	ld, sqlDB := testLinkDeps(t)
	link, err := db.CreateLinkCustomSlug(t.Context(), sqlDB, "MyLink", "https://example.com/target", nil)
	if err != nil {
		t.Fatalf("CreateLinkCustomSlug() error = %v", err)
	}
	if link.ShortCode != "mylink" {
		t.Fatalf("ShortCode = %q, want normalized mylink", link.ShortCode)
	}

	req := newChiRequest(http.MethodGet, "/MYLINK?source=test", nil, "MYLINK")
	rec := httptest.NewRecorder()
	ld.resolveHandler(rec, req)

	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want 301; body=%s", rec.Code, rec.Body.String())
	}
	if location := rec.Header().Get("Location"); !strings.HasSuffix(location, "/mylink?source=test") {
		t.Errorf("Location = %q, want lowercase canonical URL with query preserved", location)
	}
}

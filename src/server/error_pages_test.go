package server

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/qurvynex/src/apperr"
	"github.com/apimgr/qurvynex/src/applog"
)

func TestRecoverMiddlewareWritesFallbackResponse(t *testing.T) {
	handler := RecoverMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("test panic")
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusInternalServerError || !strings.Contains(response.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("panic response = %d %q", response.Code, response.Header().Get("Content-Type"))
	}
	if !strings.Contains(response.Body.String(), `"error":"SERVER_ERROR"`) {
		t.Fatalf("panic response body = %s", response.Body.String())
	}
}

func TestRequestRecoveryLogsAndReturnsCanonicalError(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "error.log")
	logger, err := applog.Open(logPath, applog.LevelWarn)
	if err != nil {
		t.Fatalf("applog.Open() error = %v", err)
	}
	d := &deps{errorLog: logger, errorLogFormat: "json", resolver: NewProxyResolver(nil)}
	requestID := "550e8400-e29b-41d4-a716-446655440000"
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	ctx := context.WithValue(request.Context(), ctxKeyRequestID, requestID)
	ctx = withRequestErrorLogger(ctx, d.logRequestError)
	request = request.WithContext(ctx)
	response := httptest.NewRecorder()
	d.recoveryMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(errors.New("connection failed"))
	})).ServeHTTP(response, request)
	if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), `"error": "SERVER_ERROR"`) {
		t.Fatalf("recovered response = %d %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "connection failed") {
		t.Fatalf("recovered response exposed internal cause: %s", response.Body.String())
	}
	if err := logger.Close(); err != nil {
		t.Fatalf("logger.Close() error = %v", err)
	}
	contents, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("os.ReadFile() error = %v", err)
	}
	if !strings.Contains(string(contents), requestID) || !strings.Contains(string(contents), "panic recovered") {
		t.Errorf("error log lacks request correlation or panic context: %s", contents)
	}
}

func TestFrontendTemplateFailureUsesFallbackResponse(t *testing.T) {
	fd, _ := testFrontendDeps(t)
	pageTmplMu.Lock()
	previous, existed := pageTmplCache["error"]
	pageTmplCache["error"] = template.New("broken")
	pageTmplMu.Unlock()
	t.Cleanup(func() {
		pageTmplMu.Lock()
		defer pageTmplMu.Unlock()
		if existed {
			pageTmplCache["error"] = previous
		} else {
			delete(pageTmplCache, "error")
		}
	})
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.Header.Set("Accept", "text/html")
	request = request.WithContext(context.WithValue(request.Context(), frontendErrorRendererKey{}, fd))
	response := httptest.NewRecorder()
	if !renderFrontendError(response, request, apperr.New(apperr.CodeServerError)) {
		t.Fatal("renderFrontendError returned false after using its fallback")
	}
	if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), "<main>") {
		t.Fatalf("fallback response = %d %s", response.Code, response.Body.String())
	}
}

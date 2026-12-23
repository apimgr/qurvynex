package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/apimgr/qurvynex/src/config"
)

func TestConcurrencyLimitBoundsActiveRequestsAndShedsExcess(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	d := &deps{cors: config.CORS{Policy: "https://client.example", HasPolicy: true, AllowedOrigins: []string{"https://client.example"}}}
	handler := d.corsMiddleware(concurrencyLimitMiddleware(1)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		<-release
		w.WriteHeader(http.StatusNoContent)
	})))

	accepted := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/test", nil))
		accepted <- response
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("request did not enter the handler")
	}

	overload := httptest.NewRecorder()
	overloadedRequest := httptest.NewRequest(http.MethodGet, "/api/v1/test", nil)
	overloadedRequest.Header.Set("Origin", "https://client.example")
	handler.ServeHTTP(overload, overloadedRequest)
	if overload.Code != http.StatusServiceUnavailable {
		t.Fatalf("overloaded request status = %d, want 503", overload.Code)
	}
	if got := overload.Header().Get("Retry-After"); got != "1" {
		t.Errorf("overloaded request Retry-After = %q, want 1", got)
	}
	if got := overload.Header().Get("Access-Control-Allow-Origin"); got != "https://client.example" {
		t.Errorf("overloaded request CORS origin = %q, want https://client.example", got)
	}
	close(release)
	select {
	case response := <-accepted:
		if response.Code != http.StatusNoContent {
			t.Errorf("accepted request status = %d, want 204", response.Code)
		}
	case <-time.After(time.Second):
		t.Fatal("accepted request did not finish after release")
	}
}

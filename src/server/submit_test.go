package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apimgr/qurvynex/src/config"
)

func TestFormSubmitMiddlewareWaitsForAndReplaysInflightResponse(t *testing.T) {
	started := make(chan struct{})
	finish := make(chan struct{})
	var calls atomic.Int32
	handler := formSubmitMiddleware(NewProxyResolver(nil), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		close(started)
		<-finish
		w.Header().Add("Set-Cookie", "one-use-view=card; Path=/; HttpOnly")
		http.Redirect(w, r, "/server/preferences?updated=1", http.StatusSeeOther)
	}))
	serve := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("theme=dark"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "same-session"})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}

	firstResult := make(chan *httptest.ResponseRecorder, 1)
	go func() { firstResult <- serve() }()
	<-started
	secondResult := make(chan *httptest.ResponseRecorder, 1)
	go func() { secondResult <- serve() }()
	time.Sleep(25 * time.Millisecond)
	close(finish)
	first, second := <-firstResult, <-secondResult
	if calls.Load() != 1 {
		t.Fatalf("form action ran %d times, want once", calls.Load())
	}
	for _, response := range []*httptest.ResponseRecorder{first, second} {
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/preferences?updated=1" || response.Header().Get("Set-Cookie") != "one-use-view=card; Path=/; HttpOnly" {
			t.Fatalf("replayed response = %d, location=%q cookie=%q", response.Code, response.Header().Get("Location"), response.Header().Get("Set-Cookie"))
		}
	}
}

func TestFormSubmitMiddlewareCompletesAndReplaysPanickingHandlerResponse(t *testing.T) {
	var calls atomic.Int32
	handler := formSubmitMiddleware(NewProxyResolver(nil), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		calls.Add(1)
		panic("test handler panic")
	}))
	serve := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("theme=dark"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "same-session"})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	first, second := serve(), serve()
	if calls.Load() != 1 {
		t.Fatalf("panicking form action ran %d times, want once", calls.Load())
	}
	if first.Code != http.StatusInternalServerError || second.Code != first.Code || second.Body.String() != first.Body.String() {
		t.Fatalf("panic response replay differs: first=%d second=%d", first.Code, second.Code)
	}
}

func TestFormSubmitMiddlewareReleasesWaiterWhenHandlerPanicsAfterWriting(t *testing.T) {
	started := make(chan struct{})
	finish := make(chan struct{})
	var calls atomic.Int32
	handler := formSubmitMiddleware(NewProxyResolver(nil), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte("partial response"))
		close(started)
		<-finish
		panic("test panic after response write")
	}))
	serve := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("theme=dark"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "same-session"})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	firstResult := make(chan *httptest.ResponseRecorder, 1)
	go func() { firstResult <- serve() }()
	<-started
	secondResult := make(chan *httptest.ResponseRecorder, 1)
	go func() { secondResult <- serve() }()
	time.Sleep(25 * time.Millisecond)
	close(finish)
	first, second := <-firstResult, <-secondResult
	if calls.Load() != 1 {
		t.Fatalf("panicking form action ran %d times, want once", calls.Load())
	}
	if first.Code != http.StatusInternalServerError || second.Code != first.Code || second.Body.String() != first.Body.String() {
		t.Fatalf("panic response did not release and replay: first=%d %q second=%d %q", first.Code, first.Body.String(), second.Code, second.Body.String())
	}
}

func TestFormSubmitMiddlewareKeysIdentityMethodPathAndBody(t *testing.T) {
	guard := &formSubmissionGuard{submissions: make(map[string]*formSubmission), resolver: NewProxyResolver(nil)}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("theme=dark"))
	request.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: "owner-one"})
	key := guard.key(request, []byte("theme=dark"))
	variants := []*http.Request{
		httptest.NewRequest(http.MethodPost, "/server/preferences", nil),
		httptest.NewRequest(http.MethodPost, "/server/tokens", nil),
		httptest.NewRequest(http.MethodGet, "/server/preferences", nil),
	}
	for _, variant := range variants {
		if got := guard.key(variant, []byte("theme=light")); got == key {
			t.Fatal("different identity, method, path, or body shared a submission key")
		}
	}
}

func TestFormSubmitMiddlewareDropsCompletedKeyAfterFiveSeconds(t *testing.T) {
	guard := &formSubmissionGuard{submissions: make(map[string]*formSubmission)}
	first, created := guard.begin("key")
	if !created {
		t.Fatal("first request did not create the in-flight entry")
	}
	guard.complete("key", first, formSubmissionResponse{status: http.StatusOK})
	if _, created := guard.begin("key"); created {
		t.Fatal("completed key was dropped before its retention window")
	}
	guard.mu.Lock()
	first.expiresAt = time.Now().Add(-time.Second)
	guard.mu.Unlock()
	if _, created := guard.begin("key"); !created {
		t.Fatal("completed key remained after its retention window")
	}
}

func TestFormSubmitMiddlewareOnlyGuardsURLEncodedAndMultipartPosts(t *testing.T) {
	for _, request := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "/", nil),
		httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{}")),
	} {
		if stateChangingFormPost(request) {
			t.Fatalf("unexpected guard for %s %q", request.Method, request.Header.Get("Content-Type"))
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("url=https%3A%2F%2Fexample.com"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if !stateChangingFormPost(request) {
		t.Fatal("URL-encoded POST was not guarded")
	}
}

func TestFormSubmitMiddlewareHashesRawBodyAfterCSRFParsing(t *testing.T) {
	d := testDeps(t)
	d.csrf = config.CSRF{Enabled: true}
	current, _ := d.secretKeys.CSRFKeys()
	token := signCSRFCookie(current, "", make([]byte, 32))
	var calls atomic.Int32
	guarded := formSubmitMiddleware(d.resolver, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	handler := d.csrfMiddleware(guarded)
	for _, value := range []string{"one", "two"} {
		form := url.Values{"csrf_token": {token}, "value": {value}}
		request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusNoContent {
			t.Fatalf("POST response = %d %q, want 204", response.Code, response.Body.String())
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("different form bodies ran the action %d times, want 2", calls.Load())
	}
}

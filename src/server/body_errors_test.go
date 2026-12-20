package server

import (
	"errors"
	"net/http"
	"testing"

	"github.com/apimgr/qurvynex/src/apperr"
)

func TestRequestBodyDecodeErrorMapsSizeLimit(t *testing.T) {
	tooLarge := requestBodyDecodeError(&http.MaxBytesError{Limit: 10})
	if tooLarge.Code != apperr.CodeContentTooLarge || tooLarge.HTTPStatus != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body error = %+v, want CONTENT_TOO_LARGE/413", tooLarge)
	}
	malformed := requestBodyDecodeError(errors.New("invalid JSON"))
	if malformed.Code != apperr.CodeBadRequest {
		t.Fatalf("malformed body error = %+v, want BAD_REQUEST", malformed)
	}
}

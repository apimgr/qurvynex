package server

import (
	"errors"
	"net/http"

	"github.com/apimgr/qurvynex/src/apperr"
)

func requestBodyDecodeError(err error) *apperr.AppError {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return apperr.New(apperr.CodeContentTooLarge)
	}
	return apperr.New(apperr.CodeBadRequest)
}

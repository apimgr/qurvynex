package server

import (
	"net/http"
	"sync/atomic"

	"github.com/apimgr/qurvynex/src/apperr"
)

type activeRequestLimiter struct {
	active atomic.Int64
	limit  atomic.Int64
}

func newActiveRequestLimiter(limit int) *activeRequestLimiter {
	l := &activeRequestLimiter{}
	l.SetLimit(limit)
	return l
}

func (l *activeRequestLimiter) SetLimit(limit int) {
	if limit < 1 {
		limit = 1
	}
	l.limit.Store(int64(limit))
}

func (l *activeRequestLimiter) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if l.active.Add(1) > l.limit.Load() {
			l.active.Add(-1)
			w.Header().Set("Retry-After", "1")
			sendError(w, r, apperr.New(apperr.CodeMaintenance))
			return
		}
		defer l.active.Add(-1)
		next.ServeHTTP(w, r)
	})
}

// concurrencyLimitMiddleware bounds active request work to CPU-scaled
// workers and sheds excess work immediately instead of queuing goroutines.
func concurrencyLimitMiddleware(workers int) func(http.Handler) http.Handler {
	limiter := newActiveRequestLimiter(workers)
	return func(next http.Handler) http.Handler {
		return limiter.middleware(next)
	}
}

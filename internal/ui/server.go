package ui

import (
	"encoding/json"
	"net/http"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Server is the UI's HTTP surface.
type Server struct {
	// Reader is the informer cache. The UI never reads Secrets.
	Reader client.Reader
	// Ready reports whether the cache has synced; API routes return 503 until then.
	Ready func() bool
	Now   func() time.Time
	// Actions enables the write routes. Nil means the UI is read-only.
	Actions *Actions
}

// Routes returns the unauthenticated route table. Wrap it with Middleware.
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+HealthPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /api/v1/summary", s.summary)
	mux.HandleFunc("GET /{$}", s.overview)
	mux.HandleFunc("GET /vulnerabilities", s.vulns)
	mux.HandleFunc("GET /to-review", s.review)
	mux.HandleFunc("GET /images/{digest}", s.image)
	mux.HandleFunc("GET /review-log", s.reviewLog)
	// Old page names, linked from earlier Slack messages and bookmarks.
	mux.HandleFunc("GET /verdicts", redirect("/to-review", oldVerdictsQuery))
	mux.HandleFunc("GET /overrides", redirect("/review-log", nil))
	if s.Actions != nil {
		mux.HandleFunc("GET /override", s.formPage)
		mux.HandleFunc("POST /override", s.submit)
	}
	mux.HandleFunc("GET /static/app.css", staticCSS)
	return secureHeaders(mux)
}

func (s *Server) summary(w http.ResponseWriter, r *http.Request) {
	if s.Ready != nil && !s.Ready() {
		http.Error(w, "cache not synced", http.StatusServiceUnavailable)
		return
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	sum, err := SummaryFrom(r.Context(), s.Reader, now())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, sum)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

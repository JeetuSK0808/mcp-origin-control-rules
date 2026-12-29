// VERA rule-pack fixture. Original minimized reproductions (not copied from any
// project source); parse-only, not meant to compile. Models a net/http auth
// middleware that forwards every request without checking (inert control).
package mw

// --- vulnerable: auth-named middleware whose wrapped handler only forwards ---
// ruleid: inert-auth-middleware-passthrough-go
func requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
	})
}

// --- safe: the middleware denies before forwarding ---
// ok: inert-auth-middleware-passthrough-go
func requireAuthReal(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != secret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// --- safe: not an auth-named middleware; a bare passthrough is fine ---
// ok: inert-auth-middleware-passthrough-go
func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
	})
}

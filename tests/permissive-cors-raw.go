// VERA rule-pack fixture. Original minimized reproductions (not copied from any
// project source); parse-only, not meant to compile. Models hand-rolled CORS in
// a raw net/http handler (origin reflection).
package server

// --- vulnerable: ACAO reflects the request Origin header ---
func handler(w http.ResponseWriter, r *http.Request) {
	// ruleid: permissive-cors-reflect-origin-go
	w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
}

// --- safe: ACAO pinned to an explicit origin ---
func handlerSafe(w http.ResponseWriter, r *http.Request) {
	// ok: permissive-cors-reflect-origin-go
	w.Header().Set("Access-Control-Allow-Origin", "https://app.example.com")
}

// --- safe: reflecting the Origin into a non-CORS header is not this flaw ---
func handlerOther(w http.ResponseWriter, r *http.Request) {
	// ok: permissive-cors-reflect-origin-go
	w.Header().Set("Vary", r.Header.Get("Origin"))
}

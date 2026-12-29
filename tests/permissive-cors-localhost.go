// VERA rule-pack fixture. Original minimized reproductions (not copied from any
// project source); parse-only, not meant to compile. Models rs/cors and
// go-chi/cors options (cf. CVE-2026-11624 / CVE-2026-9739).
package server

// --- vulnerable: wildcard origin + credentials ---
// ruleid: permissive-cors-wildcard-credentials-go
var corsOpts = cors.Options{AllowedOrigins: []string{"*"}, AllowCredentials: true}

// --- safe: explicit origin allowlist with credentials ---
// ok: permissive-cors-wildcard-credentials-go
var corsOptsSafe = cors.Options{
	AllowedOrigins:   []string{"https://app.example.com"},
	AllowCredentials: true,
}

// --- safe: wildcard origin but no credentials ---
// ok: permissive-cors-wildcard-credentials-go
var corsOptsNoCreds = cors.Options{AllowedOrigins: []string{"*"}, AllowCredentials: false}

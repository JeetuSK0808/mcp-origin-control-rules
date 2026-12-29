// VERA rule-pack fixture. Original minimized reproductions (not copied from any
// project source); parse-only, not meant to compile.
package auth

// --- vulnerable: auth guard that can never deny ---
// ruleid: inert-auth-guard-returns-constant-go
func checkAuth(r *http.Request) bool { return true }

// --- vulnerable: method receiver form, also inert ---
// ruleid: inert-auth-guard-returns-constant-go
func (a *Authenticator) Verify(token string) bool { return true }

// --- safe: guard actually validates ---
// ok: inert-auth-guard-returns-constant-go
func checkAuthReal(r *http.Request) bool { return r.Header.Get("X-Api-Key") == secret }

// --- safe: not an auth function; returning true is fine ---
// ok: inert-auth-guard-returns-constant-go
func computeSum(a int, b int) bool { return true }

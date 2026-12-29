// VERA rule-pack fixture. Original minimized reproductions (not copied from any
// project source); parse-only, not meant to compile. The two upgraders model
// gorilla/websocket and coder/websocket, both conventionally imported as
// `websocket`.
package transport

// --- vulnerable: gorilla CheckOrigin always allows (CSWSH) ---
// ruleid: missing-websocket-origin-check-go
var gorillaUpgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

// --- vulnerable: coder/websocket origin verification skipped ---
// ruleid: missing-websocket-origin-check-go
var acceptOpts = websocket.AcceptOptions{InsecureSkipVerify: true}

// --- safe: Origin checked against an allowlist ---
// ok: missing-websocket-origin-check-go
var gorillaUpgraderSafe = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		return r.Header.Get("Origin") == "https://app.example.com"
	},
}

// --- safe: explicit origin patterns ---
// ok: missing-websocket-origin-check-go
var acceptOptsSafe = websocket.AcceptOptions{OriginPatterns: []string{"app.example.com"}}

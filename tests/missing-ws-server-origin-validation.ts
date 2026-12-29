// VERA rule-pack fixture. Original minimized reproductions (not copied from any
// project source); parse-only, not meant to run. Models the Node `ws` library
// server surface (no Origin check by default).

// --- vulnerable: ws server with no verifyClient (no Origin check) ---
// ruleid: missing-ws-server-origin-check-typescript
const wss = new WebSocketServer({ port: 8080 });

// --- vulnerable: ws server via the WebSocket.Server alias, no verifyClient ---
// ruleid: missing-ws-server-origin-check-typescript
const wss2 = new WebSocket.Server({ port: 8081, path: "/ws" });

// --- vulnerable: ws server via the ws.Server alias, no verifyClient ---
// ruleid: missing-ws-server-origin-check-typescript
const wss3 = new ws.Server({ server: httpServer });

// --- safe: verifyClient checks the Origin against an allowlist ---
// ok: missing-ws-server-origin-check-typescript
const wss4 = new WebSocketServer({
  port: 8082,
  verifyClient: (info) => info.origin === "https://app.example.com",
});

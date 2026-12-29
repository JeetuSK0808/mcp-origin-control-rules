// VERA rule-pack fixture. Original minimized reproductions (not copied from any
// project source); parse-only, not meant to run. Models hand-rolled CORS in a
// raw Node/Express handler (origin reflection; cf. CVE-2026-54290).

// --- vulnerable: ACAO reflects req.headers.origin (property access) ---
// ruleid: permissive-cors-reflect-origin-typescript
res.setHeader("Access-Control-Allow-Origin", req.headers.origin);

// --- vulnerable: ACAO reflects req.headers["origin"] via res.header() ---
// ruleid: permissive-cors-reflect-origin-typescript
res.header("Access-Control-Allow-Origin", req.headers["origin"]);

// --- vulnerable: ACAO reflects req.headers.origin via res.set() ---
// ruleid: permissive-cors-reflect-origin-typescript
res.set("Access-Control-Allow-Origin", req.headers.origin);

// --- safe: ACAO pinned to an explicit origin ---
// ok: permissive-cors-reflect-origin-typescript
res.setHeader("Access-Control-Allow-Origin", "https://app.example.com");

// --- safe: reflecting the Origin into a non-CORS header is not this flaw ---
// ok: permissive-cors-reflect-origin-typescript
res.setHeader("Vary", req.headers.origin);

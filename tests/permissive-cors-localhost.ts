// VERA rule-pack fixture. Original minimized reproductions (not copied from any
// project source); parse-only, not meant to run. Models express `cors` config
// (cf. CVE-2026-54290 origin-reflection-with-credentials).

// --- vulnerable: wildcard origin + credentials ---
// ruleid: permissive-cors-wildcard-credentials-typescript
app.use(cors({ origin: "*", credentials: true }));

// --- vulnerable: reflected origin + credentials (origin:true) ---
// ruleid: permissive-cors-wildcard-credentials-typescript
app.use(cors({ origin: true, credentials: true }));

// --- safe: explicit origin + credentials ---
// ok: permissive-cors-wildcard-credentials-typescript
app.use(cors({ origin: "https://app.example.com", credentials: true }));

// --- safe: wildcard origin but no credentials ---
// ok: permissive-cors-wildcard-credentials-typescript
app.use(cors({ origin: "*" }));

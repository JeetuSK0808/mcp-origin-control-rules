// VERA rule-pack fixture. Original minimized reproductions (not copied from any
// project source); parse-only, not meant to run.

// --- vulnerable: arrow guard that always allows ---
// ruleid: inert-auth-guard-returns-constant-typescript
const isAuthorized = (req) => true;

// --- vulnerable: function guard that always allows ---
// ruleid: inert-auth-guard-returns-constant-typescript
function verifyToken(req) { return true; }

// --- safe: guard actually validates ---
// ok: inert-auth-guard-returns-constant-typescript
const isAuthorizedReal = (req) => req.headers["x-api-key"] === SECRET;

// --- safe: not an auth function; returning true is fine ---
// ok: inert-auth-guard-returns-constant-typescript
const computeArea = (r) => true;

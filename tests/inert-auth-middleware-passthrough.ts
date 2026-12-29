// VERA rule-pack fixture. Original minimized reproductions (not copied from any
// project source); parse-only, not meant to run. Models an Express auth
// middleware that forwards every request without checking (inert control).

// --- vulnerable: auth-named middleware whose body only calls next() ---
// ruleid: inert-auth-middleware-passthrough-typescript
function requireAuth(req, res, next) { next(); }

// --- vulnerable: arrow middleware that forwards unconditionally ---
// ruleid: inert-auth-middleware-passthrough-typescript
const ensureAdmin = (req, res, next) => next();

// --- vulnerable: arrow with a block body that only calls next() ---
// ruleid: inert-auth-middleware-passthrough-typescript
const verifyToken = (req, res, next) => { next(); };

// --- safe: the middleware actually denies before forwarding ---
// ok: inert-auth-middleware-passthrough-typescript
function requireAuthReal(req, res, next) {
  if (!req.headers["x-api-key"]) return res.sendStatus(401);
  next();
}

// --- safe: not an auth-named middleware; a bare passthrough is fine ---
// ok: inert-auth-middleware-passthrough-typescript
const logRequest = (req, res, next) => next();

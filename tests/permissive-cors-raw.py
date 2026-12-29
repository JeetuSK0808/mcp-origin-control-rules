# VERA rule-pack fixture. Original minimized reproductions (not copied from any
# project source); parse-only, not meant to run. Models hand-rolled CORS in
# Flask / aiohttp / Starlette response handlers, plus the flask-cors and
# aiohttp-cors extensions.


# ============================================================================
# permissive-cors-reflect-origin-python  (origin reflection via raw headers)
# ============================================================================

# --- vulnerable: ACAO reflects the request Origin (Flask after_request style) ---
# ruleid: permissive-cors-reflect-origin-python
resp.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin")

# --- vulnerable: ACAO reflects the request Origin via subscript (aiohttp/Starlette) ---
# ruleid: permissive-cors-reflect-origin-python
response.headers["Access-Control-Allow-Origin"] = request.headers["Origin"]

# --- safe: ACAO pinned to an explicit origin, not echoed from the request ---
# ok: permissive-cors-reflect-origin-python
resp.headers["Access-Control-Allow-Origin"] = "https://app.example.com"

# --- safe: reflecting the Origin into a non-CORS header is not this flaw ---
# ok: permissive-cors-reflect-origin-python
resp.headers["X-Debug-Origin"] = request.headers.get("Origin")


# ============================================================================
# permissive-cors-raw-wildcard-credentials-python  (ACAO "*" + creds "true")
# ============================================================================

# --- vulnerable: wildcard origin + credentials set on the response by hand ---
def add_cors_headers(resp):
    # ruleid: permissive-cors-raw-wildcard-credentials-python
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp

# --- safe: explicit origin with credentials (not a wildcard) ---
def add_cors_headers_safe(resp):
    # ok: permissive-cors-raw-wildcard-credentials-python
    resp.headers["Access-Control-Allow-Origin"] = "https://app.example.com"
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp

# --- safe: wildcard origin but credentials not enabled ---
def add_cors_headers_nocreds(resp):
    # ok: permissive-cors-raw-wildcard-credentials-python
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp


# ============================================================================
# flask-cors-wildcard-credentials-python  (flask-cors extension)
# ============================================================================

# --- vulnerable: credentials on, origins omitted (flask-cors default is "*") ---
# ruleid: flask-cors-wildcard-credentials-python
CORS(app, supports_credentials=True)

# --- vulnerable: explicit wildcard origin + credentials ---
# ruleid: flask-cors-wildcard-credentials-python
CORS(app, origins="*", supports_credentials=True)

# --- vulnerable: wildcard list origin + credentials (kwargs reversed) ---
# ruleid: flask-cors-wildcard-credentials-python
CORS(app, supports_credentials=True, origins=["*"])

# --- vulnerable: per-view decorator, credentials on, origin defaults to "*" ---
# ruleid: flask-cors-wildcard-credentials-python
@cross_origin(supports_credentials=True)
def whoami():
    return current_user()

# --- safe: explicit origin allowlist with credentials ---
# ok: flask-cors-wildcard-credentials-python
CORS(app, origins=["https://app.example.com"], supports_credentials=True)

# --- safe: wildcard origin but credentials not enabled ---
# ok: flask-cors-wildcard-credentials-python
CORS(app, origins="*")

# --- safe: resources-based config with explicit origin (not flagged) ---
# ok: flask-cors-wildcard-credentials-python
CORS(app, resources={r"/api/*": {"origins": "https://app.example.com"}}, supports_credentials=True)

# --- safe: decorator with an explicit origin + credentials ---
# ok: flask-cors-wildcard-credentials-python
@cross_origin(origins=["https://app.example.com"], supports_credentials=True)
def profile():
    return current_user()


# ============================================================================
# aiohttp-cors-wildcard-credentials-python  (aiohttp-cors extension)
# ============================================================================

# --- vulnerable: "*" default mapped to a credentials-enabled ResourceOptions ---
# ruleid: aiohttp-cors-wildcard-credentials-python
cors = aiohttp_cors.setup(app, defaults={"*": aiohttp_cors.ResourceOptions(allow_credentials=True, expose_headers="*")})

# --- safe: credentials mapped only to an explicit origin ---
# ok: aiohttp-cors-wildcard-credentials-python
cors_safe = aiohttp_cors.setup(app, defaults={"https://app.example.com": aiohttp_cors.ResourceOptions(allow_credentials=True)})

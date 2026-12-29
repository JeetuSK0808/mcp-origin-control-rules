# VERA rule-pack fixture. Original minimized reproductions (not copied from any
# project source); parse-only, not meant to run.


# --- vulnerable: auth guard that can never deny (returns True) ---
# ruleid: inert-auth-guard-returns-constant-python
def verify_api_key(request):
    return True


# --- vulnerable: auth guard that is a no-op (never raises) ---
# ruleid: inert-auth-guard-returns-constant-python
def require_admin(request):
    pass


# --- safe: guard actually validates and denies ---
# ok: inert-auth-guard-returns-constant-python
def verify_api_key_real(request):
    key = request.headers.get("x-api-key")
    if key != EXPECTED_KEY:
        raise PermissionError("bad key")
    return True


# --- safe: not an auth function; returning True is fine ---
# ok: inert-auth-guard-returns-constant-python
def compute_total(items):
    return True


# --- vulnerable: auth middleware installed with the key hardwired to None ---
# ruleid: auth-middleware-empty-credential-python
add_api_key_middleware(app, get_keys=lambda: (None, admin_api_key))

# ruleid: auth-middleware-empty-credential-python
install_auth_middleware(app, api_key=None)

# --- safe: real key supplied ---
# ok: auth-middleware-empty-credential-python
add_api_key_middleware(app, get_keys=lambda: (regular_api_key, admin_api_key))

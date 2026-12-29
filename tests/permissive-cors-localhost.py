# VERA rule-pack fixture. Original minimized reproductions (not copied from any
# project source); parse-only, not meant to run.
from fastapi import FastAPI
from starlette.middleware.cors import CORSMiddleware

app = FastAPI()

# --- vulnerable: wildcard origin + credentials (kwargs in either order) ---
# ruleid: permissive-cors-wildcard-credentials-python
app.add_middleware(
    CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"]
)

# ruleid: permissive-cors-wildcard-credentials-python
app.add_middleware(CORSMiddleware, allow_credentials=True, allow_origins=["*"])

# --- safe: explicit origin allowlist with credentials ---
# ok: permissive-cors-wildcard-credentials-python
app.add_middleware(
    CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True
)

# --- safe: wildcard origin but no credentials (browser ignores creds) ---
# ok: permissive-cors-wildcard-credentials-python
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=False)

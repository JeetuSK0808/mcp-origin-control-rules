# VERA rule-pack fixture. Original minimized reproductions (not copied from any
# project source); parse-only, not meant to run. Models the Python `websockets`
# library server surface (no Origin check unless origins=[...] is passed).

# --- vulnerable: serve() with no origins allowlist ---
# ruleid: missing-websockets-origin-allowlist-python
server = websockets.serve(echo, "localhost", 8765)

# --- vulnerable: fully-qualified websockets.server.serve() with no origins ---
# ruleid: missing-websockets-origin-allowlist-python
server2 = websockets.server.serve(echo, "127.0.0.1", 8766)

# --- safe: origins allowlist pins the accepted Origin values ---
# ok: missing-websockets-origin-allowlist-python
server3 = websockets.serve(echo, "localhost", 8765, origins=["https://app.example.com"])

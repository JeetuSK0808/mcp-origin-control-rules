# VERA rule-pack fixture. Original minimized reproductions (not copied from any
# project source); parse-only, not meant to run. Models the MCP Python SDK
# transport-security surface (cf. CVE-2025-66416 class).
from mcp.server.transport_security import (
    TransportSecuritySettings,
    TransportSecurityMiddleware,
)


# --- vulnerable: DNS-rebinding protection explicitly disabled ---
# ruleid: missing-mcp-transport-dns-rebinding-protection-python
settings = TransportSecuritySettings(enable_dns_rebinding_protection=False)

# --- vulnerable: security middleware built with no settings (protection off) ---
# ruleid: missing-mcp-transport-dns-rebinding-protection-python
middleware = TransportSecurityMiddleware(None)


# --- safe: protection on, hosts/origins pinned to loopback ---
# ok: missing-mcp-transport-dns-rebinding-protection-python
safe_settings = TransportSecuritySettings(
    enable_dns_rebinding_protection=True,
    allowed_hosts=["127.0.0.1:*", "localhost:*"],
    allowed_origins=["http://127.0.0.1:*", "http://localhost:*"],
)

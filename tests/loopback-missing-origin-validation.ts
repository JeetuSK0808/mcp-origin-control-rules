// VERA rule-pack fixture. Original minimized reproductions (not copied from any
// project source); parse-only, not meant to run. Models the MCP TypeScript SDK
// transport surface (CVE-2025-66414 / GHSA-w48q-cv73-mx4w).

// --- vulnerable: StreamableHTTP transport without rebinding protection ---
// ruleid: missing-mcp-streamable-http-rebinding-protection-typescript
const t1 = new StreamableHTTPServerTransport({ sessionIdGenerator: () => randomUUID() });

// --- vulnerable: legacy SSE transport (no built-in Origin/Host check) ---
// ruleid: legacy-mcp-sse-transport-review-typescript
const t2 = new SSEServerTransport("/messages", res);

// --- safe: StreamableHTTP transport with rebinding protection + allowlist ---
// ok: missing-mcp-streamable-http-rebinding-protection-typescript
const t3 = new StreamableHTTPServerTransport({
  sessionIdGenerator: () => randomUUID(),
  enableDnsRebindingProtection: true,
  allowedHosts: ["127.0.0.1:3000", "localhost:3000"],
  allowedOrigins: ["http://127.0.0.1:3000"],
});

// --- safe: stdio transport has no network surface ---
// ok: legacy-mcp-sse-transport-review-typescript
const t4 = new StdioServerTransport();

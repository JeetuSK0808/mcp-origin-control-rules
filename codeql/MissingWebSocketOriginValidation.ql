/**
 * @name Missing Origin/Host validation on a loopback-bound HTTP/SSE/WebSocket transport
 * @description An HTTP/SSE/WebSocket server transport is created without Origin or
 *              Host validation. A localhost-bound, unauthenticated server is then
 *              reachable cross-origin via DNS rebinding or cross-site WebSocket
 *              hijacking (cf. CVE-2025-49596 MCP Inspector, CVE-2025-66414 MCP TS SDK).
 * @kind problem
 * @problem.severity error
 * @security-severity 8.1
 * @precision medium
 * @id tqg/vera/missing-transport-origin-validation
 * @tags security
 *       external/cwe/cwe-1385
 *       external/cwe/cwe-346
 *
 * STUB: reviewed skeleton, not yet compiled. Confirm library predicate names
 * against the installed codeql/javascript-all version before use. Language: JavaScript/TypeScript.
 */

import javascript

/**
 * A construction of an HTTP/SSE MCP server transport, e.g.
 *   new StreamableHTTPServerTransport({...})
 *   new SSEServerTransport(endpoint, res)
 */
class HttpServerTransport extends DataFlow::NewNode {
  HttpServerTransport() {
    this.getCalleeName() = "StreamableHTTPServerTransport" or
    this.getCalleeName() = "SSEServerTransport"
  }

  /** The options object literal passed to the constructor, if any. */
  DataFlow::ObjectLiteralNode getOptions() { result = this.getAnArgument() }
}

/**
 * Holds if `opts` sets one of the SDK's origin/host-protection options.
 */
predicate enablesOriginProtection(DataFlow::ObjectLiteralNode opts) {
  exists(string p |
    p = ["enableDnsRebindingProtection", "allowedHosts", "allowedOrigins"] and
    exists(opts.getAPropertyWrite(p))
  )
}

/**
 * Holds if the file reads the Origin or Host request header anywhere, which is a
 * (weak) proxy for performing an external origin check in middleware.
 * TODO: tighten to a guard that is on the control-flow path of the handshake and
 * that can actually deny; this over-approximation keeps precision at `medium`.
 */
predicate readsOriginOrHostHeader(File f) {
  exists(DataFlow::CallNode get |
    get.getFile() = f and
    get.getCalleeName() = ["get", "header"] and
    get.getArgument(0).getStringValue().toLowerCase() = ["origin", "host"]
  )
}

from HttpServerTransport t
where
  not enablesOriginProtection(t.getOptions()) and
  not readsOriginOrHostHeader(t.getFile())
select t,
  "HTTP/SSE transport is created without Origin/Host validation " +
    "(no enableDnsRebindingProtection/allowedHosts/allowedOrigins and no Origin/Host header check in this file). " +
    "Reachable cross-origin via DNS rebinding when bound to loopback. CWE-1385."

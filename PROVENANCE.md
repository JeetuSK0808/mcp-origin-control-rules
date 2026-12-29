# Provenance and licensing - VERA detection rule-pack

Recorded so that nothing here is ever misattributed, and so the pack can be
released or upstreamed cleanly. Verified 2026-12-27.

## Fixtures (tests/)

Every file in `tests/` is an **original, minimized reproduction written for this
rule-pack**. None is copied from any project's source tree. They are deliberately
tiny, parse-only (they are not meant to compile or run), and exist only to pin
each rule's true-positive and true-negative behaviour. Because no third-party
code is embedded, no external code license attaches to the fixtures; Jeetu may
license them with the rest of the pack.

This matters: the dataset the VERA benchmark grows from must never relabel
another project's code or data as Jeetu's. These fixtures are safe to publish
because they are his pack's own synthetic samples. Any *real-world* reproducers
added later (minimized from an actual CVE commit) must carry their upstream
license and commit URL in a per-sample manifest - do not fold third-party source
into this pack without that.

## Rule-pattern provenance

The patterns encode a flaw class documented from two sources. Keep the two kinds
separate when writing them up.

### A. Public CVEs / advisories (web-verified)

- **CVE-2025-49596** - Anthropic MCP Inspector; missing Origin validation enabled
  DNS rebinding (chained with CSRF / the 0.0.0.0-day), fixed in 0.14.1 by adding
  Origin-header validation + a session token. NVD classes it CWE-306.
  https://nvd.nist.gov/vuln/detail/CVE-2025-49596
- **CVE-2025-66414** (GHSA-w48q-cv73-mx4w) - MCP TypeScript SDK; DNS-rebinding
  protection off by default for HTTP-based servers (`StreamableHTTPServerTransport`
  and `SSEServerTransport`), fixed in 1.24.0. "Insecure default."
  https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-w48q-cv73-mx4w
- **CVE-2026-11624** - googleapis/mcp-toolbox (genai-toolbox); Origin Validation
  Error - `--allowed-origins` did not validate the Host; defaults allowed all
  origins/hosts; fixed in 0.25.0 (added `--allowed-hosts` + a startup warning).
  https://nvd.nist.gov/vuln/detail/CVE-2026-11624
- **CVE-2026-9739** and **CVE-2026-54290** - related CORS-misconfiguration IDs seen
  in the same advisory space (wildcard CORS / reflected origin with credentials in
  the MCP-toolbox and express-cors ecosystems). Confirm the exact ID and affected
  scope against NVD/OSV before citing either in the paper; they are cited here as
  class exemplars, not as Jeetu's findings.

Broader class context (origin/Host validation swept across MCP SDKs in 2026):
Python SDK CVE-2025-66416, Go SDK CVE-2026-34742, docker/mcp-gateway
CVE-2025-64443, and others logged in `~/security-research/CVE-LANES.md`. Verify
any specific ID on NVD/OSV before putting it in print.

### B. Jeetu's own disclosed findings (his research)

These motivate the rules but are **not public CVEs**; several are staged or in
triage. Do not present them as assigned CVE IDs. Source of record:
`~/security-research/` (findings/ reports) and `~/security-research/CVE-LANES.md`.

- **Dynamo realtime/robot WebSocket, missing Origin -> CSWSH** - the anchor for
  `missing-websocket-origin-check-go`. Staged to NVIDIA PSIRT.
- **mcp-playwright HTTP/SSE transport, no Origin/Host validation; dead `corsOrigins`
  config** - anchors `legacy-mcp-sse-transport-review-typescript` and the CodeQL
  `InertSecurityConfigField.ql` (control defined but never read).
- **SGLang EPD encoder auth middleware installed with the regular key hardwired to
  None (inert middleware)** - the anchor for `auth-middleware-empty-credential-python`.
  GHSA in triage; not public.
- **TensorRT-LLM `serve` auth applied to every sibling route** - the *safe*
  counterexample the sibling-path query is calibrated against (the correct pattern).

## 2026-12-27 expansion (added rules, fixtures, and CodeQL stubs)

The pack was extended on 2026-12-27 with 10 additional Semgrep rules (files
`semgrep/permissive-cors-raw.yml`, `semgrep/missing-ws-server-origin-validation.yml`,
`semgrep/inert-auth-middleware-passthrough.yml`), their fixtures under `tests/`,
and 2 additional CodeQL query stubs (`SiblingRouteMissingAuthGuardExpress.ql`,
`InconsistentMuxHandlerAuthGo.ql`). They broaden framework coverage of the same
three flaw classes: Flask / aiohttp / Starlette hand-rolled CORS, the flask-cors
and aiohttp-cors extensions, raw Node/Express and Go net/http CORS, the Node `ws`
and Python `websockets` server surfaces, Express and net/http inert passthrough
middleware, and the Express / Go-mux halves of the sibling-route asymmetry
(whole-program, hence CodeQL).

Provenance of the additions:

- **Fixtures** are original minimized synthetic reproductions written for this
  pack, exactly as the originals above - no third-party source is embedded and no
  project's code is relabeled as Jeetu's.
- **No new CVE IDs were introduced.** The new CORS rules reuse the class-exemplar
  advisories already cited by the existing permissive-cors rules (CVE-2026-54290,
  origin reflection with credentials; CVE-2026-11624 class). Treat them exactly as
  section A does - public disclosures, NOT author findings - and confirm the exact
  ID and affected scope on NVD/OSV before citing either in print.
- **flask-cors / aiohttp-cors wildcard-plus-credentials** are documented framework
  default footguns (CWE-942), not CVEs and not author findings; each rule links to
  the library's own docs. The `ws` / `websockets` "no Origin check by default"
  behaviour is likewise documented library behaviour (CWE-1385), not a finding.
- **AI assistance:** the new patterns, fixtures, and query skeletons were drafted
  by an AI assistant (Claude) to Jeetu's design; Jeetu reviews, owns, and submits.
  Credit: **Satyajeeth Suresh Kannan**. The disclosure line below is unchanged.
- The CodeQL additions are reviewed skeletons (not compiled), carrying the same
  STUB caveats and TODO markers as the originals. `qlpack.yml` gained a
  `codeql/go-all` dependency for the Go query.

## Licensing guidance for release / upstreaming

- **Semgrep rules** already declare `license: LGPL-2.1-only` in metadata, matching
  the `semgrep/semgrep-rules` registry license. Keep that if upstreaming there.
- **CodeQL queries** - `github/codeql` query source is MIT-licensed; match it if
  upstreaming there. For a standalone CodeQL pack in his own repo, his choice.
- **The pack as a whole / fixtures** - Jeetu's call for his own release (a
  permissive license such as Apache-2.0 or MIT reads well for a benchmark baseline
  detector). Decide at release; do not block the build on it.

## CWE references

- CWE-1385 Missing Origin Validation in WebSockets - https://cwe.mitre.org/data/definitions/1385.html
- CWE-346 Origin Validation Error - https://cwe.mitre.org/data/definitions/346.html
- CWE-942 Permissive Cross-domain Policy with Untrusted Domain - https://cwe.mitre.org/data/definitions/942.html
- CWE-693 Protection Mechanism Failure - https://cwe.mitre.org/data/definitions/693.html
- CWE-862 Missing Authorization - https://cwe.mitre.org/data/definitions/862.html
- CWE-285 Improper Authorization - https://cwe.mitre.org/data/definitions/285.html
- CWE-1188 Insecure Default Initialization of Resource - https://cwe.mitre.org/data/definitions/1188.html

## AI-assistance disclosure line (paste into each PR body)

> Parts of this contribution (rule patterns, test fixtures, and query skeletons)
> were drafted with AI assistance (Claude) and then reviewed, tested, and edited
> by me. I take responsibility for the content. - Satyajeeth Suresh Kannan

This matches Jeetu's disclosure norm: state AI use once, plainly, with the core
fact (the AI drafted the rules; he reviewed and owns them) never dropped.

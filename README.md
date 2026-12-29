# Static-analysis rule-pack: inert, sibling-path, and missing-Origin controls in AI-serving and MCP code

Static-analysis rules that detect the recurring flaw class behind Jeetu's
model-serving / MCP vulnerability research: **a security control that is present
but inert, or applied on one path but not its sibling**, plus the two concrete
shapes it most often takes in serving/MCP code:

1. **Missing Origin/Host validation on loopback-bound HTTP/SSE/WebSocket transports** - a transport meant for localhost is reachable from any page the victim visits, via DNS rebinding or cross-site WebSocket hijacking (CSWSH). Canonical cases: CVE-2025-49596 (MCP Inspector), CVE-2025-66414 (MCP TypeScript SDK).
2. **Permissive CORS on a localhost service** - `Access-Control-Allow-Origin: *` (or a reflected origin) together with credentials lets any website read authenticated responses. Cases: CVE-2026-11624 / CVE-2026-9739 (MCP Toolbox for Databases), CVE-2026-54290 (origin reflected with credentials).
3. **Inert / sibling-path guards** - an auth check that can never deny (returns allow, or a middleware wired with no key), or a guard applied to one route but missing on its sibling.

This directory is two things at once:

- **A precision-tested detector for the class** - 21 rules, each paired with a vulnerable and a safe fixture, so false positives stay controlled.
- **Jeetu's upstreamable rule-pack** (third-pillar item #10, "Semgrep / CodeQL rule author"). The Semgrep rules are structured to meet the public Semgrep Registry's contribution bar; the CodeQL files are reviewed query stubs to be finished and submitted to `github/codeql`.

## Layout

```
detection-rules/
  semgrep/      6 rule files, 21 rules total (runnable, tested)
  tests/        16 fixture files - each has BOTH a vulnerable and a safe case,
                annotated for `semgrep test`; stems match the rule files
  codeql/       qlpack.yml + 5 query stubs (whole-program analyses)
  run-tests.sh  validates rules and runs the precision test
```

## Run it

```
./run-tests.sh                              # validate + precision test (expects 21/21)
semgrep --config semgrep/ /path/to/target   # scan a real repo
```

Current status: `semgrep scan --config semgrep --validate` -> valid, 21 rules;
`semgrep test` -> **21/21 passed** (every vulnerable fixture fires its rule,
every safe fixture stays silent). Tested with Semgrep 1.180.0.

## Semgrep rule inventory

| Rule id | Lang | CWE | Sev | Catches | Real-world anchor |
|---|---|---|---|---|---|
| `missing-mcp-transport-dns-rebinding-protection-python` | Python | 1385, 346 | ERROR | MCP SDK transport security disabled: `enable_dns_rebinding_protection=False` or `TransportSecurityMiddleware(None)` | CVE-2025-66414; CVE-2025-49596 |
| `missing-websocket-origin-check-go` | Go | 1385 | ERROR | gorilla `CheckOrigin: func(...) bool { return true }`; coder/websocket `InsecureSkipVerify: true` (CSWSH) | Dynamo realtime/robot WS finding (his) |
| `missing-mcp-streamable-http-rebinding-protection-typescript` | TS/JS | 1385, 346 | ERROR | `new StreamableHTTPServerTransport({...})` with no `enableDnsRebindingProtection` | CVE-2025-66414 (GHSA-w48q-cv73-mx4w) |
| `legacy-mcp-sse-transport-review-typescript` | TS/JS | 1385 | WARNING | `new SSEServerTransport(...)` (no built-in Origin/Host check) | CVE-2025-49596; mcp-playwright finding (his) |
| `permissive-cors-wildcard-credentials-python` | Python | 942, 346 | ERROR | FastAPI/Starlette CORS `allow_origins=["*"]` + `allow_credentials=True` | CVE-2026-11624 class |
| `permissive-cors-wildcard-credentials-go` | Go | 942, 346 | ERROR | `cors.Options{AllowedOrigins: []string{"*"}, AllowCredentials: true}` | CVE-2026-11624; CVE-2026-9739; genai-toolbox finding (his) |
| `permissive-cors-wildcard-credentials-typescript` | TS/JS | 942, 346 | ERROR | express `cors({origin:"*"\|true, credentials:true})` (reflect-with-credentials) | CVE-2026-54290 |
| `inert-auth-guard-returns-constant-python` | Python | 693 | WARNING | auth/guard function whose body is `return True` / `pass` | inert-control class (his) |
| `inert-auth-guard-returns-constant-go` | Go | 693 | WARNING | auth/guard `func ...(...) bool { return true }` | inert-control class (his) |
| `inert-auth-guard-returns-constant-typescript` | TS/JS | 693 | WARNING | auth/guard fn returning `true` unconditionally | inert-control class (his) |
| `auth-middleware-empty-credential-python` | Python | 693, 862 | ERROR | auth/API-key middleware installed with key `None`/`""` | SGLang EPD encoder finding (his) |
| `permissive-cors-reflect-origin-python` | Python | 942, 346 | ERROR | Flask/aiohttp/Starlette raw handler sets `Access-Control-Allow-Origin` to the request `Origin` (reflection) | CVE-2026-54290 class |
| `permissive-cors-raw-wildcard-credentials-python` | Python | 942, 346 | ERROR | raw response headers set ACAO `*` together with `Access-Control-Allow-Credentials: true` | CVE-2026-11624 class |
| `flask-cors-wildcard-credentials-python` | Python | 942, 346 | ERROR | flask-cors `CORS(...)`/`cross_origin(...)` with `supports_credentials=True` and a wildcard/default origin | flask-cors footgun |
| `aiohttp-cors-wildcard-credentials-python` | Python | 942, 346 | ERROR | aiohttp-cors `"*"` default mapped to `ResourceOptions(allow_credentials=True)` | aiohttp-cors footgun |
| `permissive-cors-reflect-origin-typescript` | TS/JS | 942, 346 | ERROR | raw Node/Express handler sets ACAO to `req.headers.origin` (reflection) | CVE-2026-54290 |
| `permissive-cors-reflect-origin-go` | Go | 942, 346 | ERROR | raw net/http handler sets ACAO to `r.Header.Get("Origin")` (reflection) | CVE-2026-54290 class |
| `missing-ws-server-origin-check-typescript` | TS/JS | 1385, 346 | WARNING | Node `ws` `WebSocketServer` created with no `verifyClient` (no Origin check) | CSWSH class; Dynamo WS finding (his) |
| `missing-websockets-origin-allowlist-python` | Python | 1385, 346 | WARNING | Python `websockets.serve(...)` with no `origins=[...]` allowlist | CSWSH class |
| `inert-auth-middleware-passthrough-typescript` | TS/JS | 693, 862 | WARNING | Express auth-named middleware whose body only calls `next()` | inert-control class (his) |
| `inert-auth-middleware-passthrough-go` | Go | 693, 862 | WARNING | net/http auth-named middleware whose wrapper only calls `next.ServeHTTP` | inert-control class (his) |

## CodeQL query stubs

These cover the parts of the flaw class that need whole-program analysis, which
pattern-local Semgrep cannot express. **They are reviewed skeletons, not yet
compiled** (no CodeQL CLI in this workspace). `qlpack.yml` documents how to
install, build a database, and run them.

| Query | Lang | CWE | What it is meant to find |
|---|---|---|---|
| `MissingWebSocketOriginValidation.ql` | JS/TS | 1385, 346 | HTTP/SSE/WS transport created with no origin/host protection AND no Origin/Host header read on the handshake path (dataflow) |
| `SiblingRouteMissingAuthGuard.ql` | Python | 862, 285 | a route with no `dependencies=[...]` guard while a sibling route on the same router has one (the sibling-path asymmetry) |
| `InertSecurityConfigField.ql` | JS/TS | 693, 1188 | a security-config option written/declared but never read anywhere (the dead-control pattern, e.g. mcp-playwright's unused `corsOrigins`) |
| `SiblingRouteMissingAuthGuardExpress.ql` | JS/TS | 862, 285 | an Express route registered with no auth middleware while a sibling route on the same app/router has one (sibling-path asymmetry, Express) |
| `InconsistentMuxHandlerAuthGo.ql` | Go | 862, 285 | a net/http mux handler registered unwrapped while a sibling handler on the same mux is wrapped in an auth middleware (sibling-path asymmetry, Go) |

Each query has TODO markers at the points that need a built database to validate
(alias/dynamic-access resolution, path-prefix grouping, auth-ish guard
refinement). Finishing them is coding work that can be done locally and free.

## How Jeetu submits these upstream (he does the PRs)

Everything below is a login + submit that is Jeetu's by rule. The artifacts are
built and tested; nothing here has been submitted.

**Semgrep Registry -> `semgrep/semgrep-rules` (GitHub) - BLOCKED on a CLA.**
Their CONTRIBUTING requires signing Semgrep's Contributor License Agreement
("we'll contact you about signing our CLA"). That is a contract; Jeetu is a minor
and the CLA's assignment status is unconfirmed, so by the no-assignment-CLA rule
this path is NOT staged. Pursue only if Jeetu (with a parent) reads and chooses to
sign their CLA. If so, the steps are:
1. Fork `semgrep/semgrep-rules`, branch.
2. Place each rule under the matching language/framework path (e.g. `python/fastapi/security/`, `go/cors/security/`, `typescript/express/security/`). The registry convention is **co-located**: `rule.yaml` next to `rule.<ext>` test file. Split the files in `tests/` back beside each rule (or let `run-tests.sh` show the association) when preparing the PR.
3. Confirm `semgrep --config . --validate` and `semgrep --test` are green (they are here).
4. Open the PR. The repo license is **LGPL-2.1**; the rules already declare `license: LGPL-2.1-only` in metadata, and carry `cwe` / `owasp` / `references`, which the registry expects.
5. In the PR body, add the one-line AI-assistance note (see PROVENANCE.md).

**CodeQL -> `github/codeql` (GitHub).** Higher bar than Semgrep. Steps:
1. Install the CodeQL CLI; `codeql pack install` in `codeql/`.
2. Finish each `.ql` (resolve the TODOs), add a `.qhelp` doc and a query test (`.qlref` + `.expected`) under the matching `ql/test/` tree. NOTE: github/codeql no longer requires a CLA (verified 28 Dec 2026) - no contract to sign; the only gate is technical (the query must compile and pass their QL tests) and review is slow.
3. `codeql test run` and `codeql query format` must pass; follow their query metadata + style guide.
4. Fork, add queries under `javascript/ql/src/Security/CWE-xxx/` and `python/ql/src/Security/CWE-xxx/`, open the PR. Credit = git authorship. Contributions are under the repo's MIT/Apache terms.
5. Lower-friction alternative that still earns the "CodeQL rule author" credential: publish them as a CodeQL pack in his own GitHub repo + Zenodo, independent of the github/codeql review queue.

**His own release (no gatekeeper, bankable - do this first).** He publishes this
directory as its own public GitHub repo (and optionally mints a Zenodo DOI). That
makes "authored and released an open-source static-analysis rule-pack" true, with
no CLA and no gatekeeper - fully in his control. Exact steps in PUSH-AND-SUBMIT.md.

## AI assistance

The rule patterns, fixtures, and CodeQL skeletons here were drafted by an AI
assistant (Claude) working to Jeetu's design and his documented findings. Jeetu
reviews, owns, and submits all of it, and authors any accompanying prose. Credit
for the research and the submissions: **Satyajeeth Suresh Kannan**. See
PROVENANCE.md for the per-rule source and licensing detail, and for the exact
disclosure line to paste into each PR.

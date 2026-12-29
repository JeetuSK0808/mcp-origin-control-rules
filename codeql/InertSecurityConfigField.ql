/**
 * @name Security config option declared but never read (dead control)
 * @description A configuration option whose name denotes a security control
 *              (origin/CORS/allowed-hosts/auth/api-key allowlist) is assigned or
 *              declared but is never read anywhere in the codebase. The control is
 *              inert: it reads as protection in config but is wired to nothing
 *              (the dead `corsOrigins` pattern). This is the "present but inert"
 *              half of the inert/sibling-path flaw class.
 * @kind problem
 * @problem.severity warning
 * @security-severity 6.5
 * @precision low
 * @id tqg/vera/inert-security-config-field
 * @tags security
 *       external/cwe/cwe-693
 *       external/cwe/cwe-1188
 *
 * STUB: reviewed skeleton, not yet compiled. Confirm library predicate names
 * against the installed codeql/javascript-all version before use. Language: JavaScript/TypeScript.
 */

import javascript

/** A property name that denotes a security control. */
bindingset[name]
predicate isSecurityConfigName(string name) {
  name.regexpMatch("(?i).*(origin|cors|allowedhosts?|allowlist|whitelist|apikey|api_key|auth|credential|rebinding).*")
}

/** A write to a security-config property, e.g. `config.corsOrigins = [...]` or `{ corsOrigins: [...] }`. */
class SecurityConfigWrite extends DataFlow::PropWrite {
  SecurityConfigWrite() { isSecurityConfigName(this.getPropertyName()) }
}

/**
 * Holds if the property `name` is read anywhere (statically). Over-approximates by
 * matching any PropRead of the same name.
 * TODO: resolve aliases and dynamic access (obj[k]) to cut false positives; a
 * dynamic index access to the owning object should suppress the finding.
 */
predicate propertyIsReadSomewhere(string name) {
  exists(DataFlow::PropRead pr | pr.getPropertyName() = name)
}

from SecurityConfigWrite w
where not propertyIsReadSomewhere(w.getPropertyName())
select w,
  "Security config option '" + w.getPropertyName() +
    "' is set but never read anywhere - the control is inert (wired to nothing). CWE-693."

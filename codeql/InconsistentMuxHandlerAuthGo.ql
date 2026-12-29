/**
 * @name Inconsistent auth wrapping across sibling net/http mux handlers
 * @description On the same net/http ServeMux, some handlers are registered
 *              wrapped in an auth-ish middleware (e.g. mux.Handle("/x",
 *              requireAuth(h))) while a sibling handler is registered unwrapped.
 *              The unwrapped sibling is likely an accidental authorization gap -
 *              the "applied on one path but not its sibling" half of the
 *              inert/sibling-path flaw class.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision low
 * @id tqg/vera/inconsistent-mux-handler-auth-go
 * @tags security
 *       external/cwe/cwe-862
 *       external/cwe/cwe-285
 *
 * STUB: reviewed skeleton, not yet compiled. Confirm library predicate names
 * against the installed codeql/go-all version before use. Language: Go (net/http).
 */

import go

/** A net/http route registration, e.g. `mux.Handle("/x", h)` or `mux.HandleFunc("/y", f)`. */
class MuxRegistration extends DataFlow::CallNode {
  MuxRegistration() {
    exists(string m | m = this.getTarget().getName() | m = "Handle" or m = "HandleFunc")
  }

  /** The mux/receiver the handler is registered on (its textual name is the grouping key). */
  string getMuxName() { result = this.getReceiver().asExpr().(Ident).getName() }

  /** The handler expression argument (the last argument). */
  DataFlow::Node getHandlerArg() { result = this.getArgument(this.getNumArgument() - 1) }

  /** Holds if the handler argument is itself the result of an auth-ish middleware call. */
  predicate hasAuthWrapper() {
    exists(DataFlow::CallNode wrap |
      wrap = this.getHandlerArg() and
      wrap.getTarget()
          .getName()
          .regexpMatch("(?i).*(auth|guard|require|permission|verify|protect|ensure|authoriz|authenticat).*")
    )
  }
}

/** Holds if the mux named `m` has at least one auth-wrapped handler. */
predicate muxHasGuardedHandler(string m) {
  exists(MuxRegistration r | r.getMuxName() = m and r.hasAuthWrapper())
}

from MuxRegistration unguarded
where
  not unguarded.hasAuthWrapper() and
  muxHasGuardedHandler(unguarded.getMuxName())
select unguarded,
  "This handler on mux '" + unguarded.getMuxName() +
    "' is registered without an auth wrapper, but a sibling handler on the same mux has one. " +
    "Confirm the missing guard is intentional. CWE-862."
// TODO: resolve middleware applied to a whole subtree (a wrapped mux passed to
// http.Handle, http.StripPrefix) and group by path prefix rather than the mux variable
// name; follow handlers stored in variables before registration; refine the wrapper set.

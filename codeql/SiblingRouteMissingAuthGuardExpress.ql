/**
 * @name Sibling Express route missing the auth middleware its siblings use
 * @description On the same Express app/router, some route registrations pass an
 *              auth-ish middleware (e.g. router.get("/x", requireAuth, handler))
 *              while a sibling registration on the same router passes none. The
 *              unguarded sibling is likely an accidental authorization gap - the
 *              "applied on one path but not its sibling" half of the
 *              inert/sibling-path flaw class.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision low
 * @id tqg/vera/sibling-route-missing-auth-guard-express
 * @tags security
 *       external/cwe/cwe-862
 *       external/cwe/cwe-285
 *
 * STUB: reviewed skeleton, not yet compiled. Confirm library predicate names
 * against the installed codeql/javascript-all version before use. Language: JavaScript/TypeScript (Express).
 */

import javascript

/** An Express route registration, e.g. `app.get("/x", h)` or `router.post("/y", mw, h)`. */
class ExpressRoute extends DataFlow::MethodCallNode {
  ExpressRoute() {
    this.getMethodName() = ["get", "post", "put", "patch", "delete", "all", "options", "head"]
  }

  /** The app/router object the route is registered on (its textual name is the grouping key). */
  string getRouterName() { result = this.getReceiver().asExpr().(VarAccess).getName() }

  /** A middleware argument passed between the path (arg 0) and the final handler. */
  DataFlow::Node getAMiddlewareArg() {
    exists(int i | i >= 1 and i < this.getNumArgument() - 1 and result = this.getArgument(i))
  }

  /** Holds if this registration passes an auth-ish middleware argument. */
  predicate hasAuthMiddleware() {
    exists(DataFlow::Node mw | mw = this.getAMiddlewareArg() |
      mw.asExpr()
          .(VarAccess)
          .getName()
          .regexpMatch("(?i).*(auth|guard|require|permission|verify|protect|ensure|authoriz|authenticat).*")
    )
  }
}

/** Holds if the router named `r` has at least one route carrying an auth middleware. */
predicate routerHasGuardedRoute(string r) {
  exists(ExpressRoute e | e.getRouterName() = r and e.hasAuthMiddleware())
}

from ExpressRoute unguarded
where
  not unguarded.hasAuthMiddleware() and
  routerHasGuardedRoute(unguarded.getRouterName())
select unguarded,
  "This route on router '" + unguarded.getRouterName() +
    "' passes no auth middleware, but a sibling route on the same router does. " +
    "Confirm the missing guard is intentional. CWE-862."
// TODO: group by mounted path prefix (resolve app.use("/admin", router)) rather than the
// receiver variable name; account for router-wide middleware applied via app.use(requireAuth)
// or router.use(requireAuth); and refine the auth-ish middleware set against the codebase.

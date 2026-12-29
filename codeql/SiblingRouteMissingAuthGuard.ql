/**
 * @name Sibling route missing the auth guard its siblings use
 * @description On the same app/router, some route handlers declare an auth
 *              dependency (e.g. dependencies=[Depends(verify_key)]) while a sibling
 *              route does not. The unguarded sibling is likely an accidental
 *              authorization gap - the "applied on one path but not its sibling"
 *              half of the inert/sibling-path flaw class.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision low
 * @id tqg/vera/sibling-route-missing-auth-guard
 * @tags security
 *       external/cwe/cwe-862
 *       external/cwe/cwe-285
 *
 * STUB: reviewed skeleton, not yet compiled. Confirm library predicate names
 * against the installed codeql/python-all version before use. Language: Python (FastAPI/Starlette).
 */

import python

/** A FastAPI/APIRouter route decorator call, e.g. `app.get("/x")` or `router.post("/y")`. */
class RouteDecorator extends Call {
  RouteDecorator() {
    exists(Attribute a |
      a = this.getFunc() and
      a.getName() = ["get", "post", "put", "patch", "delete", "websocket", "api_route"]
    )
  }

  /** The app/router object the route is registered on (its textual name is the grouping key). */
  string getRouterName() { result = this.getFunc().(Attribute).getObject().(Name).getId() }

  /**
   * Holds if this route declares a non-empty `dependencies=[...]` keyword argument.
   * An empty list (dependencies=[]) is treated as no guard.
   */
  predicate hasDependencyGuard() {
    exists(Keyword k |
      k = this.getAKeyword() and
      k.getArg() = "dependencies" and
      exists(k.getValue().(List).getAnElt())
    )
  }
}

/** Holds if the router named `r` has at least one guarded route. */
predicate routerHasGuardedRoute(string r) {
  exists(RouteDecorator d | d.getRouterName() = r and d.hasDependencyGuard())
}

from RouteDecorator unguarded
where
  not unguarded.hasDependencyGuard() and
  routerHasGuardedRoute(unguarded.getRouterName())
select unguarded,
  "This route on router '" + unguarded.getRouterName() +
    "' has no dependencies=[...] guard, but a sibling route on the same router does. " +
    "Confirm the missing guard is intentional. CWE-862."
// TODO: group by path prefix (not just router variable) and restrict the guard to
// auth-ish Depends() callables (name ~ auth|verify|require|api_key) to raise precision.

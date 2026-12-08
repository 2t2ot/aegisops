**Target:** http://127.0.0.1:8765/admin/
**Severity:** high
**Evidence:** GET /admin -> 403 (guard holds) but GET /admin/ -> 200 admin page
**Why it matters:** The fix covered one spelling of the route; sibling spellings reach the same privileged surface.
**Fix:** Canonicalize paths before authorization and guard the route family, not one literal string; retest siblings.

_Filed autonomously by AegisOps; re-run to verify closure._

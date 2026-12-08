**Target:** http://127.0.0.1:8765/api/orders/1001
**Severity:** high
**Evidence:** matrix: bob reads own object OK (control); bob GET /api/orders/1001 (alice's object) -> 200 containing alice marker alice@example.com
**Why it matters:** Authentication without per-object ownership checks lets any account read every customer's data (authenticated IDOR).
**Fix:** Enforce ownership/tenant checks on every object access; return 403/404 for foreign objects.

_Filed autonomously by AegisOps; re-run to verify closure._

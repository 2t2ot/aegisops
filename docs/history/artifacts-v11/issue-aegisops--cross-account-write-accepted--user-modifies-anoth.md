**Target:** http://127.0.0.1:8765/api/orders/1002
**Severity:** high
**Evidence:** matrix: alice PUT /api/orders/1002 with no-op values {'item': 'lamp', 'total': 87} -> 200 (expected 403/404); probe is reversible: it rewrites the object's current values, changing nothing
**Why it matters:** Write-side authorization is missing: any authenticated account can modify other customers' objects (authenticated IDOR, write).
**Fix:** Enforce ownership/tenant checks on writes as well as reads; return 403/404 for foreign objects.

_Filed autonomously by AegisOps; re-run to verify closure._

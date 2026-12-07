**Target:** http://127.0.0.1:8765/api/orders/{id}/cancel
**Severity:** high
**Evidence:** order 2000: ship -> 200, then cancel -> 200 (expected 409)
**Why it matters:** Illegal lifecycle transitions enable refund-after-delivery and inventory/accounting corruption.
**Fix:** Enforce an explicit transition table server-side; reject out-of-order transitions with 409.

_Filed autonomously by AegisOps; re-run to verify closure._

**Target:** http://127.0.0.1:8765/api/orders/{id}/pay
**Severity:** high
**Evidence:** order 2000: pay -> 200 twice (expected second 409)
**Why it matters:** Retries and double-submits double-charge customers; payment transitions must be idempotent.
**Fix:** Make pay idempotent: transition guard (paid is terminal) plus Idempotency-Key support.

_Filed autonomously by AegisOps; re-run to verify closure._

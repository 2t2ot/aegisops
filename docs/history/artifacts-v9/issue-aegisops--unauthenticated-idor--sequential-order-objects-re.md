**Target:** http://127.0.0.1:8765/api/orders/{id}
**Severity:** critical
**Evidence:** GET /api/orders/1001 and /1002 -> 200 unauthenticated, distinct bodies containing email PII; PUT /api/orders/1001 -> HTTP 200
**Why it matters:** Anyone can enumerate other customers' orders by incrementing the id; write access turns disclosure into tampering.
**Fix:** Require authentication and per-object ownership checks on every verb (read and write); use unguessable ids as defense-in-depth, never as the control.

_Filed autonomously by AegisOps; re-run to verify closure._

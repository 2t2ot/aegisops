**Target:** http://127.0.0.1:8765/.env
**Severity:** critical
**Evidence:** HTTP 200, 87 bytes, content signature: KEY= assignment lines
**Why it matters:** Secrets/source exposure leads directly to compromise.
**Fix:** Block the path at the edge and rotate any exposed secrets.

_Filed autonomously by AegisOps; re-run to verify closure._

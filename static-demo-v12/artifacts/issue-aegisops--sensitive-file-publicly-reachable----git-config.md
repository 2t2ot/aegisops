**Target:** http://127.0.0.1:8765/.git/config
**Severity:** critical
**Evidence:** HTTP 200, 36 bytes, content signature: git config [core]
**Why it matters:** Secrets/source exposure leads directly to compromise.
**Fix:** Block the path at the edge and rotate any exposed secrets.

_Filed autonomously by AegisOps; re-run to verify closure._

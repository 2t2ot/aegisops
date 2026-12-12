**Target:** http://127.0.0.1:8765
**Severity:** high
**Evidence:** Origin: null -> Access-Control-Allow-Origin: null + Allow-Credentials: true
**Why it matters:** Any sandboxed iframe (which sends Origin: null) can read authenticated responses cross-origin.
**Fix:** Never reflect the null origin; validate Origin against an explicit allow-list.

_Filed autonomously by AegisOps; re-run to verify closure._

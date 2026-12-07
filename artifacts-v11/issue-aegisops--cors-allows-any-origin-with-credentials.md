**Target:** http://127.0.0.1:8765
**Severity:** high
**Evidence:** Access-Control-Allow-Origin: * + Allow-Credentials: true
**Why it matters:** Any site can read authenticated responses cross-origin.
**Fix:** Reflect only allow-listed origins; never combine * with credentials.

_Filed autonomously by AegisOps; re-run to verify closure._

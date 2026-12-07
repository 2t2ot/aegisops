**Target:** http://127.0.0.1:8765/fetch?url=
**Severity:** critical
**Evidence:** internal canary returned via http://127.0.0.1:8765/internal-canary; http://localhost:8765/internal-canary
**Why it matters:** Server-side fetch of attacker URLs reaches loopback/internal services and cloud metadata; read-back turns SSRF into credential theft.
**Fix:** Resolve the host, refuse private/loopback/link-local results (all spellings), pin the vetted IP for the connection, re-validate redirects, and fail closed on resolver errors.

_Filed autonomously by AegisOps; re-run to verify closure._

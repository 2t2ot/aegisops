**Target:** http://127.0.0.1:8765
**Severity:** high
**Evidence:** Response headers lack Content-Security-Policy
**Why it matters:** Missing CSP allows XSS impact amplification.
**Fix:** Add header: Content-Security-Policy (see README hardening snippets).

_Filed autonomously by AegisOps; re-run to verify closure._

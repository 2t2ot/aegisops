**Target:** http://127.0.0.1:8765/logout
**Severity:** high
**Evidence:** GET /api/whoami with pre-logout cookie -> 200 after logout
**Why it matters:** Sessions that survive logout stay valid for anyone holding the cookie — shared-device and stolen-cookie risk.
**Fix:** Invalidate the session server-side at logout; reject reuse with 401.

_Filed autonomously by AegisOps; re-run to verify closure._

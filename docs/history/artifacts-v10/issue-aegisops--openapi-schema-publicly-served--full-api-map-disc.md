**Target:** http://127.0.0.1:8765/openapi.json
**Severity:** high
**Evidence:** GET /openapi.json -> 200 OpenAPI doc, 3 paths incl. admin surface: /admin/users, /internal/metrics
**Why it matters:** A public schema enumerates every endpoint, parameter, and admin route — blind probing becomes targeted exploitation.
**Fix:** Require authentication for schema/docs endpoints in production, or publish a redacted public subset.

_Filed autonomously by AegisOps; re-run to verify closure._

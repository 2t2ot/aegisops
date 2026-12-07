**Target:** http://127.0.0.1:8765/api/profile/update
**Severity:** high
**Evidence:** POST {name, role:admin, is_admin:true} -> HTTP 200; read-back GET /api/profile/me confirms role=admin persisted: {"name": "aegisops-probe", "role": "admin", "is_admin": true}
**Why it matters:** Binding request fields straight onto the user record lets any user self-promote to admin — privilege escalation without an exploit chain.
**Fix:** Bind only an explicit allowlist of fields per endpoint (e.g. name); set role/is_admin exclusively through admin-only paths.

_Filed autonomously by AegisOps; re-run to verify closure._

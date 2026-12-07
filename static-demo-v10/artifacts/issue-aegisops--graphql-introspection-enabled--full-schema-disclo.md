**Target:** http://127.0.0.1:8765/graphql
**Severity:** high
**Evidence:** introspection query -> HTTP 200 schema types {"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}, {"name": "Order"}, {"name": "AdminMutation"}, {"name": "PasswordReset"}]}}}
**Why it matters:** Introspection hands attackers the complete API map — every type, mutation and admin surface — turning blind probing into targeted exploitation.
**Fix:** Disable introspection in production (or gate it behind admin auth); keep a persisted-query allowlist for public clients.

_Filed autonomously by AegisOps; re-run to verify closure._

**Target:** http://127.0.0.1:8765/api/profile2
**Severity:** critical
**Evidence:** control kid=key1 wrong-key -> HTTP 401; kid=../../dev/null signed with empty key -> HTTP 200 {"user": "aegisops-probe", "role": "admin", "secret": "demo-admin-data"}
**Why it matters:** When the verifier loads key material by the token's kid header, a traversal kid resolves to an attacker-known key (empty file), so anyone forges admin tokens.
**Fix:** Ignore kid for key selection or resolve it against a strict server-side allow-list of key ids; never use kid as a filesystem path.

_Filed autonomously by AegisOps; re-run to verify closure._

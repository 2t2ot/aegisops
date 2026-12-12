**Target:** http://127.0.0.1:8765/api/profile
**Severity:** critical
**Evidence:** alg=none token (role=admin) -> HTTP 200 {"user": "aegisops-probe", "role": "admin", "secret": "demo-admin-data"}; role=user control -> HTTP 200 without admin markers
**Why it matters:** If the verifier trusts the token's own alg header, anyone mints an admin token with no key at all — full authentication bypass.
**Fix:** Pin the expected algorithm server-side (e.g. HS256/RS256), verify the signature in constant time, and reject alg=none and missing signatures.

_Filed autonomously by AegisOps; re-run to verify closure._

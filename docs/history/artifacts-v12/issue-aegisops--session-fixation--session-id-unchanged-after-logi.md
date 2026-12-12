**Target:** http://127.0.0.1:8765/login
**Severity:** high
**Evidence:** pre-auth session id == post-auth session id (demo-session…)
**Why it matters:** If the session id survives authentication, an attacker who plants a session id rides the victim's authenticated session.
**Fix:** Rotate the session id on every privilege change (login, role elevation).

_Filed autonomously by AegisOps; re-run to verify closure._

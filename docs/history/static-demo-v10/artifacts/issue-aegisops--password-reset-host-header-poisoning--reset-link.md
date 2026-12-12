**Target:** http://127.0.0.1:8765/api/password-reset
**Severity:** high
**Evidence:** X-Forwarded-Host: aegisops-poison.example -> reset link {"reset_link": "https://aegisops-poison.example/reset?token=demo-token"}
**Why it matters:** Victims receive genuine reset emails whose links point at the attacker's host; one click leaks the reset token and the account.
**Fix:** Build reset links from a configured canonical base URL; ignore Host/X-Forwarded-Host for link generation (or allow-list it at a trusted proxy).

_Filed autonomously by AegisOps; re-run to verify closure._

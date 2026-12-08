**Target:** http://127.0.0.1:8765/
**Severity:** high
**Evidence:** X-Forwarded-Host: aegisops-poison.example reflected in body; Cache-Control: public, max-age=3600; Vary: (absent)
**Why it matters:** Attacker-controlled host is baked into a shared-cacheable page; one poisoned response is served to all visitors (stored XSS / redirect / defacement at scale).
**Fix:** Ignore X-Forwarded-Host unless from a trusted proxy; key the cache on it or send Vary: X-Forwarded-Host; never mark host-reflecting pages public.

_Filed autonomously by AegisOps; re-run to verify closure._

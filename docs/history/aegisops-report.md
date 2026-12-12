# AegisOps Security Posture Report

**Posture score:** 13/100

| Severity | Count |
|---|---|
| critical | 4 |
| high | 7 |
| medium | 8 |
| low | 7 |
| info | 0 |

## Agent trace

- `[START]` AegisOps run over 1 target(s)
- `[PERCEIVE]` Probing http://127.0.0.1:8765
- `[PERCEIVE]`   -> HTTP 200, 8 headers
- `[PERCEIVE]` Checking 2 dependencies against OSV
- `[PLAN]` 26 findings ranked; top: Sensitive file publicly reachable: /.env
- `[ACT]` Generated 19 remediation artifacts (11 issue drafts)
- `[DONE]` Posture score: 13/100
- `[PERCEIVE]` Probing http://127.0.0.1:8766
- `[PERCEIVE]`   -> HTTP 200, 11 headers
- `[PERCEIVE]` Checking 2 dependencies against OSV
- `[VERIFY]` post-fix deployment: 21 findings resolved, 5 still open, 0 newly introduced

## Findings (26)

### [CRITICAL] Sensitive file publicly reachable: /.env

- **Target:** `http://127.0.0.1:8765/.env`
- **Check:** `exposed-files` · **Priority:** 130
- **Evidence:** HTTP 200, 43 bytes served
- **Why it matters:** Secrets/source exposure leads directly to compromise.
- **Fix:** Block the path at the edge and rotate any exposed secrets.

### [CRITICAL] Sensitive file publicly reachable: /.git/config

- **Target:** `http://127.0.0.1:8765/.git/config`
- **Check:** `exposed-files` · **Priority:** 130
- **Evidence:** HTTP 200, 36 bytes served
- **Why it matters:** Secrets/source exposure leads directly to compromise.
- **Fix:** Block the path at the edge and rotate any exposed secrets.

### [CRITICAL] Sensitive file publicly reachable: /server-status

- **Target:** `http://127.0.0.1:8765/server-status`
- **Check:** `exposed-files` · **Priority:** 130
- **Evidence:** HTTP 200, 40 bytes served
- **Why it matters:** Secrets/source exposure leads directly to compromise.
- **Fix:** Block the path at the edge and rotate any exposed secrets.

### [CRITICAL] Sensitive file publicly reachable: /actuator/env

- **Target:** `http://127.0.0.1:8765/actuator/env`
- **Check:** `exposed-files` · **Priority:** 130
- **Evidence:** HTTP 200, 83 bytes served
- **Why it matters:** Secrets/source exposure leads directly to compromise.
- **Fix:** Block the path at the edge and rotate any exposed secrets.

### [HIGH] lodash 4.17.20 affected by GHSA-29mw-wpgm-hmr9

- **Target:** `npm:lodash@4.17.20`
- **Check:** `dependencies` · **Priority:** 88
- **Evidence:** 
- **Why it matters:** Known-vulnerable dependency in production.
- **Fix:** Upgrade to a fixed version; re-run AegisOps to verify.

### [HIGH] lodash 4.17.20 affected by GHSA-35jh-r3h4-6jhm

- **Target:** `npm:lodash@4.17.20`
- **Check:** `dependencies` · **Priority:** 88
- **Evidence:** 
- **Why it matters:** Known-vulnerable dependency in production.
- **Fix:** Upgrade to a fixed version; re-run AegisOps to verify.

### [HIGH] lodash 4.17.20 affected by GHSA-r5fr-rjxr-66jc

- **Target:** `npm:lodash@4.17.20`
- **Check:** `dependencies` · **Priority:** 88
- **Evidence:** 
- **Why it matters:** Known-vulnerable dependency in production.
- **Fix:** Upgrade to a fixed version; re-run AegisOps to verify.

### [HIGH] express 4.17.1 affected by GHSA-qw6h-vgh9-j6wx

- **Target:** `npm:express@4.17.1`
- **Check:** `dependencies` · **Priority:** 88
- **Evidence:** 
- **Why it matters:** Known-vulnerable dependency in production.
- **Fix:** Upgrade to a fixed version; re-run AegisOps to verify.

### [HIGH] express 4.17.1 affected by GHSA-rv95-896h-c2vc

- **Target:** `npm:express@4.17.1`
- **Check:** `dependencies` · **Priority:** 88
- **Evidence:** 
- **Why it matters:** Known-vulnerable dependency in production.
- **Fix:** Upgrade to a fixed version; re-run AegisOps to verify.

### [HIGH] Missing Content-Security-Policy header

- **Target:** `http://127.0.0.1:8765`
- **Check:** `security-headers` · **Priority:** 85
- **Evidence:** Response headers lack Content-Security-Policy
- **Why it matters:** Missing CSP allows XSS impact amplification.
- **Fix:** Add header: Content-Security-Policy (see README hardening snippets).

### [HIGH] CORS allows any origin with credentials

- **Target:** `http://127.0.0.1:8765`
- **Check:** `cors` · **Priority:** 72
- **Evidence:** Access-Control-Allow-Origin: * + Allow-Credentials: true
- **Why it matters:** Any site can read authenticated responses cross-origin.
- **Fix:** Reflect only allow-listed origins; never combine * with credentials.

### [MEDIUM] Missing Strict-Transport-Security header

- **Target:** `http://127.0.0.1:8765`
- **Check:** `security-headers` · **Priority:** 55
- **Evidence:** Response headers lack Strict-Transport-Security
- **Why it matters:** Missing HSTS allows protocol downgrade.
- **Fix:** Add header: Strict-Transport-Security (see README hardening snippets).

### [MEDIUM] Missing X-Frame-Options header

- **Target:** `http://127.0.0.1:8765`
- **Check:** `security-headers` · **Priority:** 55
- **Evidence:** Response headers lack X-Frame-Options
- **Why it matters:** Missing frame protection enables clickjacking.
- **Fix:** Add header: X-Frame-Options (see README hardening snippets).

### [MEDIUM] Cookie 'session' missing HttpOnly flag

- **Target:** `http://127.0.0.1:8765`
- **Check:** `cookies` · **Priority:** 40
- **Evidence:** session=demo-session; Path=/
- **Why it matters:** Script-readable cookies turn any XSS into session theft.
- **Fix:** Set HttpOnly on session/auth cookies.

### [MEDIUM] User input reflected unescaped (XSS candidate)

- **Target:** `http://127.0.0.1:8765/search`
- **Check:** `reflection` · **Priority:** 40
- **Evidence:** Canary aegisops7f3a<probe> reflected verbatim
- **Why it matters:** Unescaped reflection is the classic reflected-XSS sink.
- **Fix:** Context-encode all reflected input; add CSP as defense-in-depth.

### [MEDIUM] Open redirect to arbitrary external URL

- **Target:** `http://127.0.0.1:8765/redirect`
- **Check:** `open-redirect` · **Priority:** 38
- **Evidence:** HTTP 302 Location: https://example.com/aegisops-probe
- **Why it matters:** Open redirects power phishing and OAuth token theft chains.
- **Fix:** Allow-list redirect destinations (relative paths only).

### [LOW] Missing X-Content-Type-Options header

- **Target:** `http://127.0.0.1:8765`
- **Check:** `security-headers` · **Priority:** 35
- **Evidence:** Response headers lack X-Content-Type-Options
- **Why it matters:** Missing nosniff enables MIME sniffing.
- **Fix:** Add header: X-Content-Type-Options (see README hardening snippets).

### [LOW] Missing Referrer-Policy header

- **Target:** `http://127.0.0.1:8765`
- **Check:** `security-headers` · **Priority:** 35
- **Evidence:** Response headers lack Referrer-Policy
- **Why it matters:** Missing referrer policy leaks URLs to third parties.
- **Fix:** Add header: Referrer-Policy (see README hardening snippets).

### [LOW] Missing Permissions-Policy header

- **Target:** `http://127.0.0.1:8765`
- **Check:** `security-headers` · **Priority:** 35
- **Evidence:** Response headers lack Permissions-Policy
- **Why it matters:** Missing permissions policy leaves powerful features unrestricted.
- **Fix:** Add header: Permissions-Policy (see README hardening snippets).

### [MEDIUM] HTTP TRACE method enabled

- **Target:** `http://127.0.0.1:8765`
- **Check:** `http-methods` · **Priority:** 35
- **Evidence:** Allow: GET, POST, OPTIONS, TRACE, PUT, DELETE
- **Why it matters:** TRACE enables cross-site tracing (XST) header reflection.
- **Fix:** Disable TRACE at the server/proxy layer.

### [MEDIUM] Authenticated response marked cacheable

- **Target:** `http://127.0.0.1:8765`
- **Check:** `cache` · **Priority:** 30
- **Evidence:** Cache-Control: public, max-age=3600 with Set-Cookie present
- **Why it matters:** Shared caches may store and replay private responses.
- **Fix:** Send Cache-Control: private, no-store on authenticated responses.

### [MEDIUM] Directory listing exposed: /files/

- **Target:** `http://127.0.0.1:8765/files/`
- **Check:** `directory-listing` · **Priority:** 30
- **Evidence:** Autoindex page served (HTTP 200)
- **Why it matters:** Listings enumerate files attackers should never see.
- **Fix:** Disable autoindex; serve explicit routes only.

### [LOW] Cookie 'session' missing SameSite attribute

- **Target:** `http://127.0.0.1:8765`
- **Check:** `cookies` · **Priority:** 20
- **Evidence:** session=demo-session; Path=/
- **Why it matters:** Missing SameSite weakens CSRF defenses.
- **Fix:** Set SameSite=Lax (or Strict for auth cookies).

### [LOW] Potentially risky HTTP methods advertised: PUT, DELETE

- **Target:** `http://127.0.0.1:8765`
- **Check:** `http-methods` · **Priority:** 15
- **Evidence:** Allow: GET, POST, OPTIONS, TRACE, PUT, DELETE
- **Why it matters:** Write methods on read surfaces widen the attack surface.
- **Fix:** Restrict methods per route; default-deny unused verbs.

### [LOW] X-Powered-By header discloses stack

- **Target:** `http://127.0.0.1:8765`
- **Check:** `info-leak` · **Priority:** 10
- **Evidence:** DemoStack/0.9
- **Why it matters:** Version disclosure speeds up attacker fingerprinting.
- **Fix:** Remove X-Powered-By at the server/framework layer.

### [LOW] No security.txt disclosure contact

- **Target:** `http://127.0.0.1:8765`
- **Check:** `security-txt` · **Priority:** 10
- **Evidence:** GET /.well-known/security.txt -> HTTP 404
- **Why it matters:** Researchers cannot reach you; findings go unreported or public.
- **Fix:** Publish /.well-known/security.txt with a monitored contact (RFC 9116).

## Remediation artifacts (19)

### github-issue: [AegisOps] Sensitive file publicly reachable: /.env

```
**Target:** http://127.0.0.1:8765/.env
**Severity:** critical
**Evidence:** HTTP 200, 43 bytes served
**Why it matters:** Secrets/source exposure leads directly to compromise.
**Fix:** Block the path at the edge and rotate any exposed secrets.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Sensitive file publicly reachable: /.git/config

```
**Target:** http://127.0.0.1:8765/.git/config
**Severity:** critical
**Evidence:** HTTP 200, 36 bytes served
**Why it matters:** Secrets/source exposure leads directly to compromise.
**Fix:** Block the path at the edge and rotate any exposed secrets.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Sensitive file publicly reachable: /server-status

```
**Target:** http://127.0.0.1:8765/server-status
**Severity:** critical
**Evidence:** HTTP 200, 40 bytes served
**Why it matters:** Secrets/source exposure leads directly to compromise.
**Fix:** Block the path at the edge and rotate any exposed secrets.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Sensitive file publicly reachable: /actuator/env

```
**Target:** http://127.0.0.1:8765/actuator/env
**Severity:** critical
**Evidence:** HTTP 200, 83 bytes served
**Why it matters:** Secrets/source exposure leads directly to compromise.
**Fix:** Block the path at the edge and rotate any exposed secrets.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] lodash 4.17.20 affected by GHSA-29mw-wpgm-hmr9

```
**Target:** npm:lodash@4.17.20
**Severity:** high
**Evidence:** 
**Why it matters:** Known-vulnerable dependency in production.
**Fix:** Upgrade to a fixed version; re-run AegisOps to verify.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] lodash 4.17.20 affected by GHSA-35jh-r3h4-6jhm

```
**Target:** npm:lodash@4.17.20
**Severity:** high
**Evidence:** 
**Why it matters:** Known-vulnerable dependency in production.
**Fix:** Upgrade to a fixed version; re-run AegisOps to verify.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] lodash 4.17.20 affected by GHSA-r5fr-rjxr-66jc

```
**Target:** npm:lodash@4.17.20
**Severity:** high
**Evidence:** 
**Why it matters:** Known-vulnerable dependency in production.
**Fix:** Upgrade to a fixed version; re-run AegisOps to verify.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] express 4.17.1 affected by GHSA-qw6h-vgh9-j6wx

```
**Target:** npm:express@4.17.1
**Severity:** high
**Evidence:** 
**Why it matters:** Known-vulnerable dependency in production.
**Fix:** Upgrade to a fixed version; re-run AegisOps to verify.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] express 4.17.1 affected by GHSA-rv95-896h-c2vc

```
**Target:** npm:express@4.17.1
**Severity:** high
**Evidence:** 
**Why it matters:** Known-vulnerable dependency in production.
**Fix:** Upgrade to a fixed version; re-run AegisOps to verify.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Missing Content-Security-Policy header

```
**Target:** http://127.0.0.1:8765
**Severity:** high
**Evidence:** Response headers lack Content-Security-Policy
**Why it matters:** Missing CSP allows XSS impact amplification.
**Fix:** Add header: Content-Security-Policy (see README hardening snippets).

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] CORS allows any origin with credentials

```
**Target:** http://127.0.0.1:8765
**Severity:** high
**Evidence:** Access-Control-Allow-Origin: * + Allow-Credentials: true
**Why it matters:** Any site can read authenticated responses cross-origin.
**Fix:** Reflect only allow-listed origins; never combine * with credentials.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### header-snippet: Missing Strict-Transport-Security header

```
Add header: Strict-Transport-Security (see README hardening snippets).
```

### header-snippet: Missing X-Frame-Options header

```
Add header: X-Frame-Options (see README hardening snippets).
```

### header-snippet: Missing X-Content-Type-Options header

```
Add header: X-Content-Type-Options (see README hardening snippets).
```

### header-snippet: Missing Referrer-Policy header

```
Add header: Referrer-Policy (see README hardening snippets).
```

### header-snippet: Missing Permissions-Policy header

```
Add header: Permissions-Policy (see README hardening snippets).
```

### nginx-snippet: Hardening headers (nginx)

```
add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
add_header Referrer-Policy "no-referrer" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
```

### apache-snippet: Hardening headers (Apache)

```
Header always set Content-Security-Policy "default-src 'self'; frame-ancestors 'none'"
Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"
Header always set Referrer-Policy "no-referrer"
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
Header always set X-Content-Type-Options "nosniff"
Header always set X-Frame-Options "DENY"
```

### fix-plan: Prioritized fix plan + retest

```
Fix in priority order:
1. [CRITICAL] Sensitive file publicly reachable: /.env — Block the path at the edge and rotate any exposed secrets.
2. [CRITICAL] Sensitive file publicly reachable: /.git/config — Block the path at the edge and rotate any exposed secrets.
3. [CRITICAL] Sensitive file publicly reachable: /server-status — Block the path at the edge and rotate any exposed secrets.
4. [CRITICAL] Sensitive file publicly reachable: /actuator/env — Block the path at the edge and rotate any exposed secrets.
5. [HIGH] lodash 4.17.20 affected by GHSA-29mw-wpgm-hmr9 — Upgrade to a fixed version; re-run AegisOps to verify.
6. [HIGH] lodash 4.17.20 affected by GHSA-35jh-r3h4-6jhm — Upgrade to a fixed version; re-run AegisOps to verify.
7. [HIGH] lodash 4.17.20 affected by GHSA-r5fr-rjxr-66jc — Upgrade to a fixed version; re-run AegisOps to verify.
8. [HIGH] express 4.17.1 affected by GHSA-qw6h-vgh9-j6wx — Upgrade to a fixed version; re-run AegisOps to verify.
9. [HIGH] express 4.17.1 affected by GHSA-rv95-896h-c2vc — Upgrade to a fixed version; re-run AegisOps to verify.
10. [HIGH] Missing Content-Security-Policy header — Add header: Content-Security-Policy (see README hardening snippets).
11. [HIGH] CORS allows any origin with credentials — Reflect only allow-listed origins; never combine * with credentials.
12. [MEDIUM] Missing Strict-Transport-Security header — Add header: Strict-Transport-Security (see README hardening snippets).
13. [MEDIUM] Missing X-Frame-Options header — Add header: X-Frame-Options (see README hardening snippets).
14. [MEDIUM] Cookie 'session' missing HttpOnly flag — Set HttpOnly on session/auth cookies.
15. [MEDIUM] User input reflected unescaped (XSS candidate) — Context-encode all reflected input; add CSP as defense-in-depth.
16. [MEDIUM] Open redirect to arbitrary external URL — Allow-list redirect destinations (relative paths only).
17. [LOW] Missing X-Content-Type-Options header — Add header: X-Content-Type-Options (see README hardening snippets).
18. [LOW] Missing Referrer-Policy header — Add header: Referrer-Policy (see README hardening snippets).
19. [LOW] Missing Permissions-Policy header — Add header: Permissions-Policy (see README hardening snippets).
20. [MEDIUM] HTTP TRACE method enabled — Disable TRACE at the server/proxy layer.
21. [MEDIUM] Authenticated response marked cacheable — Send Cache-Control: private, no-store on authenticated responses.
22. [MEDIUM] Directory listing exposed: /files/ — Disable autoindex; serve explicit routes only.
23. [LOW] Cookie 'session' missing SameSite attribute — Set SameSite=Lax (or Strict for auth cookies).
24. [LOW] Potentially risky HTTP methods advertised: PUT, DELETE — Restrict methods per route; default-deny unused verbs.
25. [LOW] X-Powered-By header discloses stack — Remove X-Powered-By at the server/framework layer.
26. [LOW] No security.txt disclosure contact — Publish /.well-known/security.txt with a monitored contact (RFC 9116).

Retest:
python -m aegisops.agent http://127.0.0.1:8765
```

## Verification loop

- Resolved: 21
- Still open: 5
- Newly introduced: 0

_Generated autonomously by AegisOps. Re-run after fixes to verify closure._

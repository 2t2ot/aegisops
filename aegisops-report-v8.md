# AegisOps Security Posture Report

**Posture score:** 13/100

| Severity | Count |
|---|---|
| critical | 6 |
| high | 8 |
| medium | 11 |
| low | 7 |
| info | 1 |

## Agent trace

- `[START]` AegisOps run over 1 target(s)
- `[PERCEIVE]` Probing http://127.0.0.1:8765
- `[PERCEIVE]`   -> HTTP 200, 8 headers
- `[PERCEIVE]` Checking 2 dependencies against OSV
- `[PLAN]` 33 findings ranked; top: Sensitive file publicly reachable: /.env
- `[ACT]` Generated 22 remediation artifacts (14 issue drafts)
- `[DONE]` Posture score: 13/100
- `[PERCEIVE]` Probing http://127.0.0.1:8766
- `[PERCEIVE]`   -> HTTP 200, 12 headers
- `[PERCEIVE]` Checking 2 dependencies against OSV
- `[VERIFY]` post-fix deployment: 32 findings resolved, 1 still open, 0 newly introduced

## Findings (33)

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

### [CRITICAL] SSRF: URL-fetch endpoint reads internal service (guard fail-open)

- **Target:** `http://127.0.0.1:8765/fetch?url=`
- **Check:** `ssrf` · **Priority:** 115
- **Evidence:** internal canary returned via http://127.0.0.1:8765/internal-canary; http://localhost:8765/internal-canary
- **Why it matters:** Server-side fetch of attacker URLs reaches loopback/internal services and cloud metadata; read-back turns SSRF into credential theft.
- **Fix:** Resolve the host, refuse private/loopback/link-local results (all spellings), pin the vetted IP for the connection, re-validate redirects, and fail closed on resolver errors.

### [CRITICAL] Unauthenticated IDOR: sequential order objects readable and writable

- **Target:** `http://127.0.0.1:8765/api/orders/{id}`
- **Check:** `idor-bac` · **Priority:** 114
- **Evidence:** GET /api/orders/1001 and /1002 -> 200 unauthenticated, distinct bodies containing email PII; PUT /api/orders/1001 -> HTTP 200
- **Why it matters:** Anyone can enumerate other customers' orders by incrementing the id; write access turns disclosure into tampering.
- **Fix:** Require authentication and per-object ownership checks on every verb (read and write); use unguessable ids as defense-in-depth, never as the control.

### [HIGH] Missing Content-Security-Policy header

- **Target:** `http://127.0.0.1:8765`
- **Check:** `security-headers` · **Priority:** 85
- **Evidence:** Response headers lack Content-Security-Policy
- **Why it matters:** Missing CSP allows XSS impact amplification.
- **Fix:** Add header: Content-Security-Policy (see README hardening snippets).

### [HIGH] Spurious state transition: shipped order can be cancelled

- **Target:** `http://127.0.0.1:8765/api/orders/{id}/cancel`
- **Check:** `state-machine` · **Priority:** 80
- **Evidence:** order 2000: ship -> 200, then cancel -> 200 (expected 409)
- **Why it matters:** Illegal lifecycle transitions enable refund-after-delivery and inventory/accounting corruption.
- **Fix:** Enforce an explicit transition table server-side; reject out-of-order transitions with 409.

### [HIGH] Double payment accepted (no idempotency on pay transition)

- **Target:** `http://127.0.0.1:8765/api/orders/{id}/pay`
- **Check:** `state-machine` · **Priority:** 80
- **Evidence:** order 2000: pay -> 200 twice (expected second 409)
- **Why it matters:** Retries and double-submits double-charge customers; payment transitions must be idempotent.
- **Fix:** Make pay idempotent: transition guard (paid is terminal) plus Idempotency-Key support.

### [HIGH] Unkeyed X-Forwarded-Host reflected in cacheable response (cache poisoning)

- **Target:** `http://127.0.0.1:8765/`
- **Check:** `cache-key` · **Priority:** 77
- **Evidence:** X-Forwarded-Host: aegisops-poison.example reflected in body; Cache-Control: public, max-age=3600; Vary: (absent)
- **Why it matters:** Attacker-controlled host is baked into a shared-cacheable page; one poisoned response is served to all visitors (stored XSS / redirect / defacement at scale).
- **Fix:** Ignore X-Forwarded-Host unless from a trusted proxy; key the cache on it or send Vary: X-Forwarded-Host; never mark host-reflecting pages public.

### [HIGH] Incomplete-fix sibling: /admin/ bypasses /admin guard

- **Target:** `http://127.0.0.1:8765/admin/`
- **Check:** `sibling-sweep` · **Priority:** 74
- **Evidence:** GET /admin -> 403 (guard holds) but GET /admin/ -> 200 admin page
- **Why it matters:** The fix covered one spelling of the route; sibling spellings reach the same privileged surface.
- **Fix:** Canonicalize paths before authorization and guard the route family, not one literal string; retest siblings.

### [HIGH] CORS allows any origin with credentials

- **Target:** `http://127.0.0.1:8765`
- **Check:** `cors` · **Priority:** 72
- **Evidence:** Access-Control-Allow-Origin: * + Allow-Credentials: true
- **Why it matters:** Any site can read authenticated responses cross-origin.
- **Fix:** Reflect only allow-listed origins; never combine * with credentials.

### [HIGH] Server-side template injection (expression evaluated)

- **Target:** `http://127.0.0.1:8765/greet?name=`
- **Check:** `template-injection` · **Priority:** 72
- **Evidence:** {{7*7}} rendered as 49
- **Why it matters:** Template evaluation of user input escalates to sandbox escape and remote code execution in most engines.
- **Fix:** Never render user input as a template; pass it as data with autoescaping on.

### [HIGH] Race condition: single-use coupon redeemed 4 times concurrently

- **Target:** `http://127.0.0.1:8765/api/coupons/redeem`
- **Check:** `race` · **Priority:** 71
- **Evidence:** 4 concurrent redeems -> 4 x HTTP 200 (expected exactly 1)
- **Why it matters:** Check-then-act without atomicity lets one single-use coupon (or balance, or seat) be spent many times.
- **Fix:** Redeem atomically (conditional UPDATE ... WHERE used=0, or a lock/unique constraint); verify with a concurrent retest.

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

### [MEDIUM] Negative quantity accepted on order creation

- **Target:** `http://127.0.0.1:8765/api/orders`
- **Check:** `state-machine` · **Priority:** 50
- **Evidence:** POST /api/orders {qty: -5} -> success (expected 400)
- **Why it matters:** Negative quantities invert totals and can mint credit/refunds in downstream math.
- **Fix:** Validate qty > 0 server-side on every order-mutating path.

### [MEDIUM] Cacheable response sets cookies without Vary: Cookie

- **Target:** `http://127.0.0.1:8765/`
- **Check:** `cache-key` · **Priority:** 47
- **Evidence:** Cache-Control: public, max-age=3600; Set-Cookie present; Vary: (absent)
- **Why it matters:** Shared caches may store a personalized response and replay it (with its session cookie) to other users.
- **Fix:** Send Cache-Control: private, no-store on cookie-setting responses, or Vary: Cookie where caching is required.

### [MEDIUM] Redirect guard sibling: protocol-relative // URL bypasses prefix check

- **Target:** `http://127.0.0.1:8765/go?next=`
- **Check:** `sibling-sweep` · **Priority:** 44
- **Evidence:** GET /go?next=//example.com/... -> HTTP 302 Location: //example.com/aegisops-probe
- **Why it matters:** Prefix checks that block 'http' miss protocol-relative URLs, reopening the open redirect the guard was meant to close.
- **Fix:** Parse and allow-list redirect targets (relative paths only); reject // and backslash spellings.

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

### [INFO] OSV lookup unavailable

- **Target:** `osv.dev`
- **Check:** `dependencies` · **Priority:** 9
- **Evidence:** <urlopen error timed out>
- **Why it matters:** Network/API error.
- **Fix:** Retry later.

## Remediation artifacts (22)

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

### github-issue: [AegisOps] SSRF: URL-fetch endpoint reads internal service (guard fail-open)

```
**Target:** http://127.0.0.1:8765/fetch?url=
**Severity:** critical
**Evidence:** internal canary returned via http://127.0.0.1:8765/internal-canary; http://localhost:8765/internal-canary
**Why it matters:** Server-side fetch of attacker URLs reaches loopback/internal services and cloud metadata; read-back turns SSRF into credential theft.
**Fix:** Resolve the host, refuse private/loopback/link-local results (all spellings), pin the vetted IP for the connection, re-validate redirects, and fail closed on resolver errors.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Unauthenticated IDOR: sequential order objects readable and writable

```
**Target:** http://127.0.0.1:8765/api/orders/{id}
**Severity:** critical
**Evidence:** GET /api/orders/1001 and /1002 -> 200 unauthenticated, distinct bodies containing email PII; PUT /api/orders/1001 -> HTTP 200
**Why it matters:** Anyone can enumerate other customers' orders by incrementing the id; write access turns disclosure into tampering.
**Fix:** Require authentication and per-object ownership checks on every verb (read and write); use unguessable ids as defense-in-depth, never as the control.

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

### github-issue: [AegisOps] Spurious state transition: shipped order can be cancelled

```
**Target:** http://127.0.0.1:8765/api/orders/{id}/cancel
**Severity:** high
**Evidence:** order 2000: ship -> 200, then cancel -> 200 (expected 409)
**Why it matters:** Illegal lifecycle transitions enable refund-after-delivery and inventory/accounting corruption.
**Fix:** Enforce an explicit transition table server-side; reject out-of-order transitions with 409.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Double payment accepted (no idempotency on pay transition)

```
**Target:** http://127.0.0.1:8765/api/orders/{id}/pay
**Severity:** high
**Evidence:** order 2000: pay -> 200 twice (expected second 409)
**Why it matters:** Retries and double-submits double-charge customers; payment transitions must be idempotent.
**Fix:** Make pay idempotent: transition guard (paid is terminal) plus Idempotency-Key support.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Unkeyed X-Forwarded-Host reflected in cacheable response (cache poisoning)

```
**Target:** http://127.0.0.1:8765/
**Severity:** high
**Evidence:** X-Forwarded-Host: aegisops-poison.example reflected in body; Cache-Control: public, max-age=3600; Vary: (absent)
**Why it matters:** Attacker-controlled host is baked into a shared-cacheable page; one poisoned response is served to all visitors (stored XSS / redirect / defacement at scale).
**Fix:** Ignore X-Forwarded-Host unless from a trusted proxy; key the cache on it or send Vary: X-Forwarded-Host; never mark host-reflecting pages public.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Incomplete-fix sibling: /admin/ bypasses /admin guard

```
**Target:** http://127.0.0.1:8765/admin/
**Severity:** high
**Evidence:** GET /admin -> 403 (guard holds) but GET /admin/ -> 200 admin page
**Why it matters:** The fix covered one spelling of the route; sibling spellings reach the same privileged surface.
**Fix:** Canonicalize paths before authorization and guard the route family, not one literal string; retest siblings.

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

### github-issue: [AegisOps] Server-side template injection (expression evaluated)

```
**Target:** http://127.0.0.1:8765/greet?name=
**Severity:** high
**Evidence:** {{7*7}} rendered as 49
**Why it matters:** Template evaluation of user input escalates to sandbox escape and remote code execution in most engines.
**Fix:** Never render user input as a template; pass it as data with autoescaping on.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Race condition: single-use coupon redeemed 4 times concurrently

```
**Target:** http://127.0.0.1:8765/api/coupons/redeem
**Severity:** high
**Evidence:** 4 concurrent redeems -> 4 x HTTP 200 (expected exactly 1)
**Why it matters:** Check-then-act without atomicity lets one single-use coupon (or balance, or seat) be spent many times.
**Fix:** Redeem atomically (conditional UPDATE ... WHERE used=0, or a lock/unique constraint); verify with a concurrent retest.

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
5. [CRITICAL] SSRF: URL-fetch endpoint reads internal service (guard fail-open) — Resolve the host, refuse private/loopback/link-local results (all spellings), pin the vetted IP for the connection, re-validate redirects, and fail closed on resolver errors.
6. [CRITICAL] Unauthenticated IDOR: sequential order objects readable and writable — Require authentication and per-object ownership checks on every verb (read and write); use unguessable ids as defense-in-depth, never as the control.
7. [HIGH] Missing Content-Security-Policy header — Add header: Content-Security-Policy (see README hardening snippets).
8. [HIGH] Spurious state transition: shipped order can be cancelled — Enforce an explicit transition table server-side; reject out-of-order transitions with 409.
9. [HIGH] Double payment accepted (no idempotency on pay transition) — Make pay idempotent: transition guard (paid is terminal) plus Idempotency-Key support.
10. [HIGH] Unkeyed X-Forwarded-Host reflected in cacheable response (cache poisoning) — Ignore X-Forwarded-Host unless from a trusted proxy; key the cache on it or send Vary: X-Forwarded-Host; never mark host-reflecting pages public.
11. [HIGH] Incomplete-fix sibling: /admin/ bypasses /admin guard — Canonicalize paths before authorization and guard the route family, not one literal string; retest siblings.
12. [HIGH] CORS allows any origin with credentials — Reflect only allow-listed origins; never combine * with credentials.
13. [HIGH] Server-side template injection (expression evaluated) — Never render user input as a template; pass it as data with autoescaping on.
14. [HIGH] Race condition: single-use coupon redeemed 4 times concurrently — Redeem atomically (conditional UPDATE ... WHERE used=0, or a lock/unique constraint); verify with a concurrent retest.
15. [MEDIUM] Missing Strict-Transport-Security header — Add header: Strict-Transport-Security (see README hardening snippets).
16. [MEDIUM] Missing X-Frame-Options header — Add header: X-Frame-Options (see README hardening snippets).
17. [MEDIUM] Negative quantity accepted on order creation — Validate qty > 0 server-side on every order-mutating path.
18. [MEDIUM] Cacheable response sets cookies without Vary: Cookie — Send Cache-Control: private, no-store on cookie-setting responses, or Vary: Cookie where caching is required.
19. [MEDIUM] Redirect guard sibling: protocol-relative // URL bypasses prefix check — Parse and allow-list redirect targets (relative paths only); reject // and backslash spellings.
20. [MEDIUM] Cookie 'session' missing HttpOnly flag — Set HttpOnly on session/auth cookies.
21. [MEDIUM] User input reflected unescaped (XSS candidate) — Context-encode all reflected input; add CSP as defense-in-depth.
22. [MEDIUM] Open redirect to arbitrary external URL — Allow-list redirect destinations (relative paths only).
23. [LOW] Missing X-Content-Type-Options header — Add header: X-Content-Type-Options (see README hardening snippets).
24. [LOW] Missing Referrer-Policy header — Add header: Referrer-Policy (see README hardening snippets).
25. [LOW] Missing Permissions-Policy header — Add header: Permissions-Policy (see README hardening snippets).
26. [MEDIUM] HTTP TRACE method enabled — Disable TRACE at the server/proxy layer.
27. [MEDIUM] Authenticated response marked cacheable — Send Cache-Control: private, no-store on authenticated responses.
28. [MEDIUM] Directory listing exposed: /files/ — Disable autoindex; serve explicit routes only.
29. [LOW] Cookie 'session' missing SameSite attribute — Set SameSite=Lax (or Strict for auth cookies).
30. [LOW] Potentially risky HTTP methods advertised: PUT, DELETE — Restrict methods per route; default-deny unused verbs.
31. [LOW] X-Powered-By header discloses stack — Remove X-Powered-By at the server/framework layer.
32. [LOW] No security.txt disclosure contact — Publish /.well-known/security.txt with a monitored contact (RFC 9116).
33. [INFO] OSV lookup unavailable — Retry later.

Retest:
python -m aegisops.agent http://127.0.0.1:8765
```

## Verification loop

- Resolved: 32
- Still open: 1
- Newly introduced: 0

_Generated autonomously by AegisOps. Re-run after fixes to verify closure._

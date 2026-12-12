# AegisOps Security Posture Report

**Posture score:** 13/100

| Severity | Count |
|---|---|
| critical | 7 |
| high | 18 |
| medium | 11 |
| low | 7 |
| info | 0 |

## Agent trace

- `[START]` AegisOps run over 1 target(s)
- `[PERCEIVE]` Probing http://127.0.0.1:8765
- `[PERCEIVE]`   -> HTTP 200, 8 headers
- `[PERCEIVE]` Checking 2 dependencies against OSV
- `[PLAN]` 43 findings ranked; top: Sensitive file publicly reachable: /.env
- `[ACT]` Generated 37 remediation artifacts (25 issue drafts)
- `[DONE]` Posture score: 13/100
- `[PERCEIVE]` Probing http://127.0.0.1:8766
- `[PERCEIVE]`   -> HTTP 200, 12 headers
- `[PERCEIVE]` Checking 2 dependencies against OSV
- `[VERIFY]` post-fix deployment: 38 findings resolved, 5 still open, 0 newly introduced

## Findings (43)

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

### [CRITICAL] JWT alg=none accepted: unsigned token authenticates as admin

- **Target:** `http://127.0.0.1:8765/api/profile`
- **Check:** `jwt-none` · **Priority:** 115
- **Evidence:** alg=none token (role=admin) -> HTTP 200 {"user": "aegisops-probe", "role": "admin", "secret": "demo-admin-data"}
- **Why it matters:** If the verifier trusts the token's own alg header, anyone mints an admin token with no key at all — full authentication bypass.
- **Fix:** Pin the expected algorithm server-side (e.g. HS256/RS256), verify the signature in constant time, and reject alg=none and missing signatures.

### [CRITICAL] Unauthenticated IDOR: sequential order objects readable and writable

- **Target:** `http://127.0.0.1:8765/api/orders/{id}`
- **Check:** `idor-bac` · **Priority:** 114
- **Evidence:** GET /api/orders/1001 and /1002 -> 200 unauthenticated, distinct bodies containing email PII; PUT /api/orders/1001 -> HTTP 200
- **Why it matters:** Anyone can enumerate other customers' orders by incrementing the id; write access turns disclosure into tampering.
- **Fix:** Require authentication and per-object ownership checks on every verb (read and write); use unguessable ids as defense-in-depth, never as the control.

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

### [HIGH] Mass assignment: profile update accepts privileged role fields

- **Target:** `http://127.0.0.1:8765/api/profile/update`
- **Check:** `mass-assignment` · **Priority:** 73
- **Evidence:** POST {name, role:admin, is_admin:true} -> HTTP 200 {"name": "aegisops-probe", "role": "admin", "is_admin": true}
- **Why it matters:** Binding request fields straight onto the user record lets any user self-promote to admin — privilege escalation without an exploit chain.
- **Fix:** Bind only an explicit allowlist of fields per endpoint (e.g. name); set role/is_admin exclusively through admin-only paths.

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

### [HIGH] Path traversal: file endpoint escapes public root (secret read)

- **Target:** `http://127.0.0.1:8765/files?name=`
- **Check:** `path-traversal` · **Priority:** 72
- **Evidence:** control public.txt -> HTTP 200; traversal canary returned via ../secret.txt; ..%2fsecret.txt; ....//secret.txt
- **Why it matters:** Uncanonicalized file paths read arbitrary files (config, credentials, source) outside the web root.
- **Fix:** Canonicalize the resolved path and require it to stay under the public root; serve an allowlist of basenames; reject .. and encoded separators.

### [HIGH] Object injection: serialized gadget object reaches wakeup hook

- **Target:** `http://127.0.0.1:8765/api/import-profile`
- **Check:** `object-injection` · **Priority:** 72
- **Evidence:** benign array import -> HTTP 200 (no canary); O:11:"AdminExport" payload -> HTTP 200 with AEGISOPS-OBJECT-INJECTION-CANARY
- **Why it matters:** Deserializing attacker-controlled objects triggers magic methods (__wakeup/__unserialize) in gadget classes — property-oriented programming to file write or code execution.
- **Fix:** Never deserialize untrusted serialized objects; accept JSON with a strict schema, and sign any serialized state that must round-trip.

### [HIGH] Password-reset host-header poisoning (reset link uses attacker host)

- **Target:** `http://127.0.0.1:8765/api/password-reset`
- **Check:** `reset-poisoning` · **Priority:** 72
- **Evidence:** X-Forwarded-Host: aegisops-poison.example -> reset link {"reset_link": "https://aegisops-poison.example/reset?token=demo-token"}
- **Why it matters:** Victims receive genuine reset emails whose links point at the attacker's host; one click leaks the reset token and the account.
- **Fix:** Build reset links from a configured canonical base URL; ignore Host/X-Forwarded-Host for link generation (or allow-list it at a trusted proxy).

### [HIGH] Race condition: single-use coupon redeemed 4 times concurrently

- **Target:** `http://127.0.0.1:8765/api/coupons/redeem`
- **Check:** `race` · **Priority:** 71
- **Evidence:** 4 concurrent redeems -> 4 x HTTP 200 (expected exactly 1)
- **Why it matters:** Check-then-act without atomicity lets one single-use coupon (or balance, or seat) be spent many times.
- **Fix:** Redeem atomically (conditional UPDATE ... WHERE used=0, or a lock/unique constraint); verify with a concurrent retest.

### [HIGH] GraphQL introspection enabled (full schema disclosed)

- **Target:** `http://127.0.0.1:8765/graphql`
- **Check:** `graphql-introspection` · **Priority:** 67
- **Evidence:** introspection query -> HTTP 200 schema types {"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}, {"name": "Order"}, {"name": "AdminMutation"}, {"name": "PasswordReset"}]}}}
- **Why it matters:** Introspection hands attackers the complete API map — every type, mutation and admin surface — turning blind probing into targeted exploitation.
- **Fix:** Disable introspection in production (or gate it behind admin auth); keep a persisted-query allowlist for public clients.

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

## Remediation artifacts (37)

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

### github-issue: [AegisOps] JWT alg=none accepted: unsigned token authenticates as admin

```
**Target:** http://127.0.0.1:8765/api/profile
**Severity:** critical
**Evidence:** alg=none token (role=admin) -> HTTP 200 {"user": "aegisops-probe", "role": "admin", "secret": "demo-admin-data"}
**Why it matters:** If the verifier trusts the token's own alg header, anyone mints an admin token with no key at all — full authentication bypass.
**Fix:** Pin the expected algorithm server-side (e.g. HS256/RS256), verify the signature in constant time, and reject alg=none and missing signatures.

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

### github-issue: [AegisOps] Mass assignment: profile update accepts privileged role fields

```
**Target:** http://127.0.0.1:8765/api/profile/update
**Severity:** high
**Evidence:** POST {name, role:admin, is_admin:true} -> HTTP 200 {"name": "aegisops-probe", "role": "admin", "is_admin": true}
**Why it matters:** Binding request fields straight onto the user record lets any user self-promote to admin — privilege escalation without an exploit chain.
**Fix:** Bind only an explicit allowlist of fields per endpoint (e.g. name); set role/is_admin exclusively through admin-only paths.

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

### github-issue: [AegisOps] Path traversal: file endpoint escapes public root (secret read)

```
**Target:** http://127.0.0.1:8765/files?name=
**Severity:** high
**Evidence:** control public.txt -> HTTP 200; traversal canary returned via ../secret.txt; ..%2fsecret.txt; ....//secret.txt
**Why it matters:** Uncanonicalized file paths read arbitrary files (config, credentials, source) outside the web root.
**Fix:** Canonicalize the resolved path and require it to stay under the public root; serve an allowlist of basenames; reject .. and encoded separators.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Object injection: serialized gadget object reaches wakeup hook

```
**Target:** http://127.0.0.1:8765/api/import-profile
**Severity:** high
**Evidence:** benign array import -> HTTP 200 (no canary); O:11:"AdminExport" payload -> HTTP 200 with AEGISOPS-OBJECT-INJECTION-CANARY
**Why it matters:** Deserializing attacker-controlled objects triggers magic methods (__wakeup/__unserialize) in gadget classes — property-oriented programming to file write or code execution.
**Fix:** Never deserialize untrusted serialized objects; accept JSON with a strict schema, and sign any serialized state that must round-trip.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Password-reset host-header poisoning (reset link uses attacker host)

```
**Target:** http://127.0.0.1:8765/api/password-reset
**Severity:** high
**Evidence:** X-Forwarded-Host: aegisops-poison.example -> reset link {"reset_link": "https://aegisops-poison.example/reset?token=demo-token"}
**Why it matters:** Victims receive genuine reset emails whose links point at the attacker's host; one click leaks the reset token and the account.
**Fix:** Build reset links from a configured canonical base URL; ignore Host/X-Forwarded-Host for link generation (or allow-list it at a trusted proxy).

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

### github-issue: [AegisOps] GraphQL introspection enabled (full schema disclosed)

```
**Target:** http://127.0.0.1:8765/graphql
**Severity:** high
**Evidence:** introspection query -> HTTP 200 schema types {"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}, {"name": "Order"}, {"name": "AdminMutation"}, {"name": "PasswordReset"}]}}}
**Why it matters:** Introspection hands attackers the complete API map — every type, mutation and admin surface — turning blind probing into targeted exploitation.
**Fix:** Disable introspection in production (or gate it behind admin auth); keep a persisted-query allowlist for public clients.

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
6. [CRITICAL] JWT alg=none accepted: unsigned token authenticates as admin — Pin the expected algorithm server-side (e.g. HS256/RS256), verify the signature in constant time, and reject alg=none and missing signatures.
7. [CRITICAL] Unauthenticated IDOR: sequential order objects readable and writable — Require authentication and per-object ownership checks on every verb (read and write); use unguessable ids as defense-in-depth, never as the control.
8. [HIGH] lodash 4.17.20 affected by GHSA-29mw-wpgm-hmr9 — Upgrade to a fixed version; re-run AegisOps to verify.
9. [HIGH] lodash 4.17.20 affected by GHSA-35jh-r3h4-6jhm — Upgrade to a fixed version; re-run AegisOps to verify.
10. [HIGH] lodash 4.17.20 affected by GHSA-r5fr-rjxr-66jc — Upgrade to a fixed version; re-run AegisOps to verify.
11. [HIGH] express 4.17.1 affected by GHSA-qw6h-vgh9-j6wx — Upgrade to a fixed version; re-run AegisOps to verify.
12. [HIGH] express 4.17.1 affected by GHSA-rv95-896h-c2vc — Upgrade to a fixed version; re-run AegisOps to verify.
13. [HIGH] Missing Content-Security-Policy header — Add header: Content-Security-Policy (see README hardening snippets).
14. [HIGH] Spurious state transition: shipped order can be cancelled — Enforce an explicit transition table server-side; reject out-of-order transitions with 409.
15. [HIGH] Double payment accepted (no idempotency on pay transition) — Make pay idempotent: transition guard (paid is terminal) plus Idempotency-Key support.
16. [HIGH] Unkeyed X-Forwarded-Host reflected in cacheable response (cache poisoning) — Ignore X-Forwarded-Host unless from a trusted proxy; key the cache on it or send Vary: X-Forwarded-Host; never mark host-reflecting pages public.
17. [HIGH] Incomplete-fix sibling: /admin/ bypasses /admin guard — Canonicalize paths before authorization and guard the route family, not one literal string; retest siblings.
18. [HIGH] Mass assignment: profile update accepts privileged role fields — Bind only an explicit allowlist of fields per endpoint (e.g. name); set role/is_admin exclusively through admin-only paths.
19. [HIGH] CORS allows any origin with credentials — Reflect only allow-listed origins; never combine * with credentials.
20. [HIGH] Server-side template injection (expression evaluated) — Never render user input as a template; pass it as data with autoescaping on.
21. [HIGH] Path traversal: file endpoint escapes public root (secret read) — Canonicalize the resolved path and require it to stay under the public root; serve an allowlist of basenames; reject .. and encoded separators.
22. [HIGH] Object injection: serialized gadget object reaches wakeup hook — Never deserialize untrusted serialized objects; accept JSON with a strict schema, and sign any serialized state that must round-trip.
23. [HIGH] Password-reset host-header poisoning (reset link uses attacker host) — Build reset links from a configured canonical base URL; ignore Host/X-Forwarded-Host for link generation (or allow-list it at a trusted proxy).
24. [HIGH] Race condition: single-use coupon redeemed 4 times concurrently — Redeem atomically (conditional UPDATE ... WHERE used=0, or a lock/unique constraint); verify with a concurrent retest.
25. [HIGH] GraphQL introspection enabled (full schema disclosed) — Disable introspection in production (or gate it behind admin auth); keep a persisted-query allowlist for public clients.
26. [MEDIUM] Missing Strict-Transport-Security header — Add header: Strict-Transport-Security (see README hardening snippets).
27. [MEDIUM] Missing X-Frame-Options header — Add header: X-Frame-Options (see README hardening snippets).
28. [MEDIUM] Negative quantity accepted on order creation — Validate qty > 0 server-side on every order-mutating path.
29. [MEDIUM] Cacheable response sets cookies without Vary: Cookie — Send Cache-Control: private, no-store on cookie-setting responses, or Vary: Cookie where caching is required.
30. [MEDIUM] Redirect guard sibling: protocol-relative // URL bypasses prefix check — Parse and allow-list redirect targets (relative paths only); reject // and backslash spellings.
31. [MEDIUM] Cookie 'session' missing HttpOnly flag — Set HttpOnly on session/auth cookies.
32. [MEDIUM] User input reflected unescaped (XSS candidate) — Context-encode all reflected input; add CSP as defense-in-depth.
33. [MEDIUM] Open redirect to arbitrary external URL — Allow-list redirect destinations (relative paths only).
34. [LOW] Missing X-Content-Type-Options header — Add header: X-Content-Type-Options (see README hardening snippets).
35. [LOW] Missing Referrer-Policy header — Add header: Referrer-Policy (see README hardening snippets).
36. [LOW] Missing Permissions-Policy header — Add header: Permissions-Policy (see README hardening snippets).
37. [MEDIUM] HTTP TRACE method enabled — Disable TRACE at the server/proxy layer.
38. [MEDIUM] Authenticated response marked cacheable — Send Cache-Control: private, no-store on authenticated responses.
39. [MEDIUM] Directory listing exposed: /files/ — Disable autoindex; serve explicit routes only.
40. [LOW] Cookie 'session' missing SameSite attribute — Set SameSite=Lax (or Strict for auth cookies).
41. [LOW] Potentially risky HTTP methods advertised: PUT, DELETE — Restrict methods per route; default-deny unused verbs.
42. [LOW] X-Powered-By header discloses stack — Remove X-Powered-By at the server/framework layer.
43. [LOW] No security.txt disclosure contact — Publish /.well-known/security.txt with a monitored contact (RFC 9116).

Retest:
python -m aegisops.agent http://127.0.0.1:8765
```

### nginx-config: aegisops-nginx-hardening.conf

```
# AegisOps hardening — include inside the server {} block.
# Generated from live findings; review before deploying.
add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
add_header Referrer-Policy "no-referrer" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;

# Block sensitive paths AegisOps found publicly reachable:
location = /.env { return 404; }
location = /.git/config { return 404; }
location = /actuator/env { return 404; }
location = /server-status { return 404; }
location ~ /\.(env|git|svn|aws) { return 404; }

```

### apache-config: aegisops-apache-hardening.conf

```
# AegisOps hardening — place in the VirtualHost or .htaccess.
# Generated from live findings; review before deploying.
<IfModule mod_headers.c>
  Header always set Content-Security-Policy "default-src 'self'; frame-ancestors 'none'"
  Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"
  Header always set Referrer-Policy "no-referrer"
  Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
  Header always set X-Content-Type-Options "nosniff"
  Header always set X-Frame-Options "DENY"
</IfModule>

# Block sensitive paths AegisOps found publicly reachable:
<LocationMatch "^/.env$">
  Require all denied
</LocationMatch>
<LocationMatch "^/.git/config$">
  Require all denied
</LocationMatch>
<LocationMatch "^/actuator/env$">
  Require all denied
</LocationMatch>
<LocationMatch "^/server-status$">
  Require all denied
</LocationMatch>

```

### patch: aegisops-hardening.patch

```
--- a/nginx.conf
+++ b/nginx.conf
@@ server block: add AegisOps hardening headers @@
+    add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'" always;
+    add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
+    add_header Referrer-Policy "no-referrer" always;
+    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
+    add_header X-Content-Type-Options "nosniff" always;
+    add_header X-Frame-Options "DENY" always;
+    location = /.env { return 404; }
+    location = /.git/config { return 404; }
+    location = /actuator/env { return 404; }
+    location = /server-status { return 404; }

```

### security-txt: security.txt

```
# RFC 9116 — replace the placeholder contact with a monitored mailbox,
# then publish at /.well-known/security.txt
Contact: mailto:security@example.com
Expires: 2027-12-31T23:59:59.000Z
Preferred-Languages: en

```

## Verification loop

- Resolved: 38
- Still open: 5
- Newly introduced: 0

_Generated autonomously by AegisOps. Re-run after fixes to verify closure._

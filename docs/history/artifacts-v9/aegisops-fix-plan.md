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

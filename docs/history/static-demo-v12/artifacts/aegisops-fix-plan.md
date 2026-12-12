Fix in priority order:
1. [CRITICAL] Sensitive file publicly reachable: /.env — Block the path at the edge and rotate any exposed secrets.
2. [CRITICAL] Sensitive file publicly reachable: /.git/config — Block the path at the edge and rotate any exposed secrets.
3. [CRITICAL] Sensitive file publicly reachable: /actuator/env — Block the path at the edge and rotate any exposed secrets.
4. [CRITICAL] Sensitive file publicly reachable: /server-status — Block the path at the edge and rotate any exposed secrets.
5. [CRITICAL] Dockerfile copies secrets into the image — Inject secrets at runtime (env/secret store); never COPY them into layers.
6. [CRITICAL] JWT alg=none accepted: unsigned token authenticates as admin — Pin the expected algorithm server-side (e.g. HS256/RS256), verify the signature in constant time, and reject alg=none and missing signatures.
7. [CRITICAL] JWT kid path traversal: empty-key token authenticates as admin — Ignore kid for key selection or resolve it against a strict server-side allow-list of key ids; never use kid as a filesystem path.
8. [CRITICAL] SSRF: URL-fetch endpoint reads internal service (guard fail-open) — Resolve the host, refuse private/loopback/link-local results (all spellings), pin the vetted IP for the connection, re-validate redirects, and fail closed on resolver errors.
9. [CRITICAL] Unauthenticated IDOR: sequential order objects readable and writable — Require authentication and per-object ownership checks on every verb (read and write); use unguessable ids as defense-in-depth, never as the control.
10. [HIGH] Server config does not block sensitive paths — Add explicit deny rules for sensitive paths (defense in depth).
11. [HIGH] Server config does not block sensitive paths — Add explicit deny rules for sensitive paths (defense in depth).
12. [HIGH] express 4.17.1 affected by GHSA-qw6h-vgh9-j6wx — Upgrade to a fixed version; re-run AegisOps to verify.
13. [HIGH] express 4.17.1 affected by GHSA-rv95-896h-c2vc — Upgrade to a fixed version; re-run AegisOps to verify.
14. [HIGH] lodash 4.17.20 affected by GHSA-29mw-wpgm-hmr9 — Upgrade to a fixed version; re-run AegisOps to verify.
15. [HIGH] lodash 4.17.20 affected by GHSA-35jh-r3h4-6jhm — Upgrade to a fixed version; re-run AegisOps to verify.
16. [HIGH] lodash 4.17.20 affected by GHSA-r5fr-rjxr-66jc — Upgrade to a fixed version; re-run AegisOps to verify.
17. [HIGH] Dockerfile pipes remote script into a shell — Download, verify (checksum/signature), then execute pinned installers.
18. [HIGH] Dockerfile runs as root (no non-root USER) — Add a non-root USER and drop capabilities at runtime.
19. [HIGH] Missing Content-Security-Policy header — Add header: Content-Security-Policy (see README hardening snippets).
20. [HIGH] Cross-account write accepted: user modifies another user's object (reversible probe) — Enforce ownership/tenant checks on writes as well as reads; return 403/404 for foreign objects.
21. [HIGH] Horizontal authorization bypass: authenticated user reads another user's object — Enforce ownership/tenant checks on every object access; return 403/404 for foreign objects.
22. [HIGH] Horizontal authorization bypass: authenticated user reads another user's object — Enforce ownership/tenant checks on every object access; return 403/404 for foreign objects.
23. [HIGH] Logout does not invalidate the session (reuse accepted) — Invalidate the session server-side at logout; reject reuse with 401.
24. [HIGH] Session fixation: session id unchanged after login — Rotate the session id on every privilege change (login, role elevation).
25. [HIGH] CORS allows any origin with credentials — Reflect only allow-listed origins; never combine * with credentials.
26. [HIGH] CORS reflects null origin with credentials — Never reflect the null origin; validate Origin against an explicit allow-list.
27. [HIGH] Double payment accepted (no idempotency on pay transition) — Make pay idempotent: transition guard (paid is terminal) plus Idempotency-Key support.
28. [HIGH] Spurious state transition: shipped order can be cancelled — Enforce an explicit transition table server-side; reject out-of-order transitions with 409.
29. [HIGH] Unkeyed X-Forwarded-Host reflected in cacheable response (cache poisoning) — Ignore X-Forwarded-Host unless from a trusted proxy; key the cache on it or send Vary: X-Forwarded-Host; never mark host-reflecting pages public.
30. [HIGH] Incomplete-fix sibling: /admin/ bypasses /admin guard — Canonicalize paths before authorization and guard the route family, not one literal string; retest siblings.
31. [HIGH] Mass assignment: profile update accepts privileged role fields — Bind only an explicit allowlist of fields per endpoint (e.g. name); set role/is_admin exclusively through admin-only paths.
32. [HIGH] Object injection: serialized gadget object reaches wakeup hook — Never deserialize untrusted serialized objects; accept JSON with a strict schema, and sign any serialized state that must round-trip.
33. [HIGH] Password-reset host-header poisoning (reset link uses attacker host) — Build reset links from a configured canonical base URL; ignore Host/X-Forwarded-Host for link generation (or allow-list it at a trusted proxy).
34. [HIGH] Path traversal: file endpoint escapes public root (secret read) — Canonicalize the resolved path and require it to stay under the public root; serve an allowlist of basenames; reject .. and encoded separators.
35. [HIGH] Server-side template injection (expression evaluated) — Never render user input as a template; pass it as data with autoescaping on.
36. [HIGH] Race condition: single-use coupon redeemed 8 times concurrently — Redeem atomically (conditional UPDATE ... WHERE used=0, or a lock/unique constraint); verify with a concurrent retest.
37. [HIGH] OpenAPI schema publicly served (full API map disclosed) — Require authentication for schema/docs endpoints in production, or publish a redacted public subset.
38. [HIGH] GraphQL introspection enabled (full schema disclosed) — Disable introspection in production (or gate it behind admin auth); keep a persisted-query allowlist for public clients.
39. [MEDIUM] Dockerfile base image unpinned: python:latest — Pin the base image to an exact version (ideally a digest).
40. [MEDIUM] Missing Strict-Transport-Security header — Add header: Strict-Transport-Security (see README hardening snippets).
41. [MEDIUM] Missing X-Frame-Options header — Add header: X-Frame-Options (see README hardening snippets).
42. [MEDIUM] Authenticated session cookie missing flags: HttpOnly, SameSite — Set Secure; HttpOnly; SameSite=Lax (or Strict) on the session cookie at login.
43. [MEDIUM] CORS allows any origin (*) — Restrict Access-Control-Allow-Origin to trusted origins in config.
44. [MEDIUM] Negative quantity accepted on order creation — Validate qty > 0 server-side on every order-mutating path.
45. [MEDIUM] Cacheable response sets cookies without Vary: Cookie — Send Cache-Control: private, no-store on cookie-setting responses, or Vary: Cookie where caching is required.
46. [MEDIUM] Cookie '__Host-session' missing HttpOnly flag — Set HttpOnly on session/auth cookies.
47. [MEDIUM] Cookie '__Host-session' violates __Host- prefix rules — Set Secure; Path=/ and omit Domain on __Host- cookies (and serve them only over HTTPS).
48. [MEDIUM] Redirect guard sibling: protocol-relative // URL bypasses prefix check — Parse and allow-list redirect targets (relative paths only); reject // and backslash spellings.
49. [MEDIUM] User input reflected unescaped (XSS candidate) — Context-encode all reflected input; add CSP as defense-in-depth.
50. [MEDIUM] JavaScript source map publicly served (original source disclosed) — Do not deploy .map files to production, or gate them behind authentication; strip sourcesContent if maps must ship.
51. [MEDIUM] Monitoring metrics exposed unauthenticated (/metrics) — Require authentication (or network policy) on /metrics and admin telemetry endpoints.
52. [MEDIUM] No login rate limiting (6 failed attempts unthrottled) — Rate-limit per account + IP with progressive delays/lockout and alerting; add MFA for sensitive accounts.
53. [MEDIUM] Open redirect to arbitrary external URL — Allow-list redirect destinations (relative paths only).
54. [MEDIUM] Login user enumeration: known and unknown users get different errors — Return one generic 'invalid credentials' response (same status, body, and timing) for unknown users and wrong passwords alike.
55. [MEDIUM] Verbose error page discloses stack trace / internals — Return generic error pages in production; log details server-side with a correlation id.
56. [MEDIUM] HTTP TRACE method enabled — Disable TRACE at the server/proxy layer.
57. [LOW] Missing Permissions-Policy header — Add header: Permissions-Policy (see README hardening snippets).
58. [LOW] Missing Referrer-Policy header — Add header: Referrer-Policy (see README hardening snippets).
59. [LOW] Missing X-Content-Type-Options header — Add header: X-Content-Type-Options (see README hardening snippets).
60. [MEDIUM] Directory listing exposed: /files/ — Disable autoindex; serve explicit routes only.
61. [MEDIUM] Response sets cookies and is shared-cacheable — Send Cache-Control: private, no-store on cookie-setting responses.
62. [LOW] Cookie '__Host-session' missing SameSite attribute — Set SameSite=Lax (or Strict for auth cookies).
63. [LOW] Responses carry no request-correlation id — Emit a per-request correlation id header and log it at every hop.
64. [LOW] Potentially risky HTTP methods advertised: PUT, DELETE — Restrict methods per route; default-deny unused verbs.
65. [LOW] robots.txt advertises sensitive paths — Remove sensitive paths from robots.txt; protect them with authentication, not obscurity.
66. [LOW] No security.txt disclosure contact — Publish /.well-known/security.txt with a monitored contact (RFC 9116).
67. [LOW] X-Powered-By header discloses stack — Remove X-Powered-By at the server/framework layer.

Retest:
python -m aegisops.agent http://127.0.0.1:8765

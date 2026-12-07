# Ground truth — seeded demo estate

Every item below is deliberately seeded in the weak estate
(`demo/target_server.py`, `demo/configs/`, OSV package pins).
One item (Server banner version) is seeded as an honest miss
for the core agent — it is covered only by the example plugin.

| # | Seeded item | Expected check | Location |
|---:|---|---|---|
| 1 | Exposed /.env | exposed-files | weak /.env |
| 2 | Exposed /.git/config | exposed-files | weak /.git/config |
| 3 | Exposed /actuator/env | exposed-files | weak /actuator/env |
| 4 | Exposed /server-status | exposed-files | weak /server-status |
| 5 | Missing CSP | security-headers | weak headers |
| 6 | Missing HSTS | security-headers | weak headers |
| 7 | Missing X-Frame-Options | security-headers | weak headers |
| 8 | Missing X-Content-Type-Options | security-headers | weak headers |
| 9 | Missing Referrer-Policy | security-headers | weak headers |
| 10 | Missing Permissions-Policy | security-headers | weak headers |
| 11 | Cookie missing HttpOnly | cookies | weak Set-Cookie |
| 12 | Cookie missing SameSite | cookies | weak Set-Cookie |
| 13 | Cacheable sensitive response | cache | weak Cache-Control |
| 14 | Credentialed CORS wildcard | cors | weak CORS |
| 15 | TRACE enabled | http-methods | weak OPTIONS |
| 16 | PUT enabled | http-methods | weak OPTIONS |
| 17 | Directory listing | directory-listing | weak /files/ |
| 18 | Reflected XSS | reflection | weak /search |
| 19 | Open redirect | open-redirect | weak /go |
| 20 | Cache-key poisoning (XFH) | cache-key | weak / |
| 21 | Unauthenticated IDOR | idor-bac | weak /api/orders/{id} |
| 22 | Double payment (state) | state-machine | weak /api/orders/{id}/pay |
| 23 | Spurious transition (state) | state-machine | weak /api/orders/{id}/cancel |
| 24 | Coupon race | race | weak /api/coupons/redeem |
| 25 | SSRF internal read | ssrf | weak /fetch |
| 26 | SSTI | template-injection | weak /greet |
| 27 | Admin guard sibling | sibling-sweep | weak /admin/ |
| 28 | Redirect guard sibling | sibling-sweep | weak /go |
| 29 | JWT alg=none | jwt-none | weak /api/profile |
| 30 | Path traversal | path-traversal | weak /files |
| 31 | Mass assignment | mass-assignment | weak /api/profile |
| 32 | Object injection | object-injection | weak /api/import |
| 33 | GraphQL introspection | graphql-introspection | weak /graphql |
| 34 | Reset host poisoning | reset-poisoning | weak /reset |
| 35 | X-Powered-By leak | info-leak | weak headers |
| 36 | Incomplete security.txt | security-txt | weak /.well-known |
| 37 | Metrics exposed | monitoring | weak /metrics |
| 38 | No request-id (logging signal) | monitoring | weak headers |
| 39 | Negative quantity accepted | state-machine | weak POST /api/orders |
| 40 | Cacheable response without Vary | cache-key | weak / |
| 41 | Robots sensitive disallow | robots-disclosure | weak /robots.txt |
| 42 | Source map exposed | sourcemap-exposure | weak /static/app.js.map |
| 43 | OpenAPI schema public | openapi-exposure | weak /openapi.json |
| 44 | Error stack trace | error-disclosure | weak /boom |
| 45 | Session fixation | auth-session | weak /login |
| 46 | Logout reuse | auth-session | weak /logout |
| 47 | Post-auth cookie flags | auth-session | weak /login |
| 48 | Cross-account read (BAC) | authz-boundary | weak /api/orders/1001 as bob |
| 49 | Cross-account write (BAC) | authz-boundary | weak PUT /api/orders/1002 as alice |
| 50 | No login lockout | auth-lockout | weak /login |
| 51 | Vulnerable lodash | dependencies | OSV lodash 4.17.20 |
| 52 | Vulnerable express | dependencies | OSV express 4.17.1 |
| 53 | Dockerfile copies secrets | config-dockerfile | demo/configs/Dockerfile |
| 54 | Dockerfile runs as root | config-dockerfile | demo/configs/Dockerfile |
| 55 | Dockerfile curl|sh | config-dockerfile | demo/configs/Dockerfile |
| 56 | Dockerfile unpinned base | config-dockerfile | demo/configs/Dockerfile |
| 57 | Server config: no sensitive-path deny | exposed-files | demo/configs/*.conf |
| 58 | Config CORS wildcard | cors | demo/configs/nginx.conf |
| 59 | JWT kid path traversal | jwt-kid | weak /api/profile2 |
| 60 | Login user enumeration | user-enumeration | weak /login distinct errors |
| 61 | CORS null-origin reflection | cors | weak CORS |
| 62 | Cookie __Host- prefix violation | cookies | weak Set-Cookie |
| 63 | Server banner version (MISS: plugin-only) | server-banner | weak Server header |

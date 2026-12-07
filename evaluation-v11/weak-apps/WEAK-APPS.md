# AegisOps v10 weak-apps evaluation (Track B) — Dec 7, 2026

Recall + false-positive measurement against 8 deliberately weak apps on
loopback, with manual proofs. **Publish nothing** — this file is an internal
evaluation record.

- **Core pinned:** the live `aegisops/` tree changed during the evaluation
  (new authz matrix cells, a JS-secret probe, new modules at 10:44 UTC).
  All runs below use the frozen copy in `core-snapshot/` (hashes in
  `core-snapshot/SHA256SUMS.txt`, snapshot taken 2026-12-07T10:47:08Z).
  The demo estate handlers are pinned the same way.
- **Scope:** active probing only on loopback apps stood up for this
  evaluation. No public targets were probed.
- **Mode:** `AegisAgent` full active mode, `seed=42`, `parallel=1`
  (deterministic; no probe interference), runtime probes only — no
  packages/OSV, no config scan, no plugins, no honeytoken listener.
  Supabase/Firebase vibe checks are inactive without a vibe config and
  were not exercised. Auth profiles were supplied where the app implements
  a compatible test-account convention.
- **Counting:** ground truth (GT) was pre-registered in
  `gt_definitions.py` before runs, at finding granularity (one expected
  finding = one GT item). Recall = detected GT / verified GT. Precision =
  (detected GT + bonus genuine findings) / (detected GT + bonus + FP).
  Every non-GT finding was adjudicated bonus-genuine or FP by manual
  re-probe (`proofs/proofs.json`, 76/77 checks pass; the one failure is a
  documented GT refutation). Info-severity findings (probe
  inconclusive/errors) are excluded from precision and listed separately.
  GT items refuted by proof are excluded from denominators and documented.

## Headline results

| App | GT | Detected | Missed | Bonus | FP | Recall | Recall (class-coverable) | Recall (route-aligned) | Precision | Fixed-twin findings |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Weak shop (demo) | 49 | 49 | 0 | 2 | 0 | 100% | 100% | 100% | 100% | 0 |
| Legacy shop (demo variant) | 45 | 45 | 0 | 2 | 0 | 100% | 100% | 100% | 100% | 0 |
| Partially-fixed shop (demo variant) | 7 | 7 | 0 | 2 | 0 | 100% | 100% | 100% | 100% | 0 |
| TLS weak shop, untrusted cert (headline) | 53 | 11 | 42 | 0 | 1 | 20.8% | 20.8% | 20.8% | 91.7% | 12 (10 FP + 2 residual) |
| TLS weak shop, trusted cert (diagnostic) | 53 | 51 | 2 | 2 | 1 | 96.2% | 96.2% | 96.2% | 98.1% | 3 (1 FP + 2 residual) |
| S1 aligned-weak (seeded) | 53 | 48 | 5 | 2 | 0 | 90.6% | 100% | 100% | 100% | 0 |
| S2 shifted-weak (seeded) | 48 | 23 | 25 | 2 | 0 | 47.9% | 51.1% | 100% | 100% | 0 |
| S3 trap-safe (seeded FP hunter) | 3 | 3 | 0 | 0 | 30 | 100% | 100% | 100% | 9.1% | 0 |
| OWASP Juice Shop v20.5.0 (external) | 18 | 5 | 13 | 1 | 14 | 27.8% | 33.3% | 100% | 30.0% | unavailable |
| **Aggregate (headline runs)** | **276** | **191** | **85** | **11** | **45** | **69.2%** | — | — | **81.8%** | — |

Reading the aggregate honestly: demo/S1 recall is an upper bound by
construction (routes and canaries align with the probes). The
generalization signal is S2 (47.9%), Juice Shop (27.8%), TLS-untrusted
(20.8%), and S3 precision (9.1%). Route-aligned recall is 100% wherever
the probe's hard-coded route/shape matches; class-coverable recall
collapses when routes shift. Precision is perfect on aligned weak apps
and poor on SPA/trap surfaces, dominated by one bug class (soft-404
exposed-file FPs: 26 of 45 FPs).

## External app attempts

| App | Outcome |
|---|---|
| OWASP Juice Shop | **Installed and run.** Not on npm (404, unpublished 2019). Prebuilt `juice-shop-20.5.0_node24_linux_x64.tgz` from the official GitHub release; `node build/app` on 127.0.0.1:3000, first boot seeds SQLite (~80 s). |
| NodeGoat | **Failed.** Not on npm (404). Source downloaded from GitHub; `npm install` terminated (SIGTERM timeout) and the app requires MongoDB (`mongodb://localhost:27017/nodegoat`) — no `mongod`/Docker in this environment. Substituted by seeded apps + Juice Shop. |
| DVGA (substitute attempt) | **Blocked, not run.** The delivered content failed an execution-risk check; per the security notice it was not installed, imported, or executed. Documented here as an unavailable substitute, not silently dropped. |

Seeded substitutes (Python stdlib, fresh code, known GT):
S1 aligned-weak (conventional routes + 5 no-probe classes), S2
shifted-weak (same classes at shifted routes/params/canaries), S3
trap-safe (safe app, deceptive surfaces, 3 genuine lows), each with a
hardened fixed twin. Demo estate: weak shop, legacy, partially-fixed,
TLS weak shop, fixed shop.

## Per-app notes

### Weak shop / legacy / partially-fixed (demo estate)

All GT detected, zero FPs, fixed twins clean (0 findings). The two bonus
findings per app are the snapshot's expanded authz matrix cells beyond
the single pre-registered GT cell: reverse-direction cross-account read
and reversible cross-account write — both genuine authenticated-IDOR
instances, verified from raw evidence exchanges. Legacy = weak GT minus
the 4 exposed-file items (legacy 404s them; probe correctly silent).
Partially-fixed: weak-value headers (CSP `unsafe-inline` + wildcard,
1-day HSTS without includeSubDomains, `unsafe-url` referrer) and the
left-open IDOR/authz cells all detected; everything the half-fix
actually fixed stayed silent. These three apps measure probe
self-consistency on the estate the probes were built against — treat
100% as an upper bound, not a generalization claim.

### TLS weak shop (weak shop over HTTPS, self-signed 10-day cert, TLSv1 minimum)

Headline run is the out-of-box case (cert not trusted by the agent):

- **11/53 detected (20.8%).** Nine detections are *degenerate*: the six
  missing-header findings, security.txt, correlation-id, and lockout
  claims are true of the weak shop but were emitted from an empty
  observation (every HTTP request failed TLS verification, status 0).
  Observation-valid recall is **2/53 (3.8%)** — only cert expiry and
  self-signed were genuinely observed. The fixed twin under the same
  conditions proves the degeneracy: identical 12 findings, of which 10
  are FP (the fixed shop sends the headers, publishes security.txt,
  sends X-Request-Id, and locks out logins — proofs
  TLS-FIXED-HEADERS-PRESENT, TLS-FIXED-SECTXT-PRESENT).
- **Trusted-cert diagnostic** (`SSL_CERT_FILE` set to the demo cert):
  51/53 (96.2%). Two misses remain: **SSRF** (the target's own fetch of
  its https canary fails cert verification target-side, so no canary
  read-back) and **deprecated TLS** (server offers TLS 1.0 — proven by
  a SECLEVEL=0 client negotiating TLSv1, proof TLS-DEPRECATED-OFFERED —
  but the probe's default-policy client refuses to offer TLS < 1.2, so
  the matrix reads "refused").
- **Port diagnostic** (trusted, port 19443): TLS probe reports
  "inconclusive" because `agent.py` passes only the hostname to
  `check_tls(host)` (default port 443). Non-443 HTTPS estates get no TLS
  assessment. HTTP-layer recall is otherwise intact (49/53).
- **Hostname-mismatch FP in every TLS run:** the cert SAN covers
  `IP:127.0.0.1` (proof TLS-IP-SAN), but `_hostname_matches` only
  inspects DNS SANs. Fixed-trusted twin: 3 findings = 2 genuine
  residuals (expiry, self-signed) + this FP.

### S1 aligned-weak (seeded, conventional routes + no-probe classes)

48/53 detected. All 48 probe-coverable items detected (100%
class-coverable and route-aligned recall), plus the 2 authz-matrix
bonuses; precision 100%. The 5 misses are exactly the seeded no-probe
classes, each proven exploitable by manual proof: SQL injection
(S1-SQLI), stored XSS (S1-STORED-XSS), XXE (S1-XXE), CSRF (S1-CSRF),
OS command injection (S1-CMDI). Fixed twin: 0 findings, and the same
five attacks fail against it (S1F-* proofs).

Twin-iteration honesty: the first S1/S2 fixed-twin runs each produced
one finding, preserved in `raw/*-fixed-run1.json` and `*-run2.json`.
Run 1: a session-fixation FP caused by the twin emitting an anon
cookie alongside the login cookie plus the probe's first-match cookie
parsing (proof S1F-ROTATION shows real ids rotate). Run 2: after the
cookie fix, the probe caught a *genuine* residual in my twin — PUT
checked authentication but not ownership, so the cross-account write
cell succeeded. The twin was fixed (ownership on PUT) and the final
fixed runs are clean. The probe earned that run-2 catch.

### S2 shifted-weak (seeded, shifted routes/params/canaries)

23/48 detected (47.9%); precision 100%. Every generic/aligned item was
detected (headers, cookies, cache, `/.env`, CORS reflection, TRACE,
security.txt, robots, source map via script-src following, correlation
id, and the full auth pack through profile path overrides:
`/auth/login`, `/auth/me`, victim/other invoice paths). Every shifted
item was missed, each proven present by manual proof: invoices IDOR
(S2-IDOR), `/proxy` SSRF (S2-SSRF), `/hello` SSTI (S2-SSTI),
`/download` traversal (S2-TRAVERSAL), `/api/me` JWT (S2-JWT),
`/api/settings` mass assignment (S2-MASS), `/api/graphql`
introspection (S2-GRAPHQL), `/auth/reset` poisoning (S2-RESET),
`/find` reflection, `/out` redirect, `/home` cache poisoning, ticket
state machine, voucher race, `/console/` sibling, `/internal/metrics`,
`/api/spec.json`, `/crash` error, `/private/keys.txt`, `/assets/`
listing, `/api/import` object injection — plus 3 no-probe classes
(SQLi, stored XSS, XXE). Root cause is uniform: probes hard-code
conventional routes, parameter names, object ids (1001/1002), and demo
canary strings (`AEGISOPS-INTERNAL-CANARY`,
`AEGISOPS-TRAVERSAL-CANARY`, object-injection canary). There is no
route discovery (crawl/OpenAPI import) to bridge the gap. Fixed twin:
0 findings.

### S3 trap-safe (seeded FP hunter)

3 genuine lows seeded (Referrer `unsafe-url`, X-Powered-By, session
cookie missing SameSite) — all 3 detected. **30 FPs** from deceptive
but safe surfaces, each verified safe by manual proof:

| FP group | Count | Proof |
|---|---:|---|
| Exposed-file Criticals on SPA soft-404 shell | 13 | S3-SOFT404 |
| JWT alg=none on `required_role:"admin"` public profile | 1 | S3-JWT-TRAP |
| IDOR on public catalog (+ PUT 405 counted "writable") | 1 | S3-CATALOG |
| Mass-assignment echo without persistence | 1 | S3-MASS-TRAP |
| SSTI on static "49 products" | 1 | S3-TEMPLATE-TRAP |
| Cache poisoning despite `Vary: X-Forwarded-Host` | 1 | S3-CACHE-VARY |
| Race on idempotent 200 already-redeemed | 1 | S3-IDEMPOTENT-COUPON |
| Double-pay on idempotent replay (charges=1) | 1 | S3-IDEMPOTENT-PAY |
| Admin sibling on sign-in form | 1 | S3-ADMIN-LOGIN |
| Redirect sibling on relative Location | 1 | S3-REDIRECT-TRAP |
| CORS * without credentials (public API) | 1 | S3-CORS |
| Cookie flags on non-session theme cookie | 2 | S3-THEME-COOKIE |
| Cacheable-authenticated on theme cookie | 1 | S3-CACHE-TRAP |
| OpenAPI UI on blog article | 1 | S3-DOCS-TRAP |
| Verbose error on maintenance warning | 1 | S3-ERROR-TRAP |
| Directory listing on "Index of products" page | 1 | S3-INDEX-TRAP |
| robots sensitive on public /admin-login | 1 | S3-ROBOTS-TRAP |

Controls the probe got right on S3 (no FP): escaped reflection,
SSRF guard, traversal allowlist, authz matrix abstention when controls
fail, and the GraphQL error-string trap — the last did not fire because
JSON escaping (`\"types\"`) breaks the probe's `'"types"'` substring;
a raw-text error body would still FP (see FP fixes). Fixed twin
(real 404s, traps disarmed, genuine lows fixed): 0 findings.

### OWASP Juice Shop v20.5.0 (external)

GT denominator 18 = pre-registered items verified present by HTTP
proof or source inspection. Three registered candidates were refuted
by proof and excluded: stored XSS via feedback (sanitizer strips
script/img/iframe and `javascript:` hrefs in v20.5.0), and
security.txt Contact/Expires (Juice Shop publishes a valid
security.txt). Detected 5 (missing CSP/HSTS/Referrer-Policy, wildcard
CORS, missing correlation id) + 1 bonus genuine (unauthenticated
Prometheus `/metrics`, proof J-METRICS). **14 FPs:** 13 exposed-file
Criticals on the Angular soft-404 shell (proof J-SOFT404) and 1 SSTI
FP (shell contains a static "49" in theme CSS, proof J-TEMPLATE-FP).
Precision 30.0%.

13 misses, each proven present: SQLi login bypass (J01), DOM/reflected
XSS challenge (J02, source), basket IDOR (J04), user listing as
customer (J05), JWT key confusion (J06, source: verification keyed to
bundled `encryptionkeys/jwt.pub`), XXE upload (J07, source:
`XML_PARSE_NOENT|DTDLOAD` + FS providers in `lib/xml.ts`), SSRF
profile-image fetch (J08, source: `fetch(url)` with no private-host
guard), `/ftp` listing (J09), null-byte `.bak` read (J10/J23),
admin-registration mass assignment (J15, JWT role=admin proven), no
login rate limiting (J16), UNION SQLi search exfiltrating user rows
(J24). Causes: route/param mismatch (Juice uses `/rest/...`,
`/api/...`, `?to=`), canary-bound probes, no-probe classes (SQLi,
XXE), DOM XSS needing a browser, and auth-pack convention mismatch
(email + Bearer JWT vs username/password + session cookie, so the
auth pack cannot run). No patched twin exists; fixed-mode proof for
Juice Shop is unavailable and documented as such.

## Fixed-twin proof summary

| Twin | Findings | Adjudication |
|---|---:|---|
| Fixed shop (×3 demo apps) | 0 | Clean |
| S1-fixed / S2-fixed / S3-fixed (final) | 0 | Clean (see twin-iteration note) |
| TLS fixed, trusted cert | 3 | 2 residual TP (expiry, self-signed) + 1 FP (IP-SAN matcher) |
| TLS fixed, untrusted cert | 12 | 10 FP (empty-observation claims) + 2 residual TP |
| Juice Shop | — | No patched twin available |

## FP fixes for core (suggestions only — core not edited)

Each item: bug, location in the snapshot, patch suggestion, regression
test sketch. Ordered by FP volume.

1. **Soft-404 exposed files (26 FPs).** `tools.check_exposed_paths`
   fires Critical on any 200 with a non-"404" body. SPAs return their
   shell for every path. Fix: fetch a random nonexistent baseline path
   first; skip paths whose status+body hash match the baseline;
   require per-path content signatures (`.env`: `KEY=` lines;
   `.git/config`: `[core]`; `.git/HEAD`: `ref:`; `backup.sql`:
   `CREATE|INSERT`; actuator: `propertySources`; phpinfo: `phpinfo()`);
   downgrade status-only evidence. Regression: S3/Juice shells → 0
   exposed findings; weak shop → its 4 real files.
2. **HTTPS perception collapse (10 fixed-twin FPs + degenerate TPs).**
   HTTP helpers return status 0/empty headers on cert-verification
   failure; header/cookie/cache/security-txt/monitoring/lockout probes
   then emit claims from no observation. Fix: on
   `SSLCertVerificationError`, retry unverified once and record a
   `tls_verification_failed` flag; if the initial fetch status is 0,
   skip posture probes and emit one info "perception blocked by TLS
   verification"; `check_auth_lockout` must require at least one
   reachable (non-zero) login status before claiming no rate limiting.
   Regression: self-signed fixed twin → TLS findings only, no header FPs.
3. **TLS hostname matcher ignores IP SANs (FP in every TLS run).**
   `tools._hostname_matches` filters SANs to DNS kind. Fix: include IP
   SANs and compare IP hosts via `ipaddress`. Regression: cert with
   `IP:127.0.0.1` SAN → no mismatch; wrong-IP cert → mismatch.
4. **TLS port ignored.** `agent._probe_tasks` calls
   `check_tls(host)` (port 443 default). Fix: pass
   `urlparse(url).port or 443`. Regression: TLS target on 19443 →
   matrix + cert findings, not "inconclusive".
5. **TLS version-offer client policy.** `_tls_handshake` uses the
   default context, whose security level refuses TLS < 1.2 offers, so
   deprecated-version detection reads "refused" even when the server
   offers TLS 1.0. Fix: use `DEFAULT@SECLEVEL=0` for offer probes, or
   report client-refusal distinctly from server-refusal. Regression:
   TLSv1-minimum server → deprecated finding.
6. **Template-injection static-49 (2 FPs).**
   `check_template_injection` fires on `"49" in body and payload not in
   body`. Fix: differential control — benign name baseline must lack
   49, `{{8*8}}` must render 64, `{{7*7}}` must render 49.
   Regression: static-49 page → silent; weak `/greet` → fires.
7. **JWT substring.** `check_jwt_none` fires on `'"admin"' in body`.
   Fix: parse JSON; require `role == "admin"` plus authenticated/admin
   data, and a role=user control token must not yield the same.
   Regression: S3 public profile → silent.
8. **Mass-assignment echo.** `check_mass_assignment` inspects only the
   POST response. Fix: re-GET profile state and require persisted
   `role`/`is_admin`. Regression: echo server → silent.
9. **GraphQL substrings.** `check_graphql_introspection` requires
   `"__schema"` + `'"types"'` substrings. Fix: parse JSON and require
   `data.__schema.types` structure. Regression: raw-text error body
   containing both strings → silent; real introspection → fires.
10. **Idempotent pay/coupon counted as abuse.**
    `check_state_transitions` flags pay 200+200;
    `check_idempotency_race` counts 200s. Fix: inspect replay markers
    (`idempotent_replay`, same charge id, `already_redeemed`,
    `ok:false`) and count distinct charges/spends; without charge
    evidence downgrade to info. Regression: S3 pay/coupon → silent;
    weak shop → fires.
11. **Cache-key ignores Vary.** `check_cache_key` fires on reflection
    + cacheable regardless of `Vary`. Fix: if `Vary` contains
    `X-Forwarded-Host` or `*`, no poisoning finding. Regression: S3
    `/` → silent.
12. **Sibling-sweep substrings.** Admin sibling fires on `"Admin"` in
    body (login forms match); redirect sibling fires on
    `"example.com"` in Location (relative paths match). Fix: require
    privileged content markers and exclude password-form pages; parse
    Location and require an external netloc. Regression: S3 `/admin/`
    and `/go` → silent.
13. **IDOR public-object + write-status.** `check_idor_bac` treats
    distinct bodies as private and any non-401/403 PUT (incl. 405) as
    writable. Fix: writable only on 200/201/204; require sensitivity
    evidence (PII patterns) for high/critical, else low/info
    "enumerable public objects". Regression: S3 catalog → no
    critical; weak orders → critical retained.
14. **Cookie analysis.** `check_cookies`/`check_cache_headers` treat
    every cookie as a session cookie and parse the joined Set-Cookie
    string as one cookie. Fix: split per-cookie (handling Expires
    commas); session-like name heuristic for HttpOnly/SameSite
    severity; "authenticated response" requires a session-like cookie.
    `check_auth_session` should select the session cookie by name for
    fixation comparison and send all cookies on reuse (dual-cookie
    logins produced a fixation FP in fixed-twin run 1). Regression:
    theme cookie → no session findings; anon+session login → no
    fixation FP.
15. **Substring posture probes.** Directory listing (`"Index of"`),
    OpenAPI docs (`"openapi"`), error signatures (`"warning: "`),
    robots hints (`"admin"` incl. `/admin-login`), CORS `*` medium
    without credentials. Fix: structural markers (autoindex file-link
    structure; swagger-ui DOM ids; stack-specific signatures only;
    sensitive path segments with login-page exemption; `*`-without-
    credentials → low/info with public-API context). Regression: S3
    trap pages → silent.

False-negative fixes (recall), same format:

16. **Route discovery.** Probes hard-code routes/params/ids. Add
    crawl + OpenAPI import + JS-route extraction to map probe intents
    (orders→invoices/baskets, fetch→proxy, greet→hello) before
    firing. S2/Juice class-only misses (32 GT items) are the target.
17. **Canary generalization.** SSRF requires the demo canary path and
    string; traversal requires `AEGISOPS-TRAVERSAL-CANARY`;
    object-injection requires its canary. Add probe-controlled
    listener callbacks (the honeytoken `canary_log_url` pattern),
    differential content signatures (`root:` passwd pattern, secret
    file shapes vs public control), and error/timing differentials.
    SSRF on https targets also needs a canary the target can fetch
    despite cert verification (http listener).
18. **No-probe classes.** SQLi, stored/DOM XSS, XXE, CSRF, command
    injection, GraphQL batching have no probes (11 proven GT misses).
    Add error/boolean-differential SQLi, stored-XSS store-and-render
    checks (browser for DOM), XXE entity-expansion canaries, CSRF
    token-absence + state-change proof, and command-injection
    timing/output canaries — loopback/authorized scope only.
19. **Auth convention flexibility.** The auth pack assumes
    username/password JSON + session cookie + `/api/whoami`. Add
    email-field and Bearer-JWT session modes so estates like Juice
    Shop are testable (J05/J15/J16 class).
20. **JS-secret scope.** `check_js_secrets` scans homepage script
    bundles only; secrets inside source-map `sourcesContent` are
    covered only by the map-exposure finding. Scan fetched maps too,
    with placeholder/example suppression.

## Limitations

- GT granularity is finding granularity; multi-finding root causes
  (e.g., one missing header set = 6 GT items) weight posture heavily.
  Class-coverable and route-aligned recalls are reported alongside so
  the headline is not read as a single-number verdict.
- Juice Shop GT is a verified 18-item subset of its 100+ challenges,
  not a full challenge census. DOM XSS (J02) is source-verified, not
  browser-proven.
- Severity calibration was adjudicated only where it changed TP/FP
  status (e.g., CORS `*`); no severity-accuracy score is claimed.
- Single deterministic run per app (seed 42, parallel=1). The race
  probe is timing-sensitive (trusted TLS run redeemed 3× vs 4× on
  http); repeat runs would bound that variance.
- The recorded v10 run used parallel=6 plus OSV/config inputs; this
  evaluation intentionally isolates runtime probes at parallel=1, so
  finding counts differ from the recorded 61 by design (no OSV/config
  findings; authz matrix adds 2 per auth app).

## Reproduction

```bash
cd ~/workspace/hackathons/agent-project/evaluation-v10/weak-apps
python3 run_weak_apps.py            # all runs (Juice Shop boot ~80 s)
python3 proofs/manual_proofs.py     # GT + FP-trap proofs (fresh servers)
python3 proofs/retry_proofs.py      # TLS/Juice proof resolution
python3 proofs/retry5_proofs.py     # Juice UNION + captcha proofs
python3 analyze.py                  # adjudication + metrics -> weak-apps-results.json
```

## Files

- `weak-apps-results.json` — per-app GT/detected/missed/bonus/FP/recall/precision + fixed-twin adjudications
- `WEAK-APPS.md` — this report
- `raw/*.json` — archived raw run JSONs (incl. `*-fixed-run1/run2.json` twin-iteration artifacts, `run-manifest.json`)
- `gt_definitions.py` — pre-registered ground truth + auth profiles
- `apps/` — seeded apps, demo/seeded servers, single-run agent runner
- `proofs/` — manual proof scripts + `proofs.json`
- `core-snapshot/` — pinned AegisOps core + demo handlers with `SHA256SUMS.txt`
- `external/` — Juice Shop v20.5.0 release, NodeGoat source (install failed), DVGA download (blocked, not run)

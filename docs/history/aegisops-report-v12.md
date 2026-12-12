# AegisOps Security Posture Report

**Posture score:** 13/100

**Findings (environment-labeled):** 67 findings with OSV dependency data (62 runtime/config + 5 dependency advisories); the same run without OSV reports 63 (62 + 1 'OSV lookup unavailable' notice)

| Severity | Count |
|---|---|
| critical | 9 |
| high | 29 |
| medium | 20 |
| low | 9 |
| info | 0 |

## Agent trace

- `[START]` AegisOps run over 1 target(s)
- `[PERCEIVE]` Probing http://127.0.0.1:8765
- `[PERCEIVE]`   -> HTTP 200, 8 headers
- `[PERCEIVE]`   -> discovered 8 route(s) from {'html': 1, 'robots': 4, 'openapi': 3}
- `[PERCEIVE]` Config-as-code scan: 17 config finding(s)
- `[PERCEIVE]` Checking 2 dependencies against OSV
- `[PLAN]` 67 findings ranked; top: Sensitive file publicly reachable: /.env
- `[ACT]` Generated 50 remediation artifacts (38 issue drafts)
- `[PLAN]` 24 attack path(s) chained; worst blast radius 100
- `[DONE]` Posture score: 13/100
- `[DONE]` Recording written to /home/hatch/workspace/hackathons/agent-project/recording-v12.json (findings hash b80a4e1b225aeca5…)
- `[PERCEIVE]` Probing http://127.0.0.1:8766
- `[PERCEIVE]`   -> HTTP 200, 13 headers
- `[PERCEIVE]`   -> discovered 1 route(s) from {'robots': 1}
- `[PERCEIVE]` Config-as-code scan: 0 config finding(s)
- `[PERCEIVE]` Checking 2 dependencies against OSV
- `[VERIFY]` post-fix deployment: 60 findings resolved, 5 still open, 0 newly introduced
- `[VERIFY]` fix-survival: fixes survived 74/74 sibling mutations

## Findings (67)

### [CRITICAL] Sensitive file publicly reachable: /.env

- **Target:** `http://127.0.0.1:8765/.env`
- **Check:** `exposed-files` · **Priority:** 140 · **Source:** runtime
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-538 Insertion of Sensitive Information into Externally-Accessible File
- **Compliance (supports evidence for):** CIS 3.3, CIS 4.1 · SOC 2 CC6.1, CC6.7
- **MITRE ATT&CK:** T1552.001 Unsecured Credentials: Credentials In Files
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** HTTP 200, 87 bytes, content signature: KEY= assignment lines
- **Why it matters:** Secrets/source exposure leads directly to compromise.
- **Fix:** Block the path at the edge and rotate any exposed secrets.

### [CRITICAL] Sensitive file publicly reachable: /.git/config

- **Target:** `http://127.0.0.1:8765/.git/config`
- **Check:** `exposed-files` · **Priority:** 140 · **Source:** runtime
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-538 Insertion of Sensitive Information into Externally-Accessible File
- **Compliance (supports evidence for):** CIS 3.3, CIS 4.1 · SOC 2 CC6.1, CC6.7
- **MITRE ATT&CK:** T1552.001 Unsecured Credentials: Credentials In Files
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** HTTP 200, 36 bytes, content signature: git config [core]
- **Why it matters:** Secrets/source exposure leads directly to compromise.
- **Fix:** Block the path at the edge and rotate any exposed secrets.

### [CRITICAL] Sensitive file publicly reachable: /actuator/env

- **Target:** `http://127.0.0.1:8765/actuator/env`
- **Check:** `exposed-files` · **Priority:** 140 · **Source:** runtime
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-538 Insertion of Sensitive Information into Externally-Accessible File
- **Compliance (supports evidence for):** CIS 3.3, CIS 4.1 · SOC 2 CC6.1, CC6.7
- **MITRE ATT&CK:** T1552.001 Unsecured Credentials: Credentials In Files
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** HTTP 200, 83 bytes, content signature: actuator env
- **Why it matters:** Secrets/source exposure leads directly to compromise.
- **Fix:** Block the path at the edge and rotate any exposed secrets.

### [CRITICAL] Sensitive file publicly reachable: /server-status

- **Target:** `http://127.0.0.1:8765/server-status`
- **Check:** `exposed-files` · **Priority:** 140 · **Source:** runtime
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-538 Insertion of Sensitive Information into Externally-Accessible File
- **Compliance (supports evidence for):** CIS 3.3, CIS 4.1 · SOC 2 CC6.1, CC6.7
- **MITRE ATT&CK:** T1552.001 Unsecured Credentials: Credentials In Files
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** HTTP 200, 40 bytes, content signature: Apache status
- **Why it matters:** Secrets/source exposure leads directly to compromise.
- **Fix:** Block the path at the edge and rotate any exposed secrets.

### [CRITICAL] Dockerfile copies secrets into the image

- **Target:** `Dockerfile`
- **Check:** `config-dockerfile` · **Priority:** 125 · **Source:** config
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-16 Configuration
- **Compliance (supports evidence for):** CIS 4.1, CIS 2.2 · SOC 2 CC7.1, CC8.1
- **MITRE ATT&CK:** T1190 Exploit Public-Facing Application
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** COPY .env /app/.env
- **Why it matters:** Secrets baked into image layers are extractable by anyone who can pull the image.
- **Fix:** Inject secrets at runtime (env/secret store); never COPY them into layers.

### [CRITICAL] JWT alg=none accepted: unsigned token authenticates as admin

- **Target:** `http://127.0.0.1:8765/api/profile`
- **Check:** `jwt-none` · **Priority:** 115 · **Source:** runtime
- **OWASP/CWE:** A07:2021 Identification and Authentication Failures · CWE-347 Improper Verification of Cryptographic Signature
- **Compliance (supports evidence for):** CIS 6.1 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1606.001 Forge Web Credentials: Web Cookies
- **Threat intel:** Actively exploited weakness class: KEV-listed exemplars include CVE-2023-20198 (Cisco IOS XE web UI privilege escalation) (offline subset captured 2026-12-07).
- **Evidence:** alg=none token (role=admin) -> HTTP 200 {"user": "aegisops-probe", "role": "admin", "secret": "demo-admin-data"}; role=user control -> HTTP 200 without admin markers
- **Why it matters:** If the verifier trusts the token's own alg header, anyone mints an admin token with no key at all — full authentication bypass.
- **Fix:** Pin the expected algorithm server-side (e.g. HS256/RS256), verify the signature in constant time, and reject alg=none and missing signatures.

### [CRITICAL] JWT kid path traversal: empty-key token authenticates as admin

- **Target:** `http://127.0.0.1:8765/api/profile2`
- **Check:** `jwt-kid` · **Priority:** 115 · **Source:** runtime
- **OWASP/CWE:** A07:2021 Identification and Authentication Failures · CWE-347 Improper Verification of Cryptographic Signature (kid Path Traversal)
- **Compliance (supports evidence for):** CIS 6.1, CIS 16.1 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1606.001 Forge Web Credentials: Web Cookies
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** control kid=key1 wrong-key -> HTTP 401; kid=../../dev/null signed with empty key -> HTTP 200 {"user": "aegisops-probe", "role": "admin", "secret": "demo-admin-data"}
- **Why it matters:** When the verifier loads key material by the token's kid header, a traversal kid resolves to an attacker-known key (empty file), so anyone forges admin tokens.
- **Fix:** Ignore kid for key selection or resolve it against a strict server-side allow-list of key ids; never use kid as a filesystem path.

### [CRITICAL] SSRF: URL-fetch endpoint reads internal service (guard fail-open)

- **Target:** `http://127.0.0.1:8765/fetch?url=`
- **Check:** `ssrf` · **Priority:** 115 · **Source:** runtime
- **OWASP/CWE:** A10:2021 Server-Side Request Forgery · CWE-918 Server-Side Request Forgery
- **Compliance (supports evidence for):** CIS 13.4, CIS 16.1 · SOC 2 CC6.6, CC6.1
- **MITRE ATT&CK:** T1552.005 Unsecured Credentials: Cloud Instance Metadata API
- **Threat intel:** Actively exploited weakness class: KEV-listed exemplars include CVE-2021-26855 (Microsoft Exchange Server SSRF (ProxyLogon)) (offline subset captured 2026-12-07).
- **Evidence:** internal canary returned via http://127.0.0.1:8765/internal-canary; http://localhost:8765/internal-canary
- **Why it matters:** Server-side fetch of attacker URLs reaches loopback/internal services and cloud metadata; read-back turns SSRF into credential theft.
- **Fix:** Resolve the host, refuse private/loopback/link-local results (all spellings), pin the vetted IP for the connection, re-validate redirects, and fail closed on resolver errors.

### [CRITICAL] Unauthenticated IDOR: sequential order objects readable and writable

- **Target:** `http://127.0.0.1:8765/api/orders/{id}`
- **Check:** `idor-bac` · **Priority:** 114 · **Source:** runtime
- **OWASP/CWE:** A01:2021 Broken Access Control · CWE-862 Missing Authorization (IDOR)
- **Compliance (supports evidence for):** CIS 6.1 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1190 Exploit Public-Facing Application
- **Threat intel:** Actively exploited weakness class: KEV-listed exemplars include CVE-2023-27350 (PaperCut MF/NG authentication bypass) (offline subset captured 2026-12-07).
- **Evidence:** GET /api/orders/1001 and /1002 -> 200 unauthenticated, distinct bodies containing email PII; PUT /api/orders/1001 -> HTTP 200
- **Why it matters:** Anyone can enumerate other customers' orders by incrementing the id; write access turns disclosure into tampering.
- **Fix:** Require authentication and per-object ownership checks on every verb (read and write); use unguessable ids as defense-in-depth, never as the control.

### [HIGH] Server config does not block sensitive paths

- **Target:** `apache.conf`
- **Check:** `exposed-files` · **Priority:** 100 · **Source:** config
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-538 Insertion of Sensitive Information into Externally-Accessible File
- **Compliance (supports evidence for):** CIS 3.3, CIS 4.1 · SOC 2 CC6.1, CC6.7
- **MITRE ATT&CK:** T1552.001 Unsecured Credentials: Credentials In Files
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** apache config has no deny rule for: /.env, /.git/config, /.aws/credentials, /backup.sql
- **Why it matters:** If these files ever land in the web root, nothing at the edge stops disclosure.
- **Fix:** Add explicit deny rules for sensitive paths (defense in depth).

### [HIGH] Server config does not block sensitive paths

- **Target:** `nginx.conf`
- **Check:** `exposed-files` · **Priority:** 100 · **Source:** config
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-538 Insertion of Sensitive Information into Externally-Accessible File
- **Compliance (supports evidence for):** CIS 3.3, CIS 4.1 · SOC 2 CC6.1, CC6.7
- **MITRE ATT&CK:** T1552.001 Unsecured Credentials: Credentials In Files
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** nginx config has no deny rule for: /.env, /.git/config, /.aws/credentials, /backup.sql
- **Why it matters:** If these files ever land in the web root, nothing at the edge stops disclosure.
- **Fix:** Add explicit deny rules for sensitive paths (defense in depth).

### [HIGH] express 4.17.1 affected by GHSA-qw6h-vgh9-j6wx

- **Target:** `npm:express@4.17.1`
- **Check:** `dependencies` · **Priority:** 88 · **Source:** runtime
- **OWASP/CWE:** A06:2021 Vulnerable and Outdated Components · CWE-1104 Use of Unmaintained Third-Party Components
- **Compliance (supports evidence for):** CIS 7.1, CIS 2.2 · SOC 2 CC7.1, CC8.1
- **MITRE ATT&CK:** T1190 Exploit Public-Facing Application
- **Threat intel:** Actively exploited weakness class: KEV-listed exemplars include CVE-2021-44228 (Apache Log4j2 RCE (Log4Shell)) (offline subset captured 2026-12-07).
- **Evidence:** 
- **Why it matters:** Known-vulnerable dependency in production.
- **Fix:** Upgrade to a fixed version; re-run AegisOps to verify.

### [HIGH] express 4.17.1 affected by GHSA-rv95-896h-c2vc

- **Target:** `npm:express@4.17.1`
- **Check:** `dependencies` · **Priority:** 88 · **Source:** runtime
- **OWASP/CWE:** A06:2021 Vulnerable and Outdated Components · CWE-1104 Use of Unmaintained Third-Party Components
- **Compliance (supports evidence for):** CIS 7.1, CIS 2.2 · SOC 2 CC7.1, CC8.1
- **MITRE ATT&CK:** T1190 Exploit Public-Facing Application
- **Threat intel:** Actively exploited weakness class: KEV-listed exemplars include CVE-2021-44228 (Apache Log4j2 RCE (Log4Shell)) (offline subset captured 2026-12-07).
- **Evidence:** 
- **Why it matters:** Known-vulnerable dependency in production.
- **Fix:** Upgrade to a fixed version; re-run AegisOps to verify.

### [HIGH] lodash 4.17.20 affected by GHSA-29mw-wpgm-hmr9

- **Target:** `npm:lodash@4.17.20`
- **Check:** `dependencies` · **Priority:** 88 · **Source:** runtime
- **OWASP/CWE:** A06:2021 Vulnerable and Outdated Components · CWE-1104 Use of Unmaintained Third-Party Components
- **Compliance (supports evidence for):** CIS 7.1, CIS 2.2 · SOC 2 CC7.1, CC8.1
- **MITRE ATT&CK:** T1190 Exploit Public-Facing Application
- **Threat intel:** Actively exploited weakness class: KEV-listed exemplars include CVE-2021-44228 (Apache Log4j2 RCE (Log4Shell)) (offline subset captured 2026-12-07).
- **Evidence:** 
- **Why it matters:** Known-vulnerable dependency in production.
- **Fix:** Upgrade to a fixed version; re-run AegisOps to verify.

### [HIGH] lodash 4.17.20 affected by GHSA-35jh-r3h4-6jhm

- **Target:** `npm:lodash@4.17.20`
- **Check:** `dependencies` · **Priority:** 88 · **Source:** runtime
- **OWASP/CWE:** A06:2021 Vulnerable and Outdated Components · CWE-1104 Use of Unmaintained Third-Party Components
- **Compliance (supports evidence for):** CIS 7.1, CIS 2.2 · SOC 2 CC7.1, CC8.1
- **MITRE ATT&CK:** T1190 Exploit Public-Facing Application
- **Threat intel:** Actively exploited weakness class: KEV-listed exemplars include CVE-2021-44228 (Apache Log4j2 RCE (Log4Shell)) (offline subset captured 2026-12-07).
- **Evidence:** 
- **Why it matters:** Known-vulnerable dependency in production.
- **Fix:** Upgrade to a fixed version; re-run AegisOps to verify.

### [HIGH] lodash 4.17.20 affected by GHSA-r5fr-rjxr-66jc

- **Target:** `npm:lodash@4.17.20`
- **Check:** `dependencies` · **Priority:** 88 · **Source:** runtime
- **OWASP/CWE:** A06:2021 Vulnerable and Outdated Components · CWE-1104 Use of Unmaintained Third-Party Components
- **Compliance (supports evidence for):** CIS 7.1, CIS 2.2 · SOC 2 CC7.1, CC8.1
- **MITRE ATT&CK:** T1190 Exploit Public-Facing Application
- **Threat intel:** Actively exploited weakness class: KEV-listed exemplars include CVE-2021-44228 (Apache Log4j2 RCE (Log4Shell)) (offline subset captured 2026-12-07).
- **Evidence:** 
- **Why it matters:** Known-vulnerable dependency in production.
- **Fix:** Upgrade to a fixed version; re-run AegisOps to verify.

### [HIGH] Dockerfile pipes remote script into a shell

- **Target:** `Dockerfile`
- **Check:** `config-dockerfile` · **Priority:** 85 · **Source:** config
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-16 Configuration
- **Compliance (supports evidence for):** CIS 4.1, CIS 2.2 · SOC 2 CC7.1, CC8.1
- **MITRE ATT&CK:** T1190 Exploit Public-Facing Application
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** RUN curl -sL https://example.com/install.sh | sh
- **Why it matters:** curl|sh executes unpinned remote code at build time — a supply-chain compromise vector.
- **Fix:** Download, verify (checksum/signature), then execute pinned installers.

### [HIGH] Dockerfile runs as root (no non-root USER)

- **Target:** `Dockerfile`
- **Check:** `config-dockerfile` · **Priority:** 85 · **Source:** config
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-16 Configuration
- **Compliance (supports evidence for):** CIS 4.1, CIS 2.2 · SOC 2 CC7.1, CC8.1
- **MITRE ATT&CK:** T1190 Exploit Public-Facing Application
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** no USER instruction
- **Why it matters:** A container escape or app RCE lands as root inside the container, easing host breakout.
- **Fix:** Add a non-root USER and drop capabilities at runtime.

### [HIGH] Missing Content-Security-Policy header

- **Target:** `http://127.0.0.1:8765`
- **Check:** `security-headers` · **Priority:** 85 · **Source:** runtime+config
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-693 Protection Mechanism Failure
- **Compliance (supports evidence for):** CIS 4.1, CIS 16.1 · SOC 2 CC6.1, CC6.6
- **MITRE ATT&CK:** T1189 Drive-by Compromise
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** Response headers lack Content-Security-Policy
- **Why it matters:** Missing CSP allows XSS impact amplification.
- **Fix:** Add header: Content-Security-Policy (see README hardening snippets).

### [HIGH] Cross-account write accepted: user modifies another user's object (reversible probe)

- **Target:** `http://127.0.0.1:8765/api/orders/1002`
- **Check:** `authz-boundary` · **Priority:** 84 · **Source:** runtime
- **OWASP/CWE:** A01:2021 Broken Access Control · CWE-862 Missing Authorization (Authenticated IDOR)
- **Compliance (supports evidence for):** CIS 6.1, CIS 6.2 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1078 Valid Accounts
- **Threat intel:** Actively exploited weakness class: KEV-listed exemplars include CVE-2023-27350 (PaperCut MF/NG authentication bypass) (offline subset captured 2026-12-07).
- **Evidence:** matrix: alice PUT /api/orders/1002 with no-op values {'item': 'lamp', 'total': 87} -> 200 (expected 403/404); probe is reversible: it rewrites the object's current values, changing nothing
- **Why it matters:** Write-side authorization is missing: any authenticated account can modify other customers' objects (authenticated IDOR, write).
- **Fix:** Enforce ownership/tenant checks on writes as well as reads; return 403/404 for foreign objects.

### [HIGH] Horizontal authorization bypass: authenticated user reads another user's object

- **Target:** `http://127.0.0.1:8765/api/orders/1001`
- **Check:** `authz-boundary` · **Priority:** 84 · **Source:** runtime
- **OWASP/CWE:** A01:2021 Broken Access Control · CWE-862 Missing Authorization (Authenticated IDOR)
- **Compliance (supports evidence for):** CIS 6.1, CIS 6.2 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1078 Valid Accounts
- **Threat intel:** Actively exploited weakness class: KEV-listed exemplars include CVE-2023-27350 (PaperCut MF/NG authentication bypass) (offline subset captured 2026-12-07).
- **Evidence:** matrix: bob reads own object OK (control); bob GET /api/orders/1001 (alice's object) -> 200 containing alice marker alice@example.com
- **Why it matters:** Authentication without per-object ownership checks lets any account read every customer's data (authenticated IDOR).
- **Fix:** Enforce ownership/tenant checks on every object access; return 403/404 for foreign objects.

### [HIGH] Horizontal authorization bypass: authenticated user reads another user's object

- **Target:** `http://127.0.0.1:8765/api/orders/1002`
- **Check:** `authz-boundary` · **Priority:** 84 · **Source:** runtime
- **OWASP/CWE:** A01:2021 Broken Access Control · CWE-862 Missing Authorization (Authenticated IDOR)
- **Compliance (supports evidence for):** CIS 6.1, CIS 6.2 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1078 Valid Accounts
- **Threat intel:** Actively exploited weakness class: KEV-listed exemplars include CVE-2023-27350 (PaperCut MF/NG authentication bypass) (offline subset captured 2026-12-07).
- **Evidence:** matrix: alice reads own object OK (control); alice GET /api/orders/1002 (bob's object) -> 200 containing bob marker bob@example.com
- **Why it matters:** Authentication without per-object ownership checks lets any account read every customer's data (authenticated IDOR).
- **Fix:** Enforce ownership/tenant checks on every object access; return 403/404 for foreign objects.

### [HIGH] Logout does not invalidate the session (reuse accepted)

- **Target:** `http://127.0.0.1:8765/logout`
- **Check:** `auth-session` · **Priority:** 83 · **Source:** runtime
- **OWASP/CWE:** A07:2021 Identification and Authentication Failures · CWE-384 Session Fixation
- **Compliance (supports evidence for):** CIS 6.1, CIS 5.4 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1563.002 Remote Service Session Hijacking
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** GET /api/whoami with pre-logout cookie -> 200 after logout
- **Why it matters:** Sessions that survive logout stay valid for anyone holding the cookie — shared-device and stolen-cookie risk.
- **Fix:** Invalidate the session server-side at logout; reject reuse with 401.

### [HIGH] Session fixation: session id unchanged after login

- **Target:** `http://127.0.0.1:8765/login`
- **Check:** `auth-session` · **Priority:** 83 · **Source:** runtime
- **OWASP/CWE:** A07:2021 Identification and Authentication Failures · CWE-384 Session Fixation
- **Compliance (supports evidence for):** CIS 6.1, CIS 5.4 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1563.002 Remote Service Session Hijacking
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** pre-auth session id == post-auth session id (demo-session…)
- **Why it matters:** If the session id survives authentication, an attacker who plants a session id rides the victim's authenticated session.
- **Fix:** Rotate the session id on every privilege change (login, role elevation).

### [HIGH] CORS allows any origin with credentials

- **Target:** `http://127.0.0.1:8765`
- **Check:** `cors` · **Priority:** 82 · **Source:** runtime
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-942 Permissive Cross-domain Policy with Untrusted Domains
- **Compliance (supports evidence for):** CIS 16.1, CIS 6.1 · SOC 2 CC6.6
- **MITRE ATT&CK:** T1189 Drive-by Compromise
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** Access-Control-Allow-Origin: * + Allow-Credentials: true
- **Why it matters:** Any site can read authenticated responses cross-origin.
- **Fix:** Reflect only allow-listed origins; never combine * with credentials.

### [HIGH] CORS reflects null origin with credentials

- **Target:** `http://127.0.0.1:8765`
- **Check:** `cors` · **Priority:** 82 · **Source:** runtime
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-942 Permissive Cross-domain Policy with Untrusted Domains
- **Compliance (supports evidence for):** CIS 16.1, CIS 6.1 · SOC 2 CC6.6
- **MITRE ATT&CK:** T1189 Drive-by Compromise
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** Origin: null -> Access-Control-Allow-Origin: null + Allow-Credentials: true
- **Why it matters:** Any sandboxed iframe (which sends Origin: null) can read authenticated responses cross-origin.
- **Fix:** Never reflect the null origin; validate Origin against an explicit allow-list.

### [HIGH] Double payment accepted (no idempotency on pay transition)

- **Target:** `http://127.0.0.1:8765/api/orders/{id}/pay`
- **Check:** `state-machine` · **Priority:** 80 · **Source:** runtime
- **OWASP/CWE:** A04:2021 Insecure Design · CWE-841 Improper Enforcement of Behavioral Workflow
- **Compliance (supports evidence for):** CIS 16.10, CIS 16.1 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1565.001 Data Manipulation: Stored Data Manipulation
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** order 2000: pay -> 200 twice (expected second 409)
- **Why it matters:** Retries and double-submits double-charge customers; payment transitions must be idempotent.
- **Fix:** Make pay idempotent: transition guard (paid is terminal) plus Idempotency-Key support.

### [HIGH] Spurious state transition: shipped order can be cancelled

- **Target:** `http://127.0.0.1:8765/api/orders/{id}/cancel`
- **Check:** `state-machine` · **Priority:** 80 · **Source:** runtime
- **OWASP/CWE:** A04:2021 Insecure Design · CWE-841 Improper Enforcement of Behavioral Workflow
- **Compliance (supports evidence for):** CIS 16.10, CIS 16.1 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1565.001 Data Manipulation: Stored Data Manipulation
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** order 2000: ship -> 200, then cancel -> 200 (expected 409)
- **Why it matters:** Illegal lifecycle transitions enable refund-after-delivery and inventory/accounting corruption.
- **Fix:** Enforce an explicit transition table server-side; reject out-of-order transitions with 409.

### [HIGH] Unkeyed X-Forwarded-Host reflected in cacheable response (cache poisoning)

- **Target:** `http://127.0.0.1:8765/`
- **Check:** `cache-key` · **Priority:** 77 · **Source:** runtime
- **OWASP/CWE:** A04:2021 Insecure Design · CWE-444 Inconsistent Interpretation of HTTP Requests (Cache Poisoning)
- **Compliance (supports evidence for):** CIS 16.1, CIS 4.1 · SOC 2 CC6.6, CC6.1
- **MITRE ATT&CK:** T1189 Drive-by Compromise
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** X-Forwarded-Host: aegisops-poison.example reflected in body; Cache-Control: public, max-age=3600; Vary: (absent)
- **Why it matters:** Attacker-controlled host is baked into a shared-cacheable page; one poisoned response is served to all visitors (stored XSS / redirect / defacement at scale).
- **Fix:** Ignore X-Forwarded-Host unless from a trusted proxy; key the cache on it or send Vary: X-Forwarded-Host; never mark host-reflecting pages public.

### [HIGH] Incomplete-fix sibling: /admin/ bypasses /admin guard

- **Target:** `http://127.0.0.1:8765/admin/`
- **Check:** `sibling-sweep` · **Priority:** 74 · **Source:** runtime
- **OWASP/CWE:** A01:2021 Broken Access Control · CWE-862 Missing Authorization
- **Compliance (supports evidence for):** CIS 6.1, CIS 16.1 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1190 Exploit Public-Facing Application
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** GET /admin -> 403 (guard holds) but GET /admin/ -> 200 admin page
- **Why it matters:** The fix covered one spelling of the route; sibling spellings reach the same privileged surface.
- **Fix:** Canonicalize paths before authorization and guard the route family, not one literal string; retest siblings.

### [HIGH] Mass assignment: profile update accepts privileged role fields

- **Target:** `http://127.0.0.1:8765/api/profile/update`
- **Check:** `mass-assignment` · **Priority:** 73 · **Source:** runtime
- **OWASP/CWE:** A01:2021 Broken Access Control · CWE-915 Improperly Controlled Modification of Dynamically-Determined Object Attributes
- **Compliance (supports evidence for):** CIS 6.1, CIS 16.1 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1548 Abuse Elevation Control Mechanism
- **Threat intel:** Actively exploited weakness class: KEV-listed exemplars include CVE-2022-22965 (Spring Framework data binding (Spring4Shell)) (offline subset captured 2026-12-07).
- **Evidence:** POST {name, role:admin, is_admin:true} -> HTTP 200; read-back GET /api/profile/me confirms role=admin persisted: {"name": "aegisops-probe", "role": "admin", "is_admin": true}
- **Why it matters:** Binding request fields straight onto the user record lets any user self-promote to admin — privilege escalation without an exploit chain.
- **Fix:** Bind only an explicit allowlist of fields per endpoint (e.g. name); set role/is_admin exclusively through admin-only paths.

### [HIGH] Object injection: serialized gadget object reaches wakeup hook

- **Target:** `http://127.0.0.1:8765/api/import-profile`
- **Check:** `object-injection` · **Priority:** 72 · **Source:** runtime
- **OWASP/CWE:** A08:2021 Software and Data Integrity Failures · CWE-502 Deserialization of Untrusted Data
- **Compliance (supports evidence for):** CIS 16.1 · SOC 2 CC6.1, CC7.1
- **MITRE ATT&CK:** T1059 Command and Scripting Interpreter
- **Threat intel:** Actively exploited weakness class: KEV-listed exemplars include CVE-2021-44228 (Apache Log4j2 RCE (Log4Shell)) (offline subset captured 2026-12-07).
- **Evidence:** benign array import -> HTTP 200 (no canary); O:11:"AdminExport" payload -> HTTP 200 with AEGISOPS-OBJECT-INJECTION-CANARY
- **Why it matters:** Deserializing attacker-controlled objects triggers magic methods (__wakeup/__unserialize) in gadget classes — property-oriented programming to file write or code execution.
- **Fix:** Never deserialize untrusted serialized objects; accept JSON with a strict schema, and sign any serialized state that must round-trip.

### [HIGH] Password-reset host-header poisoning (reset link uses attacker host)

- **Target:** `http://127.0.0.1:8765/api/password-reset`
- **Check:** `reset-poisoning` · **Priority:** 72 · **Source:** runtime
- **OWASP/CWE:** A07:2021 Identification and Authentication Failures · CWE-640 Weak Password Recovery Mechanism
- **Compliance (supports evidence for):** CIS 6.1, CIS 16.1 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1556 Modify Authentication Process
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** X-Forwarded-Host: aegisops-poison.example -> reset link {"reset_link": "https://aegisops-poison.example/reset?token=demo-token"}
- **Why it matters:** Victims receive genuine reset emails whose links point at the attacker's host; one click leaks the reset token and the account.
- **Fix:** Build reset links from a configured canonical base URL; ignore Host/X-Forwarded-Host for link generation (or allow-list it at a trusted proxy).

### [HIGH] Path traversal: file endpoint escapes public root (secret read)

- **Target:** `http://127.0.0.1:8765/files?name=`
- **Check:** `path-traversal` · **Priority:** 72 · **Source:** runtime
- **OWASP/CWE:** A01:2021 Broken Access Control · CWE-22 Path Traversal
- **Compliance (supports evidence for):** CIS 6.1, CIS 16.1 · SOC 2 CC6.1, CC6.7
- **MITRE ATT&CK:** T1005 Data from Local System
- **Threat intel:** Actively exploited weakness class: KEV-listed exemplars include CVE-2019-19781 (Citrix ADC path traversal); CVE-2020-1938 (Apache Tomcat AJP (Ghostcat)) (offline subset captured 2026-12-07).
- **Evidence:** control public.txt -> HTTP 200; traversal canary returned via ../secret.txt; ..%2fsecret.txt; ....//secret.txt
- **Why it matters:** Uncanonicalized file paths read arbitrary files (config, credentials, source) outside the web root.
- **Fix:** Canonicalize the resolved path and require it to stay under the public root; serve an allowlist of basenames; reject .. and encoded separators.

### [HIGH] Server-side template injection (expression evaluated)

- **Target:** `http://127.0.0.1:8765/greet?name=`
- **Check:** `template-injection` · **Priority:** 72 · **Source:** runtime
- **OWASP/CWE:** A03:2021 Injection · CWE-1336 Improper Neutralization of Special Elements Used in a Template Engine
- **Compliance (supports evidence for):** CIS 16.1 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1059 Command and Scripting Interpreter
- **Threat intel:** Actively exploited weakness class: KEV-listed exemplars include CVE-2018-7600 (Drupal core RCE (Drupalgeddon2)) (offline subset captured 2026-12-07).
- **Evidence:** {{7*7}} rendered as 49 and {{8*8}} rendered as 64 (benign baseline has neither)
- **Why it matters:** Template evaluation of user input escalates to sandbox escape and remote code execution in most engines.
- **Fix:** Never render user input as a template; pass it as data with autoescaping on.

### [HIGH] Race condition: single-use coupon redeemed 8 times concurrently

- **Target:** `http://127.0.0.1:8765/api/coupons/redeem`
- **Check:** `race` · **Priority:** 71 · **Source:** runtime
- **OWASP/CWE:** A04:2021 Insecure Design · CWE-362 Concurrent Execution Using Shared Resource (Race Condition)
- **Compliance (supports evidence for):** CIS 16.10 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1565.001 Data Manipulation: Stored Data Manipulation
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** 8 concurrent redeems -> 8 x HTTP 200 (expected exactly 1)
- **Why it matters:** Check-then-act without atomicity lets one single-use coupon (or balance, or seat) be spent many times.
- **Fix:** Redeem atomically (conditional UPDATE ... WHERE used=0, or a lock/unique constraint); verify with a concurrent retest.

### [HIGH] OpenAPI schema publicly served (full API map disclosed)

- **Target:** `http://127.0.0.1:8765/openapi.json`
- **Check:** `openapi-exposure` · **Priority:** 68 · **Source:** runtime
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-200 Exposure of Sensitive Information (API Schema)
- **Compliance (supports evidence for):** CIS 6.1, CIS 3.3 · SOC 2 CC6.1, CC6.6
- **MITRE ATT&CK:** T1595.002 Active Scanning: Vulnerability Scanning
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** GET /openapi.json -> 200 OpenAPI doc, 3 paths incl. admin surface: /admin/users, /internal/metrics
- **Why it matters:** A public schema enumerates every endpoint, parameter, and admin route — blind probing becomes targeted exploitation.
- **Fix:** Require authentication for schema/docs endpoints in production, or publish a redacted public subset.

### [HIGH] GraphQL introspection enabled (full schema disclosed)

- **Target:** `http://127.0.0.1:8765/graphql`
- **Check:** `graphql-introspection` · **Priority:** 67 · **Source:** runtime
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-200 Exposure of Sensitive Information (Schema Disclosure)
- **Compliance (supports evidence for):** CIS 4.1, CIS 6.1 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1595.002 Active Scanning: Vulnerability Scanning
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** introspection query -> HTTP 200 schema types {"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}, {"name": "Order"}, {"name": "AdminMutation"}, {"name": "PasswordReset"}]}}}
- **Why it matters:** Introspection hands attackers the complete API map — every type, mutation and admin surface — turning blind probing into targeted exploitation.
- **Fix:** Disable introspection in production (or gate it behind admin auth); keep a persisted-query allowlist for public clients.

### [MEDIUM] Dockerfile base image unpinned: python:latest

- **Target:** `Dockerfile`
- **Check:** `config-dockerfile` · **Priority:** 55 · **Source:** config
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-16 Configuration
- **Compliance (supports evidence for):** CIS 4.1, CIS 2.2 · SOC 2 CC7.1, CC8.1
- **MITRE ATT&CK:** T1190 Exploit Public-Facing Application
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** FROM python:latest
- **Why it matters:** Unpinned base images make builds non-reproducible and silently absorb upstream changes (including compromised ones).
- **Fix:** Pin the base image to an exact version (ideally a digest).

### [MEDIUM] Missing Strict-Transport-Security header

- **Target:** `http://127.0.0.1:8765`
- **Check:** `security-headers` · **Priority:** 55 · **Source:** runtime+config
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-693 Protection Mechanism Failure
- **Compliance (supports evidence for):** CIS 4.1, CIS 16.1 · SOC 2 CC6.1, CC6.6
- **MITRE ATT&CK:** T1189 Drive-by Compromise
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** Response headers lack Strict-Transport-Security
- **Why it matters:** Missing HSTS allows protocol downgrade.
- **Fix:** Add header: Strict-Transport-Security (see README hardening snippets).

### [MEDIUM] Missing X-Frame-Options header

- **Target:** `http://127.0.0.1:8765`
- **Check:** `security-headers` · **Priority:** 55 · **Source:** runtime+config
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-693 Protection Mechanism Failure
- **Compliance (supports evidence for):** CIS 4.1, CIS 16.1 · SOC 2 CC6.1, CC6.6
- **MITRE ATT&CK:** T1189 Drive-by Compromise
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** Response headers lack X-Frame-Options
- **Why it matters:** Missing frame protection enables clickjacking.
- **Fix:** Add header: X-Frame-Options (see README hardening snippets).

### [MEDIUM] Authenticated session cookie missing flags: HttpOnly, SameSite

- **Target:** `http://127.0.0.1:8765/login`
- **Check:** `auth-session` · **Priority:** 53 · **Source:** runtime
- **OWASP/CWE:** A07:2021 Identification and Authentication Failures · CWE-384 Session Fixation
- **Compliance (supports evidence for):** CIS 6.1, CIS 5.4 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1563.002 Remote Service Session Hijacking
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** login Set-Cookie: __Host-session=demo-session; Path=/, user=alice; Path=/
- **Why it matters:** The post-auth session cookie is the crown jewel; missing flags turn XSS/CSRF/transport slips into session theft.
- **Fix:** Set Secure; HttpOnly; SameSite=Lax (or Strict) on the session cookie at login.

### [MEDIUM] CORS allows any origin (*)

- **Target:** `nginx.conf`
- **Check:** `cors` · **Priority:** 52 · **Source:** config
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-942 Permissive Cross-domain Policy with Untrusted Domains
- **Compliance (supports evidence for):** CIS 16.1, CIS 6.1 · SOC 2 CC6.6
- **MITRE ATT&CK:** T1189 Drive-by Compromise
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** nginx config: Access-Control-Allow-Origin: *
- **Why it matters:** Wildcard CORS in config ships to every environment the config reaches.
- **Fix:** Restrict Access-Control-Allow-Origin to trusted origins in config.

### [MEDIUM] Negative quantity accepted on order creation

- **Target:** `http://127.0.0.1:8765/api/orders`
- **Check:** `state-machine` · **Priority:** 50 · **Source:** runtime
- **OWASP/CWE:** A04:2021 Insecure Design · CWE-841 Improper Enforcement of Behavioral Workflow
- **Compliance (supports evidence for):** CIS 16.10, CIS 16.1 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1565.001 Data Manipulation: Stored Data Manipulation
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** POST /api/orders {qty: -5} -> success (expected 400)
- **Why it matters:** Negative quantities invert totals and can mint credit/refunds in downstream math.
- **Fix:** Validate qty > 0 server-side on every order-mutating path.

### [MEDIUM] Cacheable response sets cookies without Vary: Cookie

- **Target:** `http://127.0.0.1:8765/`
- **Check:** `cache-key` · **Priority:** 47 · **Source:** runtime
- **OWASP/CWE:** A04:2021 Insecure Design · CWE-444 Inconsistent Interpretation of HTTP Requests (Cache Poisoning)
- **Compliance (supports evidence for):** CIS 16.1, CIS 4.1 · SOC 2 CC6.6, CC6.1
- **MITRE ATT&CK:** T1189 Drive-by Compromise
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** Cache-Control: public, max-age=3600; Set-Cookie present; Vary: (absent)
- **Why it matters:** Shared caches may store a personalized response and replay it (with its session cookie) to other users.
- **Fix:** Send Cache-Control: private, no-store on cookie-setting responses, or Vary: Cookie where caching is required.

### [MEDIUM] Cookie '__Host-session' missing HttpOnly flag

- **Target:** `http://127.0.0.1:8765`
- **Check:** `cookies` · **Priority:** 45 · **Source:** runtime
- **OWASP/CWE:** A07:2021 Identification and Authentication Failures · CWE-614 Sensitive Cookie Without Secure Flag
- **Compliance (supports evidence for):** CIS 16.1, CIS 3.10 · SOC 2 CC6.1, CC6.7
- **MITRE ATT&CK:** T1539 Steal Web Session Cookie
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** __Host-session=demo-session; Path=/
- **Why it matters:** Script-readable session cookies turn any XSS into session theft.
- **Fix:** Set HttpOnly on session/auth cookies.

### [MEDIUM] Cookie '__Host-session' violates __Host- prefix rules

- **Target:** `http://127.0.0.1:8765`
- **Check:** `cookies` · **Priority:** 45 · **Source:** runtime
- **OWASP/CWE:** A07:2021 Identification and Authentication Failures · CWE-614 Sensitive Cookie Without Secure Flag
- **Compliance (supports evidence for):** CIS 16.1, CIS 3.10 · SOC 2 CC6.1, CC6.7
- **MITRE ATT&CK:** T1539 Steal Web Session Cookie
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** __Host-session=demo-session; Path=/
- **Why it matters:** __Host- cookies must be Secure, Path=/, and host-only; violations break the prefix's anti-spoofing guarantee (missing Secure).
- **Fix:** Set Secure; Path=/ and omit Domain on __Host- cookies (and serve them only over HTTPS).

### [MEDIUM] Redirect guard sibling: protocol-relative // URL bypasses prefix check

- **Target:** `http://127.0.0.1:8765/go?next=`
- **Check:** `sibling-sweep` · **Priority:** 44 · **Source:** runtime
- **OWASP/CWE:** A01:2021 Broken Access Control · CWE-862 Missing Authorization
- **Compliance (supports evidence for):** CIS 6.1, CIS 16.1 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1190 Exploit Public-Facing Application
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** GET /go?next=//example.com/... -> HTTP 302 Location: //example.com/aegisops-probe
- **Why it matters:** Prefix checks that block 'http' miss protocol-relative URLs, reopening the open redirect the guard was meant to close.
- **Fix:** Parse and allow-list redirect targets (relative paths only); reject // and backslash spellings.

### [MEDIUM] User input reflected unescaped (XSS candidate)

- **Target:** `http://127.0.0.1:8765/search`
- **Check:** `reflection` · **Priority:** 40 · **Source:** runtime
- **OWASP/CWE:** A03:2021 Injection · CWE-79 Cross-site Scripting (Reflected)
- **Compliance (supports evidence for):** CIS 16.1 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1059.007 Command and Scripting Interpreter: JavaScript
- **Threat intel:** Actively exploited weakness class: KEV-listed exemplars include CVE-2023-34362 (Progress MOVEit Transfer SQL injection) (offline subset captured 2026-12-07).
- **Evidence:** Canary aegisops7f3a<probe> reflected verbatim
- **Why it matters:** Unescaped reflection is the classic reflected-XSS sink.
- **Fix:** Context-encode all reflected input; add CSP as defense-in-depth.

### [MEDIUM] JavaScript source map publicly served (original source disclosed)

- **Target:** `http://127.0.0.1:8765/static/app.js.map`
- **Check:** `sourcemap-exposure` · **Priority:** 39 · **Source:** runtime
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-540 Inclusion of Sensitive Information in Source Code
- **Compliance (supports evidence for):** CIS 16.1, CIS 3.3 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1592.002 Gather Victim Host Information: Software
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** GET http://127.0.0.1:8765/static/app.js.map -> 200 with sourcesContent (162 bytes)
- **Why it matters:** Source maps reconstruct unminified source — comments, internal routes, and sometimes secrets — for anyone who asks.
- **Fix:** Do not deploy .map files to production, or gate them behind authentication; strip sourcesContent if maps must ship.

### [MEDIUM] Monitoring metrics exposed unauthenticated (/metrics)

- **Target:** `http://127.0.0.1:8765/metrics`
- **Check:** `monitoring` · **Priority:** 39 · **Source:** runtime
- **OWASP/CWE:** A09:2021 Security Logging and Monitoring Failures · CWE-778 Insufficient Logging
- **Compliance (supports evidence for):** CIS 8.2, CIS 8.5 · SOC 2 CC7.2, CC7.3
- **MITRE ATT&CK:** T1070 Indicator Removal
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** GET /metrics -> 200, 128 bytes of internal series
- **Why it matters:** Internal metrics leak traffic patterns, versions, and infrastructure detail that aid targeted attacks.
- **Fix:** Require authentication (or network policy) on /metrics and admin telemetry endpoints.

### [MEDIUM] No login rate limiting (6 failed attempts unthrottled)

- **Target:** `http://127.0.0.1:8765/login`
- **Check:** `auth-lockout` · **Priority:** 38 · **Source:** runtime
- **OWASP/CWE:** A07:2021 Identification and Authentication Failures · CWE-307 Improper Restriction of Excessive Authentication Attempts
- **Compliance (supports evidence for):** CIS 5.4 · SOC 2 CC6.1, CC7.2
- **MITRE ATT&CK:** T1110 Brute Force
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** 6 failed logins -> statuses [401, 401, 401, 401, 401, 401] (no 429/423)
- **Why it matters:** Unthrottled login endpoints allow credential stuffing and password spraying at line rate.
- **Fix:** Rate-limit per account + IP with progressive delays/lockout and alerting; add MFA for sensitive accounts.

### [MEDIUM] Open redirect to arbitrary external URL

- **Target:** `http://127.0.0.1:8765/redirect`
- **Check:** `open-redirect` · **Priority:** 38 · **Source:** runtime
- **OWASP/CWE:** A01:2021 Broken Access Control · CWE-601 URL Redirection to Untrusted Site
- **Compliance (supports evidence for):** CIS 16.1 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1204.001 User Execution: Malicious Link
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** HTTP 302 Location: https://example.com/aegisops-probe
- **Why it matters:** Open redirects power phishing and OAuth token theft chains.
- **Fix:** Allow-list redirect destinations (relative paths only).

### [MEDIUM] Login user enumeration: known and unknown users get different errors

- **Target:** `http://127.0.0.1:8765/login`
- **Check:** `user-enumeration` · **Priority:** 36 · **Source:** runtime
- **OWASP/CWE:** A07:2021 Identification and Authentication Failures · CWE-204 Observable Response Discrepancy (User Enumeration)
- **Compliance (supports evidence for):** CIS 6.1, CIS 5.4 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1087 Account Discovery
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** known user 'alice' wrong password -> HTTP 401 '{"error": "wrong password"}'; unknown user -> HTTP 401 '{"error": "user not found"}'
- **Why it matters:** Distinct login errors let attackers harvest valid usernames before password spraying, turning a blind attack into a targeted one.
- **Fix:** Return one generic 'invalid credentials' response (same status, body, and timing) for unknown users and wrong passwords alike.

### [MEDIUM] Verbose error page discloses stack trace / internals

- **Target:** `http://127.0.0.1:8765/boom`
- **Check:** `error-disclosure` · **Priority:** 36 · **Source:** runtime
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-209 Generation of Error Message Containing Sensitive Information
- **Compliance (supports evidence for):** CIS 16.1 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1592 Gather Victim Host Information
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** HTTP 500 body contains: traceback (most recent call last)
- **Why it matters:** Stack traces leak file paths, framework versions, and query structure that accelerate targeted exploitation.
- **Fix:** Return generic error pages in production; log details server-side with a correlation id.

### [MEDIUM] HTTP TRACE method enabled

- **Target:** `http://127.0.0.1:8765`
- **Check:** `http-methods` · **Priority:** 35 · **Source:** runtime
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-749 Exposed Dangerous Method or Function
- **Compliance (supports evidence for):** CIS 4.1 · SOC 2 CC6.6
- **MITRE ATT&CK:** T1190 Exploit Public-Facing Application
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** Allow: GET, POST, OPTIONS, TRACE, PUT, DELETE
- **Why it matters:** TRACE enables cross-site tracing (XST) header reflection.
- **Fix:** Disable TRACE at the server/proxy layer.

### [LOW] Missing Permissions-Policy header

- **Target:** `http://127.0.0.1:8765`
- **Check:** `security-headers` · **Priority:** 35 · **Source:** runtime+config
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-693 Protection Mechanism Failure
- **Compliance (supports evidence for):** CIS 4.1, CIS 16.1 · SOC 2 CC6.1, CC6.6
- **MITRE ATT&CK:** T1189 Drive-by Compromise
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** Response headers lack Permissions-Policy
- **Why it matters:** Missing permissions policy leaves powerful features unrestricted.
- **Fix:** Add header: Permissions-Policy (see README hardening snippets).

### [LOW] Missing Referrer-Policy header

- **Target:** `http://127.0.0.1:8765`
- **Check:** `security-headers` · **Priority:** 35 · **Source:** runtime+config
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-693 Protection Mechanism Failure
- **Compliance (supports evidence for):** CIS 4.1, CIS 16.1 · SOC 2 CC6.1, CC6.6
- **MITRE ATT&CK:** T1189 Drive-by Compromise
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** Response headers lack Referrer-Policy
- **Why it matters:** Missing referrer policy leaks URLs to third parties.
- **Fix:** Add header: Referrer-Policy (see README hardening snippets).

### [LOW] Missing X-Content-Type-Options header

- **Target:** `http://127.0.0.1:8765`
- **Check:** `security-headers` · **Priority:** 35 · **Source:** runtime+config
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-693 Protection Mechanism Failure
- **Compliance (supports evidence for):** CIS 4.1, CIS 16.1 · SOC 2 CC6.1, CC6.6
- **MITRE ATT&CK:** T1189 Drive-by Compromise
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** Response headers lack X-Content-Type-Options
- **Why it matters:** Missing nosniff enables MIME sniffing.
- **Fix:** Add header: X-Content-Type-Options (see README hardening snippets).

### [MEDIUM] Directory listing exposed: /files/

- **Target:** `http://127.0.0.1:8765/files/`
- **Check:** `directory-listing` · **Priority:** 30 · **Source:** runtime
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-548 Exposure of Information Through Directory Listing
- **Compliance (supports evidence for):** CIS 4.1, CIS 3.3 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1083 File and Directory Discovery
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** Autoindex page served (HTTP 200)
- **Why it matters:** Listings enumerate files attackers should never see.
- **Fix:** Disable autoindex; serve explicit routes only.

### [MEDIUM] Response sets cookies and is shared-cacheable

- **Target:** `http://127.0.0.1:8765`
- **Check:** `cache` · **Priority:** 30 · **Source:** runtime
- **OWASP/CWE:** A04:2021 Insecure Design · CWE-525 Use of Web Browser Cache Containing Sensitive Information
- **Compliance (supports evidence for):** CIS 3.10, CIS 16.1 · SOC 2 CC6.7
- **MITRE ATT&CK:** T1539 Steal Web Session Cookie
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** Cache-Control: public, max-age=3600 with session Set-Cookie present (no private/no-store)
- **Why it matters:** Shared caches may store and replay cookie-setting responses to other users.
- **Fix:** Send Cache-Control: private, no-store on cookie-setting responses.

### [LOW] Cookie '__Host-session' missing SameSite attribute

- **Target:** `http://127.0.0.1:8765`
- **Check:** `cookies` · **Priority:** 25 · **Source:** runtime
- **OWASP/CWE:** A07:2021 Identification and Authentication Failures · CWE-614 Sensitive Cookie Without Secure Flag
- **Compliance (supports evidence for):** CIS 16.1, CIS 3.10 · SOC 2 CC6.1, CC6.7
- **MITRE ATT&CK:** T1539 Steal Web Session Cookie
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** __Host-session=demo-session; Path=/
- **Why it matters:** Missing SameSite on a session cookie weakens CSRF defenses.
- **Fix:** Set SameSite=Lax (or Strict for auth cookies).

### [LOW] Responses carry no request-correlation id

- **Target:** `http://127.0.0.1:8765`
- **Check:** `monitoring` · **Priority:** 19 · **Source:** runtime
- **OWASP/CWE:** A09:2021 Security Logging and Monitoring Failures · CWE-778 Insufficient Logging
- **Compliance (supports evidence for):** CIS 8.2, CIS 8.5 · SOC 2 CC7.2, CC7.3
- **MITRE ATT&CK:** T1070 Indicator Removal
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** no X-Request-Id / X-Correlation-Id (or equivalent) response header
- **Why it matters:** Without correlation ids, request logs cannot be stitched across services — incident investigation and audit trails break (OWASP A09).
- **Fix:** Emit a per-request correlation id header and log it at every hop.

### [LOW] Potentially risky HTTP methods advertised: PUT, DELETE

- **Target:** `http://127.0.0.1:8765`
- **Check:** `http-methods` · **Priority:** 15 · **Source:** runtime
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-749 Exposed Dangerous Method or Function
- **Compliance (supports evidence for):** CIS 4.1 · SOC 2 CC6.6
- **MITRE ATT&CK:** T1190 Exploit Public-Facing Application
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** Allow: GET, POST, OPTIONS, TRACE, PUT, DELETE
- **Why it matters:** Write methods on read surfaces widen the attack surface.
- **Fix:** Restrict methods per route; default-deny unused verbs.

### [LOW] robots.txt advertises sensitive paths

- **Target:** `http://127.0.0.1:8765/robots.txt`
- **Check:** `robots-disclosure` · **Priority:** 13 · **Source:** runtime
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-200 Exposure of Sensitive Information (robots.txt)
- **Compliance (supports evidence for):** CIS 3.3 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1595.003 Active Scanning: Wordlist Scanning
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** sensitive Disallow entries: /admin/, /backup.sql, /internal/, /.env
- **Why it matters:** robots.txt is public; listing admin/backup/internal paths hands attackers a map of what you most want hidden.
- **Fix:** Remove sensitive paths from robots.txt; protect them with authentication, not obscurity.

### [LOW] No security.txt disclosure contact

- **Target:** `http://127.0.0.1:8765`
- **Check:** `security-txt` · **Priority:** 10 · **Source:** runtime
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-1059 Insufficient Technical Documentation
- **Compliance (supports evidence for):** CIS 17.1 · SOC 2 CC7.3
- **MITRE ATT&CK:** — (defensive process; no direct ATT&CK technique)
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** GET /.well-known/security.txt -> HTTP 404
- **Why it matters:** Researchers cannot reach you; findings go unreported or public.
- **Fix:** Publish /.well-known/security.txt with a monitored contact (RFC 9116).

### [LOW] X-Powered-By header discloses stack

- **Target:** `http://127.0.0.1:8765`
- **Check:** `info-leak` · **Priority:** 10 · **Source:** runtime
- **OWASP/CWE:** A05:2021 Security Misconfiguration · CWE-200 Exposure of Sensitive Information
- **Compliance (supports evidence for):** CIS 4.1 · SOC 2 CC6.1
- **MITRE ATT&CK:** T1592 Gather Victim Host Information
- **Threat intel:** No KEV match in the offline subset for this finding.
- **Evidence:** DemoStack/0.9
- **Why it matters:** Version disclosure speeds up attacker fingerprinting.
- **Fix:** Remove X-Powered-By at the server/framework layer.

## Attack paths (how findings combine into breaches)

Blast radius = impact weight × entry privilege × path-length factor.
Every step cites a finding proven by canary/read-back evidence.

1. **Blast radius 100** · entry: unauthenticated · impact: code-execution
   Dockerfile pipes remote script into a shell → CODE EXECUTION
   _Breach scenario: An unauthenticated attacker chains insecure image build → server takeover (remote code execution)._
2. **Blast radius 100** · entry: unauthenticated · impact: code-execution
   Object injection: serialized gadget object reaches wakeup hook → CODE EXECUTION
   _Breach scenario: An unauthenticated attacker chains object injection → server takeover (remote code execution)._
3. **Blast radius 100** · entry: unauthenticated · impact: code-execution
   Server-side template injection (expression evaluated) → CODE EXECUTION
   _Breach scenario: An unauthenticated attacker chains template injection → server takeover (remote code execution)._
4. **Blast radius 95** · entry: unauthenticated · impact: admin-access
   JWT alg=none accepted: unsigned token authenticates as admin → ADMIN ACCESS
   _Breach scenario: An unauthenticated attacker chains unsigned JWT accepted → full admin compromise._
5. **Blast radius 95** · entry: unauthenticated · impact: admin-access
   JWT kid path traversal: empty-key token authenticates as admin → ADMIN ACCESS
   _Breach scenario: An unauthenticated attacker chains JWT kid traversal to empty key → full admin compromise._
6. **Blast radius 95** · entry: unauthenticated · impact: admin-access
   Incomplete-fix sibling: /admin/ bypasses /admin guard → ADMIN ACCESS
   _Breach scenario: An unauthenticated attacker chains guard-bypass sibling route → full admin compromise._
7. **Blast radius 95** · entry: unauthenticated · impact: admin-access
   Mass assignment: profile update accepts privileged role fields → ADMIN ACCESS
   _Breach scenario: An unauthenticated attacker chains mass assignment to admin → full admin compromise._
8. **Blast radius 90** · entry: unauthenticated · impact: pii
   Unauthenticated IDOR: sequential order objects readable and writable → PII
   _Breach scenario: An unauthenticated attacker chains unauthenticated IDOR → customer-data theft._
9. **Blast radius 85** · entry: unauthenticated · impact: account-takeover
   Redirect guard sibling: protocol-relative // URL bypasses prefix check → ACCOUNT TAKEOVER
   _Breach scenario: An unauthenticated attacker chains guard-bypass sibling route → account takeover._
10. **Blast radius 85** · entry: unauthenticated · impact: account-takeover
   No login rate limiting (6 failed attempts unthrottled) → ACCOUNT TAKEOVER
   _Breach scenario: An unauthenticated attacker chains unthrottled login → account takeover._

## Risk in money — expected-loss ranges (ESTIMATE)

records_at_risk × $169/record (IBM Cost of a Data Breach Report 2024) × exploitation-likelihood band by entry privilege. Ranges only — never point claims.

| Impact | Blast | Records | Likelihood | Expected loss (USD/yr) |
|---|---:|---:|---:|---:|
| code-execution | 100 | 100–10,000 | 36%–60% | $6,084 – $1,014,000 |
| code-execution | 100 | 100–10,000 | 36%–60% | $6,084 – $1,014,000 |
| code-execution | 100 | 100–10,000 | 36%–60% | $6,084 – $1,014,000 |
| admin-access | 95 | 100–10,000 | 36%–60% | $6,084 – $1,014,000 |
| admin-access | 95 | 100–10,000 | 36%–60% | $6,084 – $1,014,000 |
| admin-access | 95 | 100–10,000 | 36%–60% | $6,084 – $1,014,000 |
| admin-access | 95 | 100–10,000 | 36%–60% | $6,084 – $1,014,000 |
| pii | 90 | 100–10,000 | 36%–60% | $6,084 – $1,014,000 |
| account-takeover | 85 | 100–10,000 | 36%–60% | $6,084 – $1,014,000 |
| account-takeover | 85 | 100–10,000 | 36%–60% | $6,084 – $1,014,000 |

**Estate planning range: $6,084 – $4,880,000/yr** (Estate range: worst-path floor to capped sum ceiling (paths overlap on records; ceiling capped at the IBM 2024 global average breach cost). ESTIMATE.)

## Compliance + threat-intel mapping

Each probe result *supports evidence for* the controls below; a scan
alone never certifies compliance. KEV grounding uses an offline
subset of the CISA Known Exploited Vulnerabilities Catalog (offline subset), captured 2026-12-07.

| Check | Findings | CIS Controls v8 | SOC 2 | MITRE ATT&CK | KEV |
|---|---:|---|---|---|---|
| auth-lockout | 1 | 5.4 | CC6.1, CC7.2 | T1110 Brute Force | — |
| auth-session | 3 | 6.1, 5.4 | CC6.1 | T1563.002 Remote Service Session Hijacking | — |
| authz-boundary | 3 | 6.1, 6.2 | CC6.1 | T1078 Valid Accounts | class: CVE-2023-27350 |
| cache | 1 | 3.10, 16.1 | CC6.7 | T1539 Steal Web Session Cookie | — |
| cache-key | 2 | 16.1, 4.1 | CC6.6, CC6.1 | T1189 Drive-by Compromise | — |
| config-dockerfile | 4 | 4.1, 2.2 | CC7.1, CC8.1 | T1190 Exploit Public-Facing Application | — |
| cookies | 3 | 16.1, 3.10 | CC6.1, CC6.7 | T1539 Steal Web Session Cookie | — |
| cors | 3 | 16.1, 6.1 | CC6.6 | T1189 Drive-by Compromise | — |
| dependencies | 5 | 7.1, 2.2 | CC7.1, CC8.1 | T1190 Exploit Public-Facing Application | class: CVE-2021-44228 |
| directory-listing | 1 | 4.1, 3.3 | CC6.1 | T1083 File and Directory Discovery | — |
| error-disclosure | 1 | 16.1 | CC6.1 | T1592 Gather Victim Host Information | — |
| exposed-files | 6 | 3.3, 4.1 | CC6.1, CC6.7 | T1552.001 Unsecured Credentials: Credentials In Files | — |
| graphql-introspection | 1 | 4.1, 6.1 | CC6.1 | T1595.002 Active Scanning: Vulnerability Scanning | — |
| http-methods | 2 | 4.1 | CC6.6 | T1190 Exploit Public-Facing Application | — |
| idor-bac | 1 | 6.1 | CC6.1 | T1190 Exploit Public-Facing Application | class: CVE-2023-27350 |
| info-leak | 1 | 4.1 | CC6.1 | T1592 Gather Victim Host Information | — |
| jwt-kid | 1 | 6.1, 16.1 | CC6.1 | T1606.001 Forge Web Credentials: Web Cookies | — |
| jwt-none | 1 | 6.1 | CC6.1 | T1606.001 Forge Web Credentials: Web Cookies | class: CVE-2023-20198 |
| mass-assignment | 1 | 6.1, 16.1 | CC6.1 | T1548 Abuse Elevation Control Mechanism | class: CVE-2022-22965 |
| monitoring | 2 | 8.2, 8.5 | CC7.2, CC7.3 | T1070 Indicator Removal | — |
| object-injection | 1 | 16.1 | CC6.1, CC7.1 | T1059 Command and Scripting Interpreter | class: CVE-2021-44228 |
| open-redirect | 1 | 16.1 | CC6.1 | T1204.001 User Execution: Malicious Link | — |
| openapi-exposure | 1 | 6.1, 3.3 | CC6.1, CC6.6 | T1595.002 Active Scanning: Vulnerability Scanning | — |
| path-traversal | 1 | 6.1, 16.1 | CC6.1, CC6.7 | T1005 Data from Local System | class: CVE-2019-19781, CVE-2020-1938 |
| race | 1 | 16.10 | CC6.1 | T1565.001 Data Manipulation: Stored Data Manipulation | — |
| reflection | 1 | 16.1 | CC6.1 | T1059.007 Command and Scripting Interpreter: JavaScript | class: CVE-2023-34362 |
| reset-poisoning | 1 | 6.1, 16.1 | CC6.1 | T1556 Modify Authentication Process | — |
| robots-disclosure | 1 | 3.3 | CC6.1 | T1595.003 Active Scanning: Wordlist Scanning | — |
| security-headers | 6 | 4.1, 16.1 | CC6.1, CC6.6 | T1189 Drive-by Compromise | — |
| security-txt | 1 | 17.1 | CC7.3 | — | — |
| sibling-sweep | 2 | 6.1, 16.1 | CC6.1 | T1190 Exploit Public-Facing Application | — |
| sourcemap-exposure | 1 | 16.1, 3.3 | CC6.1 | T1592.002 Gather Victim Host Information: Software | — |
| ssrf | 1 | 13.4, 16.1 | CC6.6, CC6.1 | T1552.005 Unsecured Credentials: Cloud Instance Metadata API | class: CVE-2021-26855 |
| state-machine | 3 | 16.10, 16.1 | CC6.1 | T1565.001 Data Manipulation: Stored Data Manipulation | — |
| template-injection | 1 | 16.1 | CC6.1 | T1059 Command and Scripting Interpreter | class: CVE-2018-7600 |
| user-enumeration | 1 | 6.1, 5.4 | CC6.1 | T1087 Account Discovery | — |

KEV grounding this run: 0 exact-CVE matches, 16 findings in actively exploited weakness classes.

## Remediation artifacts (50)

### github-issue: [AegisOps] Sensitive file publicly reachable: /.env

```
**Target:** http://127.0.0.1:8765/.env
**Severity:** critical
**Evidence:** HTTP 200, 87 bytes, content signature: KEY= assignment lines
**Why it matters:** Secrets/source exposure leads directly to compromise.
**Fix:** Block the path at the edge and rotate any exposed secrets.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Sensitive file publicly reachable: /.git/config

```
**Target:** http://127.0.0.1:8765/.git/config
**Severity:** critical
**Evidence:** HTTP 200, 36 bytes, content signature: git config [core]
**Why it matters:** Secrets/source exposure leads directly to compromise.
**Fix:** Block the path at the edge and rotate any exposed secrets.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Sensitive file publicly reachable: /actuator/env

```
**Target:** http://127.0.0.1:8765/actuator/env
**Severity:** critical
**Evidence:** HTTP 200, 83 bytes, content signature: actuator env
**Why it matters:** Secrets/source exposure leads directly to compromise.
**Fix:** Block the path at the edge and rotate any exposed secrets.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Sensitive file publicly reachable: /server-status

```
**Target:** http://127.0.0.1:8765/server-status
**Severity:** critical
**Evidence:** HTTP 200, 40 bytes, content signature: Apache status
**Why it matters:** Secrets/source exposure leads directly to compromise.
**Fix:** Block the path at the edge and rotate any exposed secrets.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Dockerfile copies secrets into the image

```
**Target:** Dockerfile
**Severity:** critical
**Evidence:** COPY .env /app/.env
**Why it matters:** Secrets baked into image layers are extractable by anyone who can pull the image.
**Fix:** Inject secrets at runtime (env/secret store); never COPY them into layers.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] JWT alg=none accepted: unsigned token authenticates as admin

```
**Target:** http://127.0.0.1:8765/api/profile
**Severity:** critical
**Evidence:** alg=none token (role=admin) -> HTTP 200 {"user": "aegisops-probe", "role": "admin", "secret": "demo-admin-data"}; role=user control -> HTTP 200 without admin markers
**Why it matters:** If the verifier trusts the token's own alg header, anyone mints an admin token with no key at all — full authentication bypass.
**Fix:** Pin the expected algorithm server-side (e.g. HS256/RS256), verify the signature in constant time, and reject alg=none and missing signatures.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] JWT kid path traversal: empty-key token authenticates as admin

```
**Target:** http://127.0.0.1:8765/api/profile2
**Severity:** critical
**Evidence:** control kid=key1 wrong-key -> HTTP 401; kid=../../dev/null signed with empty key -> HTTP 200 {"user": "aegisops-probe", "role": "admin", "secret": "demo-admin-data"}
**Why it matters:** When the verifier loads key material by the token's kid header, a traversal kid resolves to an attacker-known key (empty file), so anyone forges admin tokens.
**Fix:** Ignore kid for key selection or resolve it against a strict server-side allow-list of key ids; never use kid as a filesystem path.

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

### github-issue: [AegisOps] Server config does not block sensitive paths

```
**Target:** apache.conf
**Severity:** high
**Evidence:** apache config has no deny rule for: /.env, /.git/config, /.aws/credentials, /backup.sql
**Why it matters:** If these files ever land in the web root, nothing at the edge stops disclosure.
**Fix:** Add explicit deny rules for sensitive paths (defense in depth).

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Server config does not block sensitive paths

```
**Target:** nginx.conf
**Severity:** high
**Evidence:** nginx config has no deny rule for: /.env, /.git/config, /.aws/credentials, /backup.sql
**Why it matters:** If these files ever land in the web root, nothing at the edge stops disclosure.
**Fix:** Add explicit deny rules for sensitive paths (defense in depth).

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

### github-issue: [AegisOps] Dockerfile pipes remote script into a shell

```
**Target:** Dockerfile
**Severity:** high
**Evidence:** RUN curl -sL https://example.com/install.sh | sh
**Why it matters:** curl|sh executes unpinned remote code at build time — a supply-chain compromise vector.
**Fix:** Download, verify (checksum/signature), then execute pinned installers.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Dockerfile runs as root (no non-root USER)

```
**Target:** Dockerfile
**Severity:** high
**Evidence:** no USER instruction
**Why it matters:** A container escape or app RCE lands as root inside the container, easing host breakout.
**Fix:** Add a non-root USER and drop capabilities at runtime.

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

### github-issue: [AegisOps] Cross-account write accepted: user modifies another user's object (reversible probe)

```
**Target:** http://127.0.0.1:8765/api/orders/1002
**Severity:** high
**Evidence:** matrix: alice PUT /api/orders/1002 with no-op values {'item': 'lamp', 'total': 87} -> 200 (expected 403/404); probe is reversible: it rewrites the object's current values, changing nothing
**Why it matters:** Write-side authorization is missing: any authenticated account can modify other customers' objects (authenticated IDOR, write).
**Fix:** Enforce ownership/tenant checks on writes as well as reads; return 403/404 for foreign objects.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Horizontal authorization bypass: authenticated user reads another user's object

```
**Target:** http://127.0.0.1:8765/api/orders/1001
**Severity:** high
**Evidence:** matrix: bob reads own object OK (control); bob GET /api/orders/1001 (alice's object) -> 200 containing alice marker alice@example.com
**Why it matters:** Authentication without per-object ownership checks lets any account read every customer's data (authenticated IDOR).
**Fix:** Enforce ownership/tenant checks on every object access; return 403/404 for foreign objects.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Horizontal authorization bypass: authenticated user reads another user's object

```
**Target:** http://127.0.0.1:8765/api/orders/1002
**Severity:** high
**Evidence:** matrix: alice reads own object OK (control); alice GET /api/orders/1002 (bob's object) -> 200 containing bob marker bob@example.com
**Why it matters:** Authentication without per-object ownership checks lets any account read every customer's data (authenticated IDOR).
**Fix:** Enforce ownership/tenant checks on every object access; return 403/404 for foreign objects.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Logout does not invalidate the session (reuse accepted)

```
**Target:** http://127.0.0.1:8765/logout
**Severity:** high
**Evidence:** GET /api/whoami with pre-logout cookie -> 200 after logout
**Why it matters:** Sessions that survive logout stay valid for anyone holding the cookie — shared-device and stolen-cookie risk.
**Fix:** Invalidate the session server-side at logout; reject reuse with 401.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Session fixation: session id unchanged after login

```
**Target:** http://127.0.0.1:8765/login
**Severity:** high
**Evidence:** pre-auth session id == post-auth session id (demo-session…)
**Why it matters:** If the session id survives authentication, an attacker who plants a session id rides the victim's authenticated session.
**Fix:** Rotate the session id on every privilege change (login, role elevation).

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

### github-issue: [AegisOps] CORS reflects null origin with credentials

```
**Target:** http://127.0.0.1:8765
**Severity:** high
**Evidence:** Origin: null -> Access-Control-Allow-Origin: null + Allow-Credentials: true
**Why it matters:** Any sandboxed iframe (which sends Origin: null) can read authenticated responses cross-origin.
**Fix:** Never reflect the null origin; validate Origin against an explicit allow-list.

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

### github-issue: [AegisOps] Spurious state transition: shipped order can be cancelled

```
**Target:** http://127.0.0.1:8765/api/orders/{id}/cancel
**Severity:** high
**Evidence:** order 2000: ship -> 200, then cancel -> 200 (expected 409)
**Why it matters:** Illegal lifecycle transitions enable refund-after-delivery and inventory/accounting corruption.
**Fix:** Enforce an explicit transition table server-side; reject out-of-order transitions with 409.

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
**Evidence:** POST {name, role:admin, is_admin:true} -> HTTP 200; read-back GET /api/profile/me confirms role=admin persisted: {"name": "aegisops-probe", "role": "admin", "is_admin": true}
**Why it matters:** Binding request fields straight onto the user record lets any user self-promote to admin — privilege escalation without an exploit chain.
**Fix:** Bind only an explicit allowlist of fields per endpoint (e.g. name); set role/is_admin exclusively through admin-only paths.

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

### github-issue: [AegisOps] Path traversal: file endpoint escapes public root (secret read)

```
**Target:** http://127.0.0.1:8765/files?name=
**Severity:** high
**Evidence:** control public.txt -> HTTP 200; traversal canary returned via ../secret.txt; ..%2fsecret.txt; ....//secret.txt
**Why it matters:** Uncanonicalized file paths read arbitrary files (config, credentials, source) outside the web root.
**Fix:** Canonicalize the resolved path and require it to stay under the public root; serve an allowlist of basenames; reject .. and encoded separators.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Server-side template injection (expression evaluated)

```
**Target:** http://127.0.0.1:8765/greet?name=
**Severity:** high
**Evidence:** {{7*7}} rendered as 49 and {{8*8}} rendered as 64 (benign baseline has neither)
**Why it matters:** Template evaluation of user input escalates to sandbox escape and remote code execution in most engines.
**Fix:** Never render user input as a template; pass it as data with autoescaping on.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] Race condition: single-use coupon redeemed 8 times concurrently

```
**Target:** http://127.0.0.1:8765/api/coupons/redeem
**Severity:** high
**Evidence:** 8 concurrent redeems -> 8 x HTTP 200 (expected exactly 1)
**Why it matters:** Check-then-act without atomicity lets one single-use coupon (or balance, or seat) be spent many times.
**Fix:** Redeem atomically (conditional UPDATE ... WHERE used=0, or a lock/unique constraint); verify with a concurrent retest.

_Filed autonomously by AegisOps; re-run to verify closure._
```

### github-issue: [AegisOps] OpenAPI schema publicly served (full API map disclosed)

```
**Target:** http://127.0.0.1:8765/openapi.json
**Severity:** high
**Evidence:** GET /openapi.json -> 200 OpenAPI doc, 3 paths incl. admin surface: /admin/users, /internal/metrics
**Why it matters:** A public schema enumerates every endpoint, parameter, and admin route — blind probing becomes targeted exploitation.
**Fix:** Require authentication for schema/docs endpoints in production, or publish a redacted public subset.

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

### header-snippet: Missing Permissions-Policy header

```
Add header: Permissions-Policy (see README hardening snippets).
```

### header-snippet: Missing Referrer-Policy header

```
Add header: Referrer-Policy (see README hardening snippets).
```

### header-snippet: Missing X-Content-Type-Options header

```
Add header: X-Content-Type-Options (see README hardening snippets).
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
location = /.aws/credentials { return 404; }
location = /.env { return 404; }
location = /.git/config { return 404; }
location = /actuator/env { return 404; }
location = /backup.sql { return 404; }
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
<LocationMatch "^/.aws/credentials$">
  Require all denied
</LocationMatch>
<LocationMatch "^/.env$">
  Require all denied
</LocationMatch>
<LocationMatch "^/.git/config$">
  Require all denied
</LocationMatch>
<LocationMatch "^/actuator/env$">
  Require all denied
</LocationMatch>
<LocationMatch "^/backup.sql$">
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
+    location = /.aws/credentials { return 404; }
+    location = /.env { return 404; }
+    location = /.git/config { return 404; }
+    location = /actuator/env { return 404; }
+    location = /backup.sql { return 404; }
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

- Resolved: 60
- Still open: 5
- Newly introduced: 0

### Fix-survival self-test: fixes survived 74/74 sibling mutations

- cache-key: 3/3 mutations resisted
- exposed-files: 8/8 mutations resisted
- graphql-introspection: 3/3 mutations resisted
- idor-bac: 5/5 mutations resisted
- jwt-kid: 5/5 mutations resisted
- jwt-none: 5/5 mutations resisted
- mass-assignment: 5/5 mutations resisted
- object-injection: 4/4 mutations resisted
- open-redirect: 5/5 mutations resisted
- path-traversal: 6/6 mutations resisted
- race: 2/2 mutations resisted
- reflection: 4/4 mutations resisted
- reset-poisoning: 3/3 mutations resisted
- ssrf: 5/5 mutations resisted
- state-machine: 4/4 mutations resisted
- template-injection: 4/4 mutations resisted
- user-enumeration: 3/3 mutations resisted

_Generated autonomously by AegisOps. Re-run after fixes to verify closure._

# AegisOps v14 notes (Dec 8, 2026)

Security-hardening release answering an external review. Every reviewer
claim was verified in the v13 code before fixing; all were true
(file:line evidence in the PR reports). Three workstreams (PR-1/2/3)
plus coordinator integration wiring.

## PR-1 — Centralized authorization & scope engine

`aegisops/authz.py`: `AuthorizationContext` (tenant, authorized domains,
subdomain policy, ports, scan mode, expiry, revocation, rate limit,
ownership proof) + `check_scope()`. One gate in the agent
(`_enforce_authorization`, called from `perceive()` — the funnel for
run/verify/retest/replay):

- Default mode is now passive/safe everywhere. Unknown modes refused.
- Active probing requires a valid, unexpired, unrevoked context whose
  scope covers the target AND satisfied ownership (context-recorded
  proof or live `safety.verify_ownership`; the v13 empty-token fix is
  untouched). Loopback no longer bypasses the context requirement.
- Scheduler: was active by default (`passive=schedule.get("passive",
  False)`); now defaults passive, deep schedules without a valid
  context record a `refused` run. `add_schedule` + `/api/schedules`
  defaults flipped to passive.
- Retest: was full-active with no ownership; now retesting a deep run
  requires a still-valid context (explicit refusal, never a silent
  passive downgrade that would falsely close active findings).
- `/api/run`: default safe, unknown mode → 400, deep without valid
  context → 403. Caller-supplied authorization dicts may declare scope
  but their ownership flag is never trusted.
- MCP `scan_target`/`retest`: same gate; active scan without
  authorization returns an error with zero traffic.
- CLI: `--mode safe|deep`, `--authz-file`; refusals exit 3.

47 new tests (`tests/test_v14_authz.py`), incl. zero-traffic-before-
refusal assertions on every entry path.

## PR-2 — Tenant isolation, SSRF policy, dashboard XSS

Tenant isolation (`server.py`): `agency_rollup()` previously iterated
ALL tenants for any valid key (cross-tenant name/score/findings leak).
Now: agency membership model with in-place migration (legacy keys
become own-tenant owners with `agency_id=None` — no rollup until
explicitly assigned to an agency), agency-admin-only rollup scoped to
the caller's agency, roles (owner/admin/analyst/developer/auditor) +
scopes (read/scan/admin) enforced per endpoint, constant-time key
authentication. Cross-tenant ID-guessing returns 404 (tested across
runs/findings/fix/retest/schedules/alerts).

SSRF/network policy (`aegisops/netpolicy.py`, wired into every
outbound request in `tools.py`): strict URL canonicalization (the
canonical URL is what gets requested — no parser differential),
inet_aton-obfuscated IPs decoded and judged as denoted, IPv4+IPv6
destination classes blocked by default (metadata incl.
169.254.169.254/fd00:ec2::254, private, loopback, link-local,
CGNAT, multicast, reserved, non-global; metadata/multicast/reserved
never liftable), resolve-once-validate-all-answers + pinned-IP
connect with Host/SNI preserved (no DNS-rebinding TOCTOU on direct
connections), per-hop redirect revalidation. Lab access is an
explicit flag (`AEGISOPS_ALLOW_LOOPBACK_LAB` /
`AEGISOPS_ALLOW_PRIVATE_LAB`), never a default. Honest residual: when
an env HTTP proxy applies, the proxy resolves finally; we validate
immediately before handoff but cannot pin the proxy's answer.

Dashboard XSS: all `innerHTML` sinks replaced with
textContent/DOM construction; severity class allowlisted. Evidence is
static sink census + payload round-trip (stdlib tests have no JS
engine) — stated plainly.

58 new tests (`test_v14_netpolicy.py`, `test_v14_tenant_isolation.py`,
`test_v14_dashboard_xss.py`).

## PR-3 — Crypto, GitHub Action, CI, reliability, lifecycle

Crypto (`safety.py`): custom HMAC-XOR replaced with AES-256-GCM
(`cryptography`), HKDF-SHA256 key separation (encryption ≠ audit),
versioned envelope, `rotate_credentials()`, v1 blobs decrypt +
migrate-on-read, vendored ChaCha20-Poly1305 fallback (RFC 8439 vector)
for zero-dep runs. Audit log gains HMAC-signed checkpoints: chain
rewrite/recompute, truncation, and forged signatures all detected
(rewrite+recompute passes chain-only verify, fails checkpoint verify
— the reviewer's exact attack, now a regression test).

GitHub Action: inputs moved to `env:` only, validated `run-scan.sh`
(scheme/mode allowlists, regex-checked numerics, bash arrays, quoted
expansions), all third-party actions SHA-pinned. Hostile-input tests
(`$(touch …)`, `;`, backticks, newlines) assert no execution.

Reliability: scheduler logs structured errors + per-schedule
isolation + error counter on `/healthz`; `Idempotency-Key` replay on
`/api/run`; per-tenant concurrency cap (default 2, excess → 429);
scan cancellation honored between probes.

Confidence & lifecycle (`aegisops/lifecycle.py`): deterministic
per-finding confidence (differential +3, reproduced +2, ≥2 signals
+2, evidence bundle +1, FP-pattern −3/cap Low — no LLM), verification
states (Confirmed/Unconfirmed/Inconclusive/AcceptedRisk/Resolved/
Reopened), stable fingerprints (detector + normalized target +
normalized anchor, volatile parts stripped), Resolved→Reopened
regression detection.

Evidence redaction (`evidence.py`): Authorization/Cookie/Set-Cookie/
X-Api-Key, Bearer/Basic, JWT/AWS shapes, URL userinfo, secret
assignments → `<redacted:sha256:…>` before hashing/storage/export;
planted-secret tests.

Docs/CI: SECURITY.md, CHANGELOG.md, docs/THREAT-MODEL.md, ADR-001/2/3,
workflows (ci/codeql/secret-scan/sbom, SHA-pinned, YAML-validated).
**Workflow files are written locally but NOT pushed** — pushing needs
a workflow-scope token (ashly's approval card). CI claims stay out of
the README until the workflows exist in the repo.

68 new tests (67 passed + 1 skip: pyyaml absent in the test venv;
workflow YAML validated separately).

## Coordinator integration

- Agent runs install the transport policy derived from the run's
  AuthorizationContext (domains/ports/lab flags bind all probe
  traffic incl. redirects); operator lab flags are never silently
  dropped; passive runs keep the ambient policy.
- `AuthorizationContext` carries `allow_loopback_lab` /
  `allow_private_lab`; contexts built for loopback targets authorize
  loopback at the network layer (metadata stays blocked).
- Ownership-verification fetches (well-known + DoH) and tenant
  webhooks now go through the policy transport (pinned, redirect-
  revalidated; webhooks: public-only default, redirects not followed).
- Honeytoken canary fetch uses a destination-class policy (operator
  infrastructure, not a scan target) so target-scoped policies don't
  block it.
- Transport sends `Connection: close` (one connection per request) —
  eliminates CLOSE-WAIT stalls against HTTP/1.1 servers.

## Test suite

Full monolithic run after integration: **1342 passed, 1 skipped**
(29m23s, `pytest tests -q`). The 1 skip is the workflow-YAML test
(pyyaml absent in the test venv; YAML validated separately). The
first integration run surfaced 9 failures — all one root cause (the
agent's context-derived policy override clobbering the ambient lab
policy on passive runs, plus the canary fetch blocked by target
scoping); fixed at the integration layer without weakening any gate,
then the full suite re-ran green. New v14 tests: 47 (authz) + 58
(netpolicy/tenant/XSS) + 68 (crypto/action/reliability/lifecycle).

## Honest scorecard (reviewer categories, before → after)

- Authorization & scope: 3/10 → **8/10**. One gate on every path,
  context expiry/revocation, ownership required for active. Not 10:
  `max_duration_s`/`allowed_probe_categories` are carried but not yet
  enforced; demo scripts construct default (now passive) agents.
- Multi-tenant isolation: 2/10 → **8/10**. Agency scoping, roles,
  scopes, migration, ID-guessing 404s. Not 10: no key-revocation
  endpoint yet (add-only), JSON store (Postgres is roadmap).
- SSRF/network policy: 2/10 → **8.5/10**. Canonicalization, obfuscated
  IPs, pinned-IP rebinding defense, redirect revalidation, wired
  into probes + ownership + webhooks + canary. Not 10: env-proxy
  TOCTOU residual (documented); webhook/canary use destination-class
  policy by design.
- Cryptography: 3/10 → **8/10**. AES-256-GCM + HKDF separation +
  rotation + signed audit checkpoints. Not 10: keys are file-stored
  (no KMS/HSM — roadmap); vendored fallback exists for zero-dep runs.
- GitHub Action: 3/10 → **8.5/10**. Env-only inputs, validation,
  SHA pins, hostile-input tests. Not 10: action not yet exercised on
  a live GitHub runner (workflows unpushed pending token scope).
- CI/CD: 2/10 → **6/10**. Workflows written + pinned + validated,
  ruff/mypy green locally. Capped until ashly's workflow-scope token
  lets them land in the repo and run.
- Reliability: 4/10 → **7.5/10**. Structured scheduler logging,
  idempotency, concurrency cap, cancellation. Not 10: JSON store,
  no queue/worker split (roadmap).
- Confidence & lifecycle: 3/10 → **7.5/10**. Deterministic rubric,
  states, fingerprints, regression reopening. Not 10: rubric weights
  are documented judgment, not calibrated against labeled FP data.
- Evidence handling: 4/10 → **8/10**. Redaction before storage with
  planted-secret tests; dashboard XSS closed. Not 10: redaction is
  pattern-based (novel secret shapes can slip); no JS-engine browser
  test for the dashboard.
- Docs: 4/10 → **8/10**. SECURITY/CHANGELOG/threat model/ADRs.
  prloop remains a PR *package* (no GitHub App) — roadmap, stated.

Overall: the reviewer's "not yet a product" verdict on the security
core is answered for a self-hosted/early-SaaS posture. Postgres,
queue, GitHub App, KMS, and dashboard redesign remain roadmap
(SAAS-ROADMAP.md) — v14 does not claim them.

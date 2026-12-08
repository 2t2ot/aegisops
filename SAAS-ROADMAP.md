# AegisOps SaaS roadmap — from local proof to hosted product

AegisOps ships today as a zero-dependency local agent + tenant-scoped
server core (`aegisops/server.py`): workspaces per tenant, hashed API
keys, per-tenant posture history, scheduled runs, regression alerts,
agency rollups, and white-label branding are implemented and proven
locally (`saas-demo-receipt.json`). This document maps that core onto a
hosted launch. Honest and concrete: no hype numbers.

## Target customer

SMBs and agencies **without dedicated security staff**: a 20–200 person
company running a customer-facing web app, or a web agency managing
10–50 client sites. Their pain: scanners either cost enterprise money
or dump unprioritized findings nobody verifies. AegisOps' wedge is the
closed loop — probe → prioritize → fix artifact → PR → automatic
retest → proof — plus published benchmark numbers (BENCHMARK.md) that
answer the trust problem of automated scanning.

## Architecture (hosted)

```
Dashboard (static) ── API (tenant-scoped REST, API keys / OAuth)
                          │
                    Postgres (tenants, runs, findings, schedules, alerts)
                          │
                    Queue (scan jobs) ── Workers (AegisOps agent, per-tenant
                          │                rate limits + scope enforcement)
                    Object storage (evidence bundles, SARIF, reports)
```

- **Workers** run the same `AegisAgent` as the local build; the server
  core's `TenantStore` interface is the seam (JSON files today,
  Postgres rows at launch).
- **Queue** replaces the demo scheduler thread; schedules, deploy
  webhooks, and manual scans enqueue jobs with per-target rate limits.
- **Object storage** holds evidence bundles + reports (hash-chained
  manifests make tampering detectable).
- **Audit log** (already implemented, hash-chained) becomes the
  compliance trail for every probe run against customer estates.

## Auth

- Launch: magic-link email login + API keys (already implemented:
  sha256-hashed at rest, constant-time compare).
- Then: OAuth (Google/GitHub) and SSO for agency tiers.
- Deep-mode scans require domain-ownership verification (DNS TXT or
  `/.well-known/aegisops-verification.txt`) — already implemented;
  Safe Mode (passive) needs no verification.

## Billing (merchant-of-record)

Stripe direct is unavailable from Egypt, so billing runs through a
merchant-of-record — **Paddle** or **Lemon Squeezy** — which handles
global tax/VAT and payouts. Webhooks provision/upgrade/downgrade
tenant plans.

## Pricing sketch + unit economics

| Tier | Price | Sites | Scan cadence | Included |
|---|---|---:|---|---|
| Starter | $29/mo | 1 | Weekly drift | SARIF + patch exports, PR loop |
| Growth | $79/mo | 5 | Daily drift | Attack-path graph, evidence bundles, alerts |
| Agency | $199/mo | 25 | Hourly drift | Estate rollups, white-label, compliance reports |

Unit economics (estimates, labeled as such): a full deep scan of a
typical SMB site takes ~1–2 minutes of worker CPU. At Growth cadence
(5 sites × 30 scans = 150 scans/mo ≈ 4 worker-hours), compute cost is
roughly $1–3/mo on small cloud instances; object storage for evidence
is cents. Gross margin at $79 is therefore dominated by support and
acquisition, not infra — the model works if churn stays low, which is
why regression alerts + verified fixes (visible value every week) are
the retention engine.

## Infra cost model (launch scale)

- 1 API instance + 2 workers + managed Postgres + object storage:
  roughly $60–120/mo at small scale (provider-dependent estimate).
- Break-even ≈ 2 Growth customers or ~4 Starter customers.
- Scaling is linear in scan volume; per-tenant rate limits cap abuse.

## Compliance & trust

- **Scan authorization/consent flow:** Safe Mode by default; Deep Mode
  gated by ownership verification; scope allowlists enforced before
  any probe; kill switch per run; hash-chained audit log of every
  run/probe/alert. This is the product's trust core, already built.
- **Data retention:** findings + evidence retained per tenant policy
  (default 12 months); tenant data deletable on request; evidence
  bundles are customer property, exportable anytime.
- **No data resale, no cross-tenant learning on customer findings.**
- Compliance reports (OWASP/CIS/SOC 2/ISO 27001 mapping) ship today;
  AegisOps' own SOC 2 is a post-launch milestone, not claimed now.

## 90-day launch plan

- **Days 1–30:** Postgres-backed store, queue + workers, magic-link
  auth, Paddle billing, hosted dashboard (existing UI), status page.
  Private beta: 5 design-partner SMBs/agencies, weekly feedback.
- **Days 31–60:** GitHub App (PR loop on real repos), deploy-webhook
  retests in production, Slack/email alert polish, public score pages
  + badges, benchmark refresh with beta estates (anonymized).
- **Days 61–90:** Public launch: pricing page, docs, MCP server
  listing for agent ecosystems, agency white-label GA, first
  compliance-report templates for customer security questionnaires.

## Post-competition phases (roadmap, not built)

- **Purple-team multi-agent loop:** attacker agent proposes chains,
  defender agent verifies mitigations; human approves scope.
- **Self-improving detector lab:** candidate detectors generated from
  missed-benchmark cases, promoted only after ground-truth + FP gates
  pass with human approval.
- **Board-ready PDF:** executive risk report (the stdlib compliance
  PDF exists today; board polish — charts, trend narratives — is
  post-launch).
- **CVE-window watch:** retest triggers when a dependency CVE drops
  for a tenant's stack.

## v14 status (Phase 1 security items — done in code, local)

Phase 1 of the hosted plan was "make the core safe to host". v14
completed these in the local codebase (tests in `tests/test_v14_*.py`;
see `CHANGELOG.md` and `docs/THREAT-MODEL.md`):

- ✅ Centralized authorization engine: one `AuthorizationContext` gate
  for CLI/API/scheduler/retest/webhooks/MCP; deep mode requires
  in-scope context + verified ownership (ADR-001).
- ✅ SSRF destination policy: canonicalization, destination
  classification, DNS-rebinding defense (resolve-once + IP pinning),
  per-redirect revalidation.
- ✅ Cryptography upgrade: AES-256-GCM credential storage with HKDF
  key separation (+ RFC 8439-verified ChaCha20-Poly1305 fallback),
  legacy migration, key rotation; HMAC-signed audit checkpoints
  (ADR-002).
- ✅ GitHub Action shell-injection fix (env-passed inputs, validated
  runner script, SHA-pinned actions).
- ✅ Server reliability: structured scheduler logging + `/healthz`
  error accounting, `/api/run` idempotency keys, per-tenant
  concurrency cap (429), run cancellation.
- ✅ Finding confidence (deterministic rubric) + lifecycle
  (fingerprints, first/last seen, Resolved→Reopened regressions).
- ✅ Evidence-bundle secret redaction before storage/export.
- ✅ Docs + CI definitions (SECURITY.md, threat model, ADRs, CodeQL /
  gitleaks / SBOM / ruff+mypy+pytest+pip-audit workflows). Workflow
  files still need a push with a workflow-scope token before CI is
  live — not claimed as running until then.

Still roadmap (not built, unchanged from the plan below): Postgres
store, queue + workers, magic-link/OAuth auth, Paddle billing,
hosted dashboard redesign, status page, and the **GitHub App**
(`prloop.py` still produces a PR *package* — patch + PR body +
retest plan — not a real GitHub PR; that remains Days 31–60 work).

## What is proven today (receipts in repo)

Tenant isolation + hashed keys + history + schedules + regression
alerts + deploy retest (`saas-demo-receipt.json`); safety gates
(`safety-receipt.json`); PR loop (`pr-loop-receipt.json`); benchmark
precision/recall (`BENCHMARK.md`); 100% evidence completeness on the
recorded run (`aegisops-report-v10.json`).

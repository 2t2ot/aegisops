# ADR-003: Tenant isolation model

Status: Accepted (v10 core, hardened in v14)

## Context

The SaaS core (`aegisops/server.py`) hosts multiple workspaces in one
process. Tenant A's findings, schedules, alerts, branding, and stored
authorization must never be readable or writable by tenant B, and a
tenant must never be able to aim the scanner outside its own
authorized scope or starve other tenants of run capacity. The store
is JSON files today (demo-scale, zero-dependency); the hosted launch
moves to Postgres (see `SAAS-ROADMAP.md`), so isolation must be a
property of the *access patterns*, not of the storage engine.

## Decision

- **Authentication**: per-tenant API keys (`ak_…`), generated once,
  stored only as sha256 hashes, compared in constant time
  (`hmac.compare_digest`). `X-Api-Key` on every `/api/*` route except
  tenant creation and the unauthenticated, tenant-data-free
  `/healthz`.
- **Scoping by construction**: every store operation takes
  `tenant_id` from the authenticated key — never from request bodies.
  Runs, alerts, schedules, history, and (v14) finding-lifecycle
  records live under `runs/<tenant_id>/…`; run lookup confines the
  resolved path to the tenant's run directory (traversal guard).
- **No existence oracle**: cross-tenant reads return 404 ("run not
  found in this workspace"), indistinguishable from nonexistence.
- **Authorization is per-tenant**: stored `AuthorizationContext`s live
  on the tenant record and are written only after successful
  ownership verification; deep runs resolve context per
  (tenant, target) through ADR-001's gate. One tenant's verified
  domain grants nothing to another.
- **Network policy is per-tenant-aware**: netpolicy allowlists
  (authorized domains/ports) can be scoped per tenant, and the
  destination check must pass in addition to the allowlist — an
  allowlisted domain resolving to a private address is still blocked
  unless a lab flag lifts that category.
- **Fairness**: per-tenant concurrent-run cap (default 2,
  `AEGISOPS_MAX_CONCURRENT_PER_TENANT`); excess runs get HTTP 429
  with a clear message rather than queueing silently. Cancellation
  is tenant-checked (a tenant cannot cancel another's run).
- **Idempotency keys are tenant-scoped**: `(tenant_id, key)` — the
  same key string under two tenants is two unrelated operations.

## Consequences

- Isolation holds at the API/store seam today and maps directly onto
  Postgres row scoping (`WHERE tenant_id = ?` everywhere, or RLS) at
  hosted launch; the JSON store is a scale limit, not an isolation
  limit.
- Known limits, honestly: the agency rollup endpoint aggregates
  across tenants by design (agency view) and must be gated to agency
  principals before hosted launch; in-memory idempotency and run
  registries are process-local and move to Postgres with the store;
  there is no per-tenant rate limiting on API calls themselves yet
  (scan-target rate limiting exists in the transport).
- Verification status: tenant scoping, traversal guard, hashed keys,
  and the v14 additions (lifecycle file per tenant, tenant-checked
  cancellation, tenant-scoped idempotency) were read in code and are
  covered by `tests/test_v10_server_cli.py` and
  `tests/test_v14_reliability.py`. Multi-instance/hosted isolation is
  roadmap and not claimed as built.

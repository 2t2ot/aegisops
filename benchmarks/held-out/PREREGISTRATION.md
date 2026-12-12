# Held-out run — pre-registration (committed BEFORE repo selection)

Registered: 2026-12-12 (Africa/Cairo), Claude-loop round 4.
Frozen code: the commit carrying this file, tagged `heldout-freeze-v16.4.0`.
Run once, publish whatever comes out. No fixing-and-rerunning on this
set; a bug found during the run is recorded as a finding, fixed after,
and this set then becomes a dev set. No recall claim is made from
static candidates (no ground truth); the metric is the
**candidate review rate**, not exploit precision.

## Selection procedure (fixed, mechanical, no hand-picking)

GitHub repository search via `gh search repos`, queries in this order,
results in API-returned order (best match), taking repos in encounter
order until 30 pass every filter below:

1. `express jwt authentication api stars:30..2000`
2. `express mongoose rest api authentication stars:30..2000`
3. `nodejs express passport authentication stars:30..2000`
4. `express crud authentication mongodb stars:30..2000`

Filters (all must pass; checked from search metadata + repo tree only,
before any static analysis of that repo):
- Public, non-fork, non-archived, primary language JavaScript or TypeScript.
- Pushed within the last 18 months (on/after 2025-06-12).
- 30–2000 stars; repo size ≤ 8 MB (quota-aware shallow clone).
- Description/topics indicate an Express app (not a library/middleware,
  not Fastify/Nest-only, not GraphQL-only, not SSO/external-auth-only).
- Excluded: every repo used in rounds 2–3 (the 10 in
  benchmarks/real-repos/SELECTION.md), intentionally-vulnerable training
  apps, and toy apps (<15 routes — checked after clone from the reader's
  endpoint count; a repo failing this stays in the table as excluded-toy
  and the next encounter-order repo is taken, deviation logged).
- Auth mechanism + at least one object-ID route are *expected* from the
  description; if static reading finds neither, the repo stays in the
  table with that result (no substitution after analysis).

Static tier only: shallow clone (depth 1), `aegisops static`, delete
clone after capture. No booting, no requests to any deployed instance,
no maintainer contact, no PRs/issues.

## Labeling rubric (written before labeling; single reviewer)

Each static candidate (authed object endpoint, no ownership check or
role restriction found statically, not suppressed) is labeled by
reading handler + controller code, **before** looking at any
suppressed_reason (candidates have none by construction):

- **real** — handler fetches/acts on an object by client-supplied id
  with no owner/tenant scope and no role restriction anywhere in the
  chain; a different authenticated user could plausibly reach another
  user's object. (Suspected, not confirmed — never booted.)
- **public-by-design** — the resource is intentionally world-readable
  (public content, profiles, listings) per code/docs, even though the
  reader kept it as a candidate.
- **false-positive** — an ownership/role/authz check exists that the
  reader missed (middleware, controller, query scope, policy layer).
- **unclear** — cannot decide from static code alone. Reported, never
  silently dropped.

Suppressed items: sample-audit up to 20 (all if fewer), same rubric;
any suppressed item labeled **real** is published as a suppression
false negative with its reason code.

## Reporting

Counts with denominators + Wilson 95% interval on the candidate review
rate (real / candidates). Aggregate only: no repo named or linked for
any unresolved suspected-real item; details in a private gitignored
file pending coordinated disclosure. Deviations from this document are
logged in RESULTS.md.

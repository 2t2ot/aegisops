# AegisOps v12 — session notes (Dec 8 2026)

Built on v11 per ashly's continuous-improvement directive (daily
improvements LARGE and REVOLUTIONARY: at least one capability-class
jump a judge can see, plus test growth). Honest-claims rules from the
Dec 8 critique pass applied throughout.

## Capability jump: POST/JSON injection suite (closes J01)

v11's SQLi probe was GET-parameter based — the dominant real-world
injection surface (login/search forms, JSON APIs) went unprobed.
v12 adds two probe classes under the same two-differential evidence
bar as v11:

1. **`sqli-post`** — SQL injection in POST bodies, form-encoded and
   JSON legs, on discovered POST routes (form fields + OpenAPI body
   params) and conventional POST endpoints. Confirmed requires the
   DB error-signature differential AND the boolean differential; a
   single leg is a labeled candidate.
2. **`nosqli`** — NoSQL (Mongo-style) operator injection in JSON
   login bodies. Confirmed requires: plain wrong credentials
   rejected, operator payload (`$ne`/`$gt`/`$regex`) accepted, AND
   an `$eq` control rejected — so an accept-everything endpoint
   cannot fire it (candidate at most).

**Proof (weak-fire / fixed-silent):** `demo/weak_post_app.py` seeds
all three classes (POST form SQLi, POST JSON SQLi, NoSQL operator
auth bypass); `demo/run_post_injection_eval.py` verifies 3/3 fire
as Critical on the weak app and 0 findings on the fixed twin
(parameterized queries + non-string credential rejection). Receipt:
`evaluation-v12/post-injection.json`.

Mappings (OWASP/CWE, CIS/SOC2/ATT&CK, ISO 27001, attack-path
chaining) added for both checks; mapping-sync tests keep the sets
aligned. Total: **52 checks** (was 50).

## Environment-labeled counts (Dec 8 lever A)

A run's headline count depends on its environment: with OSV
reachable the demo estate reports 67 findings (62 runtime/config +
5 lodash/express advisories); without OSV the same run reports 63
(62 + 1 "OSV lookup unavailable" notice). `environment_summary()` in
`aegisops/report.py` computes the labeled arithmetic once; the agent
stores it as the result's `environment` field, and the Markdown and
HTML reports render the identical label. Regression tests assert
the 67/63 arithmetic and cross-surface agreement
(`tests/test_v12_env_counts.py`).

## CI (Dec 8 lever C)

`.github/workflows/ci.yml` refreshed locally: full test suite +
SARIF/replay smoke + POST-injection eval. The workflow stays
gitignored (excluded from publish, commit c46c5d3) until ashly
approves a GitHub token with workflow scope — one-time approval,
batched with his other hands items. Until the workflow exists in
the repo, README/Devpost make no CI claims. MIT LICENSE verified
present.

## Numbers

- Tests: 1,138 (v11) → **1,166** (28 v12 tests: 19 post-injection
  incl. live weak/fixed, 9 environment-counts), full suite 3× green.
- Demo estate run (v12): 67 findings (9C/29H/20M/9L), score 13 →
  100 fixed, verify 60 resolved / 5 still-open (dependency
  advisories) / 0 new, fix survival 74/74, evidence completeness
  100% (67/67), 24 attack paths. Identical finding set to v11 on
  the demo estate (it seeds no POST-injection classes; the new
  probes correctly stay silent there, fixed twin 0 findings).
- Environment label on the v12 run: "67 findings with OSV
  dependency data (62 runtime/config + 5 dependency advisories);
  the same run without OSV reports 63".
- Replay: `recording-v12.json` replays hash-identical, 0 misses.
- Weak-apps headline unchanged: **85.5% recall (236/276), 99.6%
  precision** (v11 measurement, labeled as such in BENCHMARK.md;
  v12 probes measured separately in the post-injection eval and
  will fold into the aggregate at the next weak-apps re-run).
- Real-50 archived precision unchanged: **98.23%** (333/6) —
  passive-check logic untouched.

## Files

- Core: `aegisops/tools.py` (`check_sqli_post`, `check_nosqli`,
  `evaluate_nosqli_differential`), `aegisops/agent.py` (probe
  registration + `environment` field), `aegisops/report.py`
  (`environment_summary` + rendering), `owasp.py`, `compliance.py`,
  `attackpath.py` mappings.
- Tests: `tests/test_v12_post_injection.py`,
  `tests/test_v12_env_counts.py`; `tests/test_v10_arsenal.py`
  check-count updated 50 → 52.
- Eval/demo: `demo/weak_post_app.py`,
  `demo/run_post_injection_eval.py`, `demo/run_demo_v12.py`,
  `evaluation-v12/post-injection.json`, `aegisops-report-v12.*`,
  `recording-v12.json`, `verify-v12.json`, `evidence-v12/`,
  `artifacts-v12/`, `OWASP-COVERAGE-v12.md`.
- Docs: `BENCHMARK.md` (v12 refresh, headline = weak-apps 85.5%,
  seeded = regression gate, environment-labeled counts row),
  `IMPROVEMENT-BACKLOG.md` (created), README v12 section.

## Next

- Framework-aware DOM-XSS dataflow (J02) — top of
  IMPROVEMENT-BACKLOG.md.
- Weak-apps re-run folding v12 probes into the aggregate.
- CI push pending ashly's workflow-scope approval.
- Devpost stories unchanged this session (numbers materially
  unchanged: same 67/85.5% headlines; final SLAY sync Dec 24,
  Zyrelyx Dec 30 per standing plan).

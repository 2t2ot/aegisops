# AegisOps — Live Web Posture Agent

![Python](https://img.shields.io/badge/Python-stdlib%20only-blue)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![Tests](https://img.shields.io/badge/tests-1391%20green-success)
![CI](https://github.com/2t2ot/aegisops/actions/workflows/ci.yml/badge.svg)
![CodeQL](https://github.com/2t2ot/aegisops/actions/workflows/codeql.yml/badge.svg)

**AegisOps closes the loop: finding → PR → retest → proof on the live deployment.** AegisOps
probes a running web site with 52 OWASP-mapped checks (route discovery
and POST/JSON injection included), chains findings into
attack paths with blast-radius scores, generates apply-ready remediation
(SARIF, `.patch`, server configs, a full PR loop), then **re-probes the
fixed deployment** to verify closure — and mutation-tests its own fixes to
prove they hold. Every finding ships reproducible evidence: raw request,
raw response, a curl command, and a hash-chained manifest.

- **Live demo (Judge Mode, ~19s):** https://2t2ot.github.io/aegisops/
- **Repository:** https://github.com/2t2ot/aegisops
- **Benchmark:** [BENCHMARK.md](BENCHMARK.md) — published recall/precision numbers, methodology, reproducibility

## Latest capability jump (v15, Dec 10 2026)

v15 replaces the DOM-XSS line scan with a **framework-aware dataflow
engine**: flow-sensitive taint tracking through multi-hop assignments,
destructuring, template literals and helper functions (interprocedural
summaries — a helper that sinks its parameter or returns tainted data
is proven, a helper that sanitizes its return is proven clean),
sanitizer aliases, router-param sources, and framework sinks (React
`dangerouslySetInnerHTML`, Vue `v-html`, Angular trust bypass +
`[innerHTML]`, Svelte `{@html}`, jQuery HTML insertion), with
postMessage handlers flagged only when they skip origin validation.
Every finding carries its full taint path. Measured separately:
**18/18 weak/fixed pattern pairs pass**, 4 findings on the weak SPA
bundle vs 0 on the fixed twin (`evaluation-v15/domxss.json`,
`demo/run_domxss_eval.py`). Static analysis only — no JS execution,
no cross-file module resolution; the 85.5% weak-apps headline (v11
measurement) is unchanged until re-measured. Full detail:
[V15-NOTES.md](V15-NOTES.md).

## Verified demo result (v12, recorded Dec 8 2026)

v12 adds a POST/JSON injection suite — SQL injection in POST bodies
(form-encoded and JSON) and NoSQL operator injection with an auth-bypass
differential guarded by an `$eq` control — closing the GET-only gap v11
left open (52 checks total). On its weak app all three seeded classes
fire as Critical; the fixed twin reports 0 findings
(`evaluation-v12/post-injection.json`). v12 also labels finding counts
by environment everywhere they appear: the demo estate reports **67
findings with OSV dependency data** (62 runtime/config + 5
lodash/express advisories); the same run without OSV reports **63**
(62 + 1 "OSV lookup unavailable" notice) — one function renders the
label in JSON, Markdown, and HTML so demo and docs cannot disagree.
The demo-estate finding set is identical to v11 (the estate seeds no
POST-injection classes; the new probes correctly stay silent there).
Weak-apps recall stands at 85.5% at 99.6% precision (v11 measurement,
labeled as such); the archived 50-site precision (98.23%) is unchanged.
Full detail: [V12-NOTES.md](V12-NOTES.md), [EVAL-V11.md](EVAL-V11.md).

| Metric | Result |
|---|---:|
| Posture score | **13/100 weak → 100/100 fixed** |
| Findings | **67 with OSV dependency data** (9 critical · 29 high · 20 medium · 9 low); **63 without OSV** (62 runtime/config + 1 OSV-unavailable notice) |
| Probes | **52** (OWASP Top 10 2021 + CWE mapped, parallel execution, route discovery, POST/JSON injection) |
| Attack paths | **24** causal chains, worst blast radius **100** |
| Remediation artifacts | **50** (38 issue drafts + SARIF + patch + configs + PR package) |
| Verify loop | **60 resolved · 5 still open · 0 new** |
| Fix survival | **74/74 sibling mutations resisted, 0 breached** |
| Evidence completeness | **100%** (67/67 findings carry curl + raw HTTP bundles) |
| Estate mode | **29/100** across 4 storefronts (115 findings), 1.12× parallel speedup (median of 3, shared VM) |
| Tests | **1391 green** (full-suite run after v15 DOM-XSS dataflow; CI-gated on every push) |
| CI | GitHub Actions: pytest + ruff + mypy + pip-audit + SARIF/replay smoke + demo eval, CodeQL, secret scan, SBOM — all SHA-pinned |
| Replay | `--replay recording-v12.json` → **identical findings hash, 0 misses, offline** |

The 5 still-open items are OSV dependency advisories (lodash/express) —
they close by upgrading packages, not by web config. Shown honestly, never
hidden. Every web finding resolves on the fixed twin.

## Two-minute start

```bash
git clone https://github.com/2t2ot/aegisops && cd aegisops
python3 demo/run_demo_v12.py            # full loop on loopback twins
python3 -m aegisops.agent https://your-own-site --safe        # passive posture, any site
python3 -m aegisops.agent https://your-own-site --deep --require-ownership --ownership-token <tok>
python3 -m aegisops.agent --replay recording-v12.json         # reproduce the recorded run offline
python3 -m unittest discover tests      # 1391 tests
```

Exit codes: `0` clean (or below `--fail-on`), `1` findings at/above
`--fail-on <severity>`, `2` usage error. Formats: `json|md|html|sarif`.

## Benchmark (published numbers)

The market is full of promises; published numbers answer the trust problem
of automated scanning. Full methodology, adjudication rules, and raw-output
hashes: [BENCHMARK.md](BENCHMARK.md) and [EVAL-V11.md](EVAL-V11.md).

| Measurement | Result |
|---|---|
| Weak apps (local, active) — headline benchmark | **recall 85.5%**, precision 99.6% across 8 intentionally vulnerable apps (276 GT) — apps we did not build |
| Fixed twin (false-positive proof) | **0 findings** |
| v12 POST/JSON injection eval | **3/3 seeded classes fire** (POST form SQLi, POST JSON SQLi, NoSQL operator auth bypass); **0 findings** on the fixed twin |
| 50 real sites (passive checks only) | **precision 98.23%** (333 TP / 6 FP, adjudicated). Recall on real sites is not measurable and is not claimed; active detectors (IDOR/SSRF/race/SQLi) are benchmarked on the local weak apps above, not on production sites |
| Seeded-estate ground truth (63 items, our own estate — sanity check, not the headline) | 62/63 detected; the estate is ours, so treat this as a regression gate, not independent evidence |
| Evidence completeness | **100%** of findings carry raw request + raw response + reproducing curl |

## What makes it different

- **Attack-path graph** (`aegisops/attackpath.py`): findings chain into
  causal breach scenarios ("exposed .env + cross-account IDOR →
  customer-data theft") with blast-radius scores and IBM-2024-based risk
  ranges (labeled estimates). AegisOps shows how findings combine into breaches, not just a list.
- **Evidence bundles** (`aegisops/evidence.py`): every finding ships curl +
  raw HTTP + a sha256 hash-chained manifest. Bug-bounty-grade receipts,
  completeness-tested at 100%.
- **Fix-survival self-test** (`aegisops/mutations.py`): after verify, the
  agent mutation-tests its own fixes (encoding/case/order siblings) and
  proves the fixed target resists them: 74/74.
- **PR loop** (`aegisops/prloop.py`): finding → fix branch → PR body →
  merge → automatic retest → verification comment with before/after proof.
  Code/dependency fixers leave DAST findings manual; this loop closes it.
- **POST/JSON injection suite** (`aegisops/tools.py`, v12): SQL injection
  in POST bodies (form + JSON) and NoSQL operator injection, each held
  to a two-differential evidence bar (error + boolean; operator-accepted
  + `$eq`-control-rejected) so single-signal noise stays a labeled
  candidate, never a Critical.
- **Environment-labeled counts**: every surface renders the same labeled
  arithmetic (e.g. "67 findings with OSV dependency data; the same run
  without OSV reports 63"), so demo, README, and reports cannot
  silently disagree when an environment differs.
- **Deterministic replay** (`aegisops/replay.py`): seed + recorded
  responses reproduce the identical findings hash offline.
- **Evidence-bound LLM layer** (`aegisops/llm.py`): the LLM may only
  explain, tailor fixes to the detected stack, and suggest merges — input
  is finding+evidence JSON only, and a validator rejects any output
  referencing facts not in the input. Deterministic fallback offline.
- **AI-generated-apps pack**: exposed provider keys in JS bundles
  (evidence-redacted), Supabase open-RLS, Firebase open-rules detectors.
  Snyk reports roughly half of AI-generated code ships vulnerabilities —
  this pack hunts exactly those mistakes.
- **Compliance mapping**: OWASP + CIS Controls + SOC 2 CC + ISO 27001
  Annex A + MITRE ATT&CK + CISA KEV weakness classes, with an
  auditor-ready HTML/PDF report export.
- **Dev-workflow integrations**: ready GitHub Action uploading SARIF to
  code scanning, Jira issue-payload generator, MCP server
  (`scan_target`, `get_findings`, `explain_finding`, `generate_fix`,
  `retest`) for Claude Code / Cursor, REST API with per-tenant keys.

## Safe to run against production estates you own

Trust infrastructure (`aegisops/safety.py`), proven in
`safety-receipt.json`:

- **Safe Mode is the default** for new targets: passive checks only, zero
  attack-shaped requests. **Deep Mode** unlocks behind ownership
  verification (DNS TXT or `/.well-known` token).
- **Scope allowlist** refuses out-of-scope targets before any probe.
- **Per-target rate limiting**, **append-only hash-chained audit log**,
  and a **kill switch** that halts probing mid-run.
- Credentials for authenticated testing are stored encrypted at rest
  (local keyfile, encrypt-then-MAC); writes are reversible no-ops only.
- Probes are non-destructive by design; inconclusive checks are labeled
  inconclusive, never guessed.

## SaaS core (implemented locally, hosted roadmap in repo)

Tenant-scoped runs with hashed API keys, per-tenant posture history,
scheduled scans with regression webhooks (closed→reopened alerts),
auto-retest on deploy webhooks, white-label branding, and an agency
rollup across clients — demonstrated in `saas-demo-receipt.json`.
Hosted architecture, pricing, and the 90-day launch plan:
[SAAS-ROADMAP.md](SAAS-ROADMAP.md).

## Architecture

![Architecture](architecture-v10.png)

```text
TARGETS → PERCEIVE (discovery + 52 probes, parallel) → PLAN (attack paths · risk · compliance)
        → ACT (SARIF · patch · configs · PR loop · Jira) → VERIFY (re-probe + mutations)
        → MONITOR (schedules · regression alerts · time machine) → JUDGE MODE
```

- **Perceive** (`aegisops/tools.py`): posture checks with header-*value*
  analysis, deep TLS (protocol matrix + cert policy), runtime detectors
  (SSRF fail-open, IDOR/BAC, cache-key poisoning, state machines, races,
  SSTI, sibling sweep, JWT alg=none, traversal, mass assignment, object
  injection, GraphQL, reset poisoning), the arsenal pack (JWT `kid`
  traversal, login user enumeration, CORS null-origin reflection,
  cookie-prefix rules, HTTP→HTTPS redirect, pre-connected-socket race
  detector), authenticated two-account matrix, monitoring signals,
  config-as-code (nginx/Apache/Dockerfile), AI-app pack, OSV audit.
  Detectors fire on canary/differential evidence, never status codes
  alone — FP-hardened against soft-404 shells and substring traps by
  the weak-apps evaluation (45 FP → 2, zero true positives lost).
- **Plan** (`aegisops/agent.py` + `attackpath.py` + `risk.py` +
  `compliance.py`): dedupe, severity × exposure ranking, causal attack
  paths, risk-in-money ranges, standards mapping, recorded decision trace.
- **Act**: SARIF 2.1.0 (structurally validated), `.patch`, hardened
  configs, security.txt, issue drafts, PR packages, Jira payloads,
  compliance reports, trust badge + public score page.
- **Verify**: re-probes the post-fix deployment; resolved/open/new diff;
  74-mutation fix-survival self-test.
- **Monitor**: scheduled re-probes, posture time machine (diff any two
  runs), regression alerts via Slack-compatible webhooks + email
  artifacts, deploy-webhook auto-retest.
- **Estate mode**: multi-target runs with per-target tables and an
  estate score weighting the worst target at 50%.

## OWASP coverage

See [OWASP-COVERAGE-v11.md](OWASP-COVERAGE-v11.md) (generated from the
recorded run). 52 checks across 10 OWASP categories; A09 (logging &
monitoring) is covered by observable signals (request-correlation ids,
audit endpoints, security.txt completeness, drift monitoring) — the only
honest black-box approximation, labeled as such. A02 is covered by the
deep-TLS probe (protocol matrix, expiry windows, self-signed and
hostname checks), proven against a local TLS target in
`tls-receipt.json`.

## Authorized-target scope (read before running)

- **Deep Mode / full suite**: run only against systems you own or are
  explicitly authorized to test; `--require-ownership` enforces it.
- **Safe Mode / passive**: passive checks only — header/cookie/cache
  posture + security.txt + TLS handshake; no attack-shaped requests. (Lower-risk is not a legal authorization; test only what you are allowed to test.) This is how the 50-site
  benchmark was produced (sequential, rate-limited, adjudicated).
- AegisOps never sends real-money transactions, never needs your
  production credentials, and reports inconclusive checks as inconclusive.

## Project layout

```text
aegisops/   agent · tools (52 probes) · attackpath · evidence · mutations · risk
            compliance · configscan · replay · safety · llm · alerts · jira
            prloop · badge · mcp_server · server (tenant SaaS core) · sarif
demo/       weak/fixed/partial/legacy twins · vibe app · TLS target · runners
tests/      1391 tests (unit · detectors · SARIF · replay · safety · SaaS · demo-data)
static-demo-v10/ interactive Judge Mode demo (what-if simulator, time machine)
integrations/ GitHub Action (SARIF upload) · Jira payloads
```

Built solo by ashly (Mustafa Mohamed) for SLAY HACKS and Zyrelyx Global AI.

## License

MIT — see [LICENSE](LICENSE).

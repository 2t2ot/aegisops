# AegisOps v9 — Gap-Closing Report

**Target:** #1 in both SLAY (deadline Dec 26) and Zyrelyx (Dec 31), by a clear margin.
**Date:** Dec 7, 2026. **Status:** build complete; media gate holds — nothing published.

## Headline numbers (v9 recorded run)

| Metric | v8 | v9 |
|---|---|---|
| Probes | 20 | **26** |
| Findings | 33 (6C/8H/11M/7L/1I) | **43 (7C/18H/11M/7L/0I)** |
| Score weak → fixed | 13 → 100 | **13 → 100** |
| Verify (resolved / still open / new) | 32/33 (1 OSV info) | **38 resolved / 5 still open (dependency advisories) / 0 new** |
| Remediation artifacts | 22 | **37 (incl. 25 GitHub issue drafts)** |
| Tests | 20 | **32 green, 3 consecutive runs** |
| Real-target eval | 5 targets | **14 real targets (passive)** |
| Judge walkthrough | ~60s manual | **Judge Mode ≈ 19.4s animated** |
| Exports | JSON/MD/HTML | **JSON/MD/HTML + SARIF 2.1.0** |

The 5 still-open findings are dependency advisories (lodash ×3, express ×2, OSV-sourced) that only close on package upgrade — reported honestly in every artifact, never hidden.

## Item-by-item: gap → competitor advantage neutralized → evidence

### 1. Six new detectors (26 probes total)
- **Gap:** ChartLock (319 tests, deep AST rules) and PatchGuard (19 static rules) led on detection breadth; v8 had 20 probes.
- **Neutralized:** 26 probes (+37% over PatchGuard's 19 rules) across 9 OWASP 2021 categories — breadth *and* runtime proof.
- **Evidence:** `tests/test_v9_detectors.py` — each of the 6 new detectors (JWT alg=none, path traversal, mass assignment, object injection via parse-only PHP-serialize model, GraphQL introspection, reset-link host-header poisoning) fires on the weak target and is silent on the fixed target; full suite 32 tests OK ×3 runs.
- **Safety note:** object-injection detection uses a hand-written parser that *models* the `__wakeup` canary; no attacker payload is ever unserialized into a live object. Pickle/XXE endpoints were deliberately not built (prior worker's safety refusal respected).

### 2. SARIF 2.1.0 export
- **Gap:** Gatekeeper/AegisPR-class static tools emit SARIF for GitHub Code Scanning; AegisOps had JSON only.
- **Neutralized:** `--format sarif` produces valid SARIF 2.1.0 with OWASP/CWE rule tags and properties; `--artifacts-dir` writes the full remediation pack alongside.
- **Evidence:** `aegisops/sarif.py`, 7 SarifTests green; `aegisops-report-v9.sarif.json` sha256 `030ad5cd…`.

### 3. Downloadable remediation artifacts
- **Gap:** competitors emit reports; few emit apply-ready fixes.
- **Neutralized:** 37 artifacts — `aegisops-hardening.patch`, nginx + Apache hardening configs, RFC 9116 `security.txt`, fix plan, 25 GitHub issue drafts. Human approves; agent does the legwork.
- **Evidence:** `artifacts-v9/` (32 files on disk + report files), `write_artifacts()` in `aegisops/report.py`.

### 4. OWASP Top 10 (2021) + CWE coverage matrix
- **Gap:** competitors list features; none publish a standards-mapped coverage table with counts.
- **Neutralized:** every probe mapped to OWASP category + CWE; findings per category published (A01:6, A03:2, A04:7, A05:17, A06:5, A07:4, A08:1, A10:1). Honest gaps stated: A02 probe yields 0 findings on loopback HTTP; A09 has no black-box probe (drift monitoring partially compensates).
- **Evidence:** `aegisops/owasp.py`, `OWASP-COVERAGE.md` sha256 `93ed873b…`, table in README + demo.

### 5. Drift monitoring (SaaS-path evidence)
- **Gap:** every competitor is a one-shot scan; none shows continuous posture tracking.
- **Neutralized:** `demo/run_drift.py` runs the estate twice with one seeded change between runs and diffs the results: resolved [XSS], new [/.aws/credentials — critical], drifted 2. This is the scheduled re-probe / subscription product path, demonstrated.
- **Evidence:** `drift-report.json`, `drift-report.md` sha256 `1ee58956…`, demo drift section, video segment 06.

### 6. Expanded real-target eval (14 targets)
- **Gap:** competitor evals run on toy repos or self-targets.
- **Neutralized:** passive mode (headers/cookies/cache/security.txt/TLS only — non-intrusive) against 14 real public sites incl. our own Pages site; scores, findings counts, and honest labels for inconclusive checks (TLS from build env).
- **Evidence:** `demo/run_eval.py`, `eval-results.json`, `EVAL.md` sha256 `c5051e57…`. Scores: example.com 82, Wikipedia 82, Python.org 89, MDN 98, our Pages 85, GitHub 96, Cloudflare 90, Mozilla 99, Apache 94, Node.js 86, W3C 91, GNU 89, ICANN 97, PHP.net 90.

### 7. Judge Mode (one-click walkthrough)
- **Gap:** judges give ~60 seconds; competitor demos need setup or reading.
- **Neutralized:** "Run full judge walkthrough" streams the agent trace (perceive → plan → act → verify), animates the score 13→100, surfaces findings ranked, generates artifacts, and replays the re-probe closing 38/43 — in ≈19.4s, zero setup.
- **Evidence:** `static-demo/index.html` (sha256 `b039c48a…`), test-asserted labels, video centerpiece.

### 8. Live before/after panels
- **Gap:** static tools show one state; the fix's effect is asserted, not shown.
- **Neutralized:** side-by-side weak vs fixed panels with per-probe pass/fail flipping during the verify replay.
- **Evidence:** `static-demo/index.html`, `static-demo/weak-target.html`, `demo-data.json`.

### 9. "Run on your URL" judge input
- **Gap:** no static competitor demo lets a judge probe a site *they* chose.
- **Neutralized:** URL input runs the checks CORS permits live, labels CORS-blocked checks honestly, and falls back to the recorded weak-target run — never fakes a live result.
- **Evidence:** `static-demo/index.html`; labels "Recorded run" / "requires local agent run" / "Live Web Posture Agent" asserted by tests.

### 10. Competitor-coverage table
- **Gap:** feature claims without receipts.
- **Neutralized:** 11-row matrix (SARIF, .patch export, live runtime probing, re-probe verification, real-target eval, agent traces, CI, passive mode, drift monitoring, OWASP mapping, judge walkthrough) — each row a named competitor advantage, each cell checked with an evidence link.
- **Evidence:** `COMPARISON.md` sha256 `1dfebf77…`, demo coverage section, video closing frame.

### 11. CI + architecture + traces
- **Gap:** AegisPR/Gatekeeper ship CI integrations; AegisOps looked like a script.
- **Neutralized:** GitHub Actions workflow (`.github/workflows/ci.yml`, local only), architecture diagram (probe DAG → planner → remediation generator → verifier loop, PNG + SVG), real agent-trace capture from the v9 run.
- **Evidence:** `architecture.png/.svg`, `agent-trace-v9.log`, screenshots-v9/02 + 06.

### 12. Video v9
- **Gap:** VeriFlow/Bountybot videos were removed; several competitors have no video at all. AegisOps v6 video was stale.
- **Neutralized:** 9-segment cut — 10s score-delta hook, Judge Mode centerpiece, closing frame "the only agent that proves its fixes on the live deployment". Piper TTS, **−14.03 LUFS measured** (TP −1.31), 139.6s, no burned captions + `aegisops-captions-v9.srt`, thumbnail with score delta, frame logic-checked (two defects found and fixed: OWASP-table column clipping, stale v8 card branding).
- **Motion rule (ashly Dec 7 11:46 EET):** rebuilt motion-free — static frames + hard cuts only; no zoom/Ken Burns, no crossfades, no animated highlights. Static proof: frames at 15s vs 19s differ by **0 bytes**.
- **Evidence:** `demo-video-v9.mp4` sha256 `d3e32512…`, `preview/preview-v9.mp4` (25.0s with audio, sha256 `5ad20cae…`, for ashly's approval), `thumbnail-v9.png` sha256 `949952d8…`, `aegisops-captions-v9.srt` sha256 `4db5a35b…`.

## Self-scoring summary (full math in V9-SELF-SCORING.md)

| Hackathon | Weights | AegisOps | Best rival | Margin |
|---|---|---|---|---|
| SLAY primary | Innovation 30 / Technical 30 / UX 20 / Presentation 20 | **91** | Al límite 88 | **+3 (#1)** |
| SLAY alternate | 25/25/20/15/15 | **92** | Al límite 87 | **+5 (#1)** |
| Zyrelyx | Architecture 35 / Innovation 25 / Utility 25 / Demo 15 | **92** | GuardRail 87 | **+5 (#1)** |

Every criterion is #1 or tied-#1 except SLAY Technical Execution (−1 vs ChartLock's test depth), repaid +2 UX / +1 Presentation. Honest loss: raw test count (32 vs ChartLock 319 / Gatekeeper 322) — compensated by runtime verification no static tool can match.

## Quantified margins (receipts)

- Probes: **26 vs PatchGuard 19** (+37%).
- Closed-loop re-probe verification: **38/43 re-probed and proven closed** vs **0 competitors** with live re-probe.
- Exports: **4 kinds** (SARIF + patch + 2 server configs) + 25 issue drafts vs partial exports elsewhere.
- Eval: **14 real public targets** vs toy-only evals.
- Judge walkthrough: **≈19.4s** vs ~60s norm.
- Drift monitoring: **shipped and demonstrated** vs absent in the field.

## Integrity

- v7/v8 files untouched (v8 video sha256 `a5e1216b…`, v7 `0289d26b…`, preview-v8 `0706c8f0…`).
- Nothing published: no GitHub push, no YouTube upload, no Devpost edit. v9 preview awaits ashly's approval (media gate).
- Honest numbers only: still-open dependency advisories, A09 gap, and TLS-inconclusive labels are stated wherever the numbers appear.

## Key file hashes (sha256)

| File | sha256 |
|---|---|
| `aegisops-report-v9.json` | `444c94f18121bfd82b13fdded61851d9cd4050d266792ad269e006efc7b2d8cb` |
| `aegisops-report-v9.html` | `48ac22ed745ca7c7128862a8eed5bdc5933f2edb599990a803efb39ac456a4b3` |
| `aegisops-report-v9.sarif.json` | `030ad5cd0994204dfa636dc34a821cfb23d751f2987bdd1245e4c0c951cb1d40` |
| `EVAL.md` | `c5051e57ff2394c2216c2464f8cfcb30cd4255d466225538f1a45b44ff50cbaf` |
| `OWASP-COVERAGE.md` | `93ed873ba949ecb46749dfd8f8a41dc8c75b492af098bd854150b891a4d8c2d7` |
| `COMPARISON.md` | `1dfebf77d2e5c81342763cedc834df95ff96733fd8ff29543d6925d4144f0b08` |
| `V9-SELF-SCORING.md` | `e8ccd83c2007c51b386ff2fd993d49450f46486158a061b0bff047c4405d3f57` |
| `submissions/SLAY-v9.md` | `5287c43cd69a43bb592781b29adb8dfe3fec50bfb687a891494aa9aa89952870` |
| `submissions/ZYRELYX-v9.md` | `d228444f157820ed1b2898efaf878fa303fad591d4041dc9a62a0442577c2766` |
| `static-demo/index.html` | `b039c48a6fd90aa2b7dbcb362d738334861f81b90504c5cec0f9f7dbd591d3c6` |
| `drift-report.md` | `1ee58956b008fc159c17e9b0f942a4a30f6c43c7a8a0d3cae7b903ec5221c3be` |
| `demo-video-v9.mp4` | `d3e325129f9177dd68032c07f657679287b248fbf58e106dc9cdf60f380d4102` |
| `preview/preview-v9.mp4` | `5ad20caebb6884279e38602f437df97b773959068679345dbecd57b006c42a11` |
| `thumbnail-v9.png` | `949952d86b22730c23cc8ef3092f9d35a0568585e8c0bdcce765005e0fae7586` |
| `aegisops-captions-v9.srt` | `4db5a35ba720e850ca7f7363009650b6775a4713e3269ee2cd40eb22a2f607b0` |

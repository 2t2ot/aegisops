# AegisOps Benchmark — published methodology and measured accuracy

The market for automated security scanning is full of promises and short
on numbers. This document publishes AegisOps's measured accuracy —
recall on known-vulnerable targets, precision on real sites, and the
exact method used to produce both — so any reader can judge the tool,
reproduce the measurements, or falsify them.

**Tool version:** AegisOps v12 (recorded run Dec 8, 2026; 52 checks).
**Reproducibility:** every recorded run ships a seed + recorded responses;
`python3 -m aegisops.agent --replay recording-v12.json` reproduces the
identical findings hash offline (verified: hash match, 0 misses).

## Results summary

The headline accuracy number is the weak-apps measurement — apps we
did not build. The seeded-estate number is a regression gate for
detector correctness, not a coverage claim.

| Measurement | Result | Evidence |
|---|---|---|
| **Weak apps, local active (headline)** | **recall 85.5% (236/276), precision 99.6% (265 TP / 1 FP)** — v11 measurement; v12 adds POST/JSON injection probes measured separately below | `evaluation-v11/weak-apps/`, `EVAL-V11.md` |
| v12 POST/JSON injection eval | **3/3 seeded classes fire on the weak app** (POST form SQLi, POST JSON SQLi, NoSQL operator auth bypass), **0 findings on the fixed twin** | `evaluation-v12/post-injection.json`, `demo/run_post_injection_eval.py` |
| v15 DOM-XSS dataflow eval | **18/18 weak/fixed pattern pairs pass** (flow-sensitive taint, interprocedural helpers, React/Vue/Angular/Svelte/jQuery sinks, postMessage origin modeling); HTTP bundles: **4 findings weak / 0 fixed** | `evaluation-v15/domxss.json`, `demo/run_domxss_eval.py` |
| Seeded-estate ground truth (63 items, regression gate) | **62/63 detected** (63/63 with the example plugin) | `benchmark-results.json`, `benchmark/GROUND-TRUTH.md` |
| Fixed twin (false-positive proof) | **0 findings** on the remediated deployment | `benchmark-results.json`, `aegisops-report-v12.json` |
| Evidence completeness | **100%** — 67/67 findings carry raw request + raw response + reproducing curl | `aegisops-report-v12.json` (`evidenceCompleteness`) |
| Finding counts (environment-labeled) | **67 with OSV dependency data** (62 runtime/config + 5 lodash/express advisories); the same run without OSV reports **63** (62 + 1 "OSV lookup unavailable" notice) | `environment` field in `aegisops-report-v12.json`, rendered identically in Markdown/HTML reports |
| Fix survival | **74/74 sibling mutations resisted, 0 breached** | `verify-v12.json` |
| 50 real sites, passive checks only | **precision 98.23%** (333 TP / 6 FP), archived-response measurement | `evaluation-v11/real50/`, `EVAL-V11.md` |

## 1. Seeded-estate ground truth (regression gate)

**Target:** the bundled weak shop (loopback), seeded with known weaknesses
across every probe class, plus one deliberately seeded class the core
has **no probe for** (Server banner version — covered only by the
example plugin). Ground truth = 63 items, each tied to a seeded
behavior in the target's source. The arsenal pack (JWT `kid`
traversal, login user enumeration, CORS null-origin reflection,
cookie-prefix rules) added four seeded classes with real probes.

**Method:** full active run (auth profile + OSV packages + config scan,
seed 42). An item counts as detected when a finding with the expected
check id (and keyword, where a check emits several classes) fires.
Unmatched findings (findings not in ground truth) are listed and must be
zero or adjudicated as genuine.

**Result:** 62/63 core; 63/63 with the `server-banner` plugin. (Regression-gate figure — detector correctness on classes we seeded, not a coverage claim.)
The only miss is the seeded plugin-only class. The fixed twin —
same shop with every weakness remediated — produces **0 findings**:
the false-positive proof. Full per-item table:
`benchmark/GROUND-TRUTH.md`.

**Honest limits:** the estate is ours, seeded to our probe classes; it
measures detector correctness, not coverage of unknown vulnerability
classes. The weak-apps evaluation (§3) measures coverage against apps we
did not design.

## 2. Fifty real sites (precision, passive checks only)

**Site selection:** 50 public sites across categories — government,
education, commerce, news, developer tools, and our own demo Pages —
chosen for diversity of stack and operator, not for expected results.
Sites are **anonymized to categories** in all public documents: we do
not name a real site's weaknesses publicly. The raw per-site outputs are
archived locally with a sha256 manifest (`EVAL-V10.md`).

**Passive limits:** passive checks only (Safe Mode) — header/cookie/cache posture,
security.txt, and TLS handshake observations. No path probing beyond
well-known public paths, no authenticated checks, no attack-shaped
requests. Runs were sequential with ≥0.7s pauses (rate-limited).
Passive mode cannot see runtime-only classes (IDOR, races, SSRF), so
this section measures **precision of posture claims**, not recall.

**Adjudication method:** every finding was re-verified against its raw
recorded response. **True positive** = the factual claim is supported
(header truly absent, weak value truly present, cookie flag truly
missing, TLS property truly observed). **False positive** = the claim is
unsupported by the raw evidence, including semantic overclaims (e.g.,
calling a CSP unsafe when a nonce governs it). Policy-judgment findings
(e.g., missing Permissions-Policy) count TP when factually absent — the
policy judgment is disclosed, the fact is checked. Each FP was assigned
a cause; tool bugs were fixed in core with regression tests, and
before/after counts are reported in `EVAL-V10.md`.

**Result:** 73 sites attempted, 50 measured (9 bot-blocked, 14
unreachable from this vantage — recorded and replaced from reserves).
Before fixes: 440 findings, 218 TP / 222 FP = **49.55% precision**
(65.9% on measured sites only) — dominated by posture claims drawn
from block pages and failed connections. (For the like-for-like
before/after comparison in `EVAL-V10.md`, guard-era "inconclusive"
infos are counted TP on both sides: harmonized before = 62.05%.)
After the adjudication-driven
core fixes (blocked-response guard, proxy-aware TLS with
no-handshake inconclusive handling, conclusive security.txt absence,
CSP nonce governance, per-cookie parsing, first-wins duplicate
headers), an archived-response re-run gives **98.2% precision
(333 TP / 6 FP; 97.31% excluding info findings)**. The 6 remaining
FPs are 5 edge-variance cases (the adjudicator's fresh fetch hit a
bot-block the agent's fetch did not) and 1 TLS case.
Both numbers are published with the full taxonomy in `EVAL-V10.md` —
the before number is the honest cost of measuring, the after number
is what the shipped core does.

## 3. Weak apps (recall + precision, local active)

**Targets:** 8 intentionally vulnerable applications on
loopback (third-party training apps where installable in this VM, plus
seeded mini-apps covering classes the estate does not, including
classes AegisOps cannot detect — SQL injection via black-box probing is
the honest example). Full active mode.

**Method:** per app, a ground-truth list of shipped vulnerability
classes; recall = detected / ground truth. Every extra finding was
adjudicated manually: genuine bonus finding vs false positive. Where a
fixed/patched mode exists, findings on it count as false-positive proof.

**Result (v11 measurement, current headline):** aggregate recall
**85.5%** (236/276 ground-truth items) across 8 apps, precision
**99.6%** (265 TP / 1 FP). The v10→v11 jump (69.2% → 85.5%) came
from route discovery plus the SQLi/XXE/DOM-XSS/prototype-pollution
probe classes and a TLS perception fix; per-app tables, FP
adjudication, and per-item misses: `EVAL-V11.md`,
`evaluation-v11/weak-apps/`. Fixed twins: 0 findings on every
seeded/demo twin. Active-detector accuracy figures in this section
are scoped to these local weak apps — they are not a claim about
any real site.

**v12 addition (measured separately, not yet folded into the
weak-apps aggregate):** the POST/JSON injection suite fires all 3
seeded classes on its weak app (POST form SQLi, POST JSON SQLi,
NoSQL operator auth bypass) and reports 0 findings on the fixed
twin (`evaluation-v12/post-injection.json`). The weak-apps
aggregate will be re-measured with the v12 probes in a later
session; until then the 85.5% headline stands as the v11 number,
labeled as such.

**v15 addition (measured separately):** the DOM-XSS check is now a
flow-sensitive dataflow engine (multi-hop taint, helper-function
summaries, sanitizer aliases, framework sinks, postMessage origin
modeling). Its eval passes 18/18 weak/fixed pattern pairs and
fires 4 findings on the weak SPA bundle vs 0 on the fixed twin
(`evaluation-v15/domxss.json`). Static analysis only — no JS
execution, no cross-file module resolution; the weak-apps
aggregate is unchanged until re-measured.

## 4. Evidence completeness

Every finding in a recorded run must carry a non-empty evidence bundle:
raw request, raw response (or handshake observation / config excerpt for
TLS and config findings), and a curl command that reproduces the check.
A test in the suite asserts 100% completeness on the recorded run
(`evidenceCompleteness: 67/67 = 100%`). Bundles are hash-chained
(sha256 manifest, tamper-evident) under `evidence-v12/`.

## 5. What this benchmark does not claim

- Passive precision on real sites says nothing about active-mode recall
  on those sites — active probing of third parties is out of scope by
  design.
- Seeded-estate recall measures detector correctness against known
  classes, not discovery of novel classes.
- Risk-in-money figures in reports are labeled estimates (IBM Cost of a
  Data Breach 2024, $169/record), never predictions.
- The AI-app pack's motivation cites Snyk's claim that roughly half of
  AI-generated code ships vulnerabilities — that statistic is Snyk's,
  cited as such, not our measurement.

## 6. Reproduce it

```bash
python3 demo/run_benchmark.py        # seeded ground truth (writes benchmark/GROUND-TRUTH.md)
python3 demo/run_demo_v12.py         # recorded run + verify + fix-survival
python3 -m aegisops.agent --replay recording-v12.json   # offline reproduction, hash-checked
python3 evaluation-v11/real50/run_real50.py             # 50-site passive-checks eval (rate-limited)
python3 evaluation-v11/weak-apps/run_weak_apps.py       # weak-apps eval (loopback only)
python3 demo/run_post_injection_eval.py                 # v12 POST/JSON injection eval (loopback only)
```

Raw outputs and their sha256 manifest: `EVAL-V11.md` (weak-apps + real-50), `evaluation-v12/post-injection.json` (v12 injection eval).

# AegisOps Benchmark — published methodology and measured accuracy

The market for automated security scanning is full of promises and short
on numbers. This document publishes AegisOps's measured accuracy —
recall on known-vulnerable targets, precision on real sites, and the
exact method used to produce both — so any reader can judge the tool,
reproduce the measurements, or falsify them.

**Tool version:** AegisOps v10 (recorded run Dec 7, 2026; 42 probes).
**Reproducibility:** every recorded run ships a seed + recorded responses;
`python3 -m aegisops.agent --replay recording-v10.json` reproduces the
identical findings hash offline (verified: hash match, 0 misses).

## Results summary

| Measurement | Result | Evidence |
|---|---|---|
| Seeded-estate ground truth (63 items) | **62/63 detected — 98.4% recall** (63/63 = 100% with the example plugin) | `benchmark-results.json`, `benchmark/GROUND-TRUTH.md` |
| Fixed twin (false-positive proof) | **0 findings** on the remediated deployment | `benchmark-results.json` |
| Evidence completeness | **100%** — 67/67 findings carry raw request + raw response + reproducing curl | `aegisops-report-v10.json` (`evidenceCompleteness`), completeness test in CI |
| Fix survival | **74/74 sibling mutations resisted, 0 breached** | `verify-v10.json` |
| 50 real sites, passive only | **precision 98.2%** (333 TP / 6 FP) | `evaluation-v10/real50/` |
| Weak apps, local active | **recall 69.2%** across 8 apps | `evaluation-v10/weak-apps/` |

## 1. Seeded-estate ground truth (recall)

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

**Result:** 62/63 core (98.4%); 63/63 with the `server-banner` plugin.
The only miss is the seeded plugin-only class. The fixed twin —
same shop with every weakness remediated — produces **0 findings**:
the false-positive proof. Full per-item table:
`benchmark/GROUND-TRUTH.md`.

**Honest limits:** the estate is ours, seeded to our probe classes; it
measures detector correctness, not coverage of unknown vulnerability
classes. The weak-apps evaluation (§3) measures coverage against apps we
did not design.

## 2. Fifty real sites (precision, passive only)

**Site selection:** 50 public sites across categories — government,
education, commerce, news, developer tools, and our own demo Pages —
chosen for diversity of stack and operator, not for expected results.
Sites are **anonymized to categories** in all public documents: we do
not name a real site's weaknesses publicly. The raw per-site outputs are
archived locally with a sha256 manifest (`EVAL-V10.md`).

**Passive limits:** Safe Mode only — header/cookie/cache posture,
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

**Result:** aggregate recall **69.2%** (191/276 ground-truth items)
across 8 apps, with 11 genuine bonus findings. Precision was 81.8%
before FP fixes and **99.0% after** (see below). Per-app: demo estate
and S1 aligned-weak 90.6–100% recall (upper bound by construction —
routes align with probes); S2 shifted-weak 47.9% and OWASP Juice Shop
27.8% are the honest generalization signal (shifted routes defeat
hard-coded probe paths; SQLi/XXE/DOM-XSS are no-probe classes). Fixed
twins: 0 findings on every seeded/demo twin. The 45 pre-fix false
positives were dominated by soft-404 exposed-file Criticals (26);
after the FP fixes in `EVAL-V10.md` §3, re-measurement gives S3
precision 9.1% → 75.0% (30 FP → 1) and Juice Shop 30.0% → 100%
(14 FP → 0), with zero true positives lost. Full tables, proofs, and
per-item misses: `evaluation-v10/weak-apps/WEAK-APPS.md`.

## 4. Evidence completeness

Every finding in a recorded run must carry a non-empty evidence bundle:
raw request, raw response (or handshake observation / config excerpt for
TLS and config findings), and a curl command that reproduces the check.
A CI test asserts 100% completeness on the recorded run
(`evidenceCompleteness: 67/67 = 100%`). Bundles are hash-chained
(sha256 manifest, tamper-evident) under `evidence-v10/`.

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
python3 demo/run_demo_v10.py         # recorded run + verify + fix-survival
python3 -m aegisops.agent --replay recording-v10.json   # offline reproduction, hash-checked
python3 evaluation-v10/real50/run_real50.py             # 50-site passive eval (rate-limited)
python3 evaluation-v10/weak-apps/run_weak_apps.py       # weak-apps eval (loopback only)
```

Raw outputs and their sha256 manifest: `EVAL-V10.md`.

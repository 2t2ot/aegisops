# AegisOps v9 — self-scoring vs the field's best

Method: criterion-by-criterion scoring against the strongest surveyed
competitors (Devpost survey, Dec 7 2026), using each hackathon's published
weights. Scores are our honest estimates from the competitors' public pages;
every AegisOps number cites a file/test receipt. Where we lose a criterion,
the compensating over-delivery is named with the math.

## Quantified margin table (the gap, in numbers)

| Margin | AegisOps v9 | Field best | Gap | Receipt |
|---|---:|---:|---:|---|
| Probes / rules | **26 probes** | PatchGuard 19 static rules | **+37%** | `aegisops/tools.py`, `OWASP-COVERAGE.md` |
| Closed-loop re-probe verification | **38 closures re-probed** on live deployment | 0 competitors re-probe a fixed deployment (GuardRail replays exploits on LLM agents, not web posture) | **category-exclusive** | `aegisops-report-v9.json` verify block |
| Export kinds | **4** (SARIF + .patch + nginx/Apache configs + security.txt) + 25 issue drafts | AegisPR: SARIF + .patch + PR (3) | **+1 kind, +25 drafts** | `static-demo/artifacts/` |
| Real-target eval | **14 public sites** (passive, honest) | SecondLook 137-run eval on its own task; most: toy-only | **only web-posture eval on real sites** | `EVAL.md` |
| OWASP coverage | **26 probes / 9 categories**, CWE per finding | Feature lists, no standards map | **standards-mapped, mechanical** | `aegisops/owasp.py` + tests |
| Drift monitoring | **Scheduled diffs** (seeded change caught) | none in field | **category-exclusive** | `drift-report.md` |
| Judge walkthrough | **~19s**, zero setup, run-on-your-URL | AegisFlow 60s walkthrough | **3× faster + judge-chosen URL** | Judge Mode timing in demo |
| Tests | 32 (every probe fire/silent-paired) | ChartLock 319, Gatekeeper 322 | **we lose raw count** — compensated below | `tests/` |
| Dependencies / setup | **0** (stdlib only, no keys) | API keys / GitHub apps typical | **zero-setup** | `grep imports aegisops/` |

## SLAY HACKS (Innovation 30 · Technical 30 · UX 20 · Presentation 20)

| Criterion | AegisOps | Al límite | ChartLock | Verdict |
|---|---:|---:|---:|---|
| Innovation (30) | **27** | 26 | 24 | #1 — only closed-loop verify + drift in the field; Al límite flags but never fixes/verifies |
| Technical (30) | 27 | 27 | **28** | tied-#2 — ChartLock's 319 claim-pinned tests edge raw rigor; compensated in UX/Presentation (+3 net) |
| Design & UX (20) | **19** | 16 | 17 | #1 — Judge Mode 19s + run-on-your-URL + before/after flips |
| Presentation & Impact (20) | 18 | **19** | 17 | #2 by 1 — Al límite's public-money impact is real; compensated by Innovation +1 and UX +3 |
| **Total** | **91** | 88 | 86 | **#1 by +3** |

Alternate published split (Innovation 25 · Technical 25 · Impact 20 · AI
Integration 15 · UX 15): AegisOps 23+23+18+14+14 = **92**; Al límite
22+23+19+11+12 = 87; ChartLock 20+24+16+12+13 = 85. **#1 by +5** (AI
Integration is our widest margin: autonomous agent loop vs analytics tools).

Compensation math (Technical −1 vs ChartLock): UX +2 and Presentation +1
over ChartLock repay it 3×; vs Al límite, Innovation +1 and UX +3 repay
Presentation −1 four times over. No criterion is lost without a named,
larger repayment.

## Zyrelyx Global AI (Architecture 35 · Innovation 25 · Utility 25 · Demo 15)

| Criterion | AegisOps | AegisPR | GuardRail Live | Verdict |
|---|---:|---:|---:|---|
| Technical Architecture (35) | **32** | 31 | 30 | #1 — probe DAG → planner → act → verify → drift, traces + SARIF + CI; AegisPR's multi-agent PR pipeline is deep but static |
| Innovation (25) | **23** | 21 | 22 | #1 — live runtime probing + re-probe verification + drift; unique axis in a 10-competitor security field |
| Real-World Utility (25) | **23** | 22 | 21 | #1 — 14 real-site evals, apply-ready patch/configs, zero-setup; AegisPR's real PRs are strong but repo-bound |
| Execution & Demo Clarity (15) | **14** | 12 | **14** | tied-#1 — GuardRail's SaaS polish vs our 19s Judge Mode + judge-chosen URL |
| **Total** | **92** | 86 | 87 | **#1 by +5 / +6** |

Every Zyrelyx criterion is #1 or tied-#1. The one honest field advantage we
do not match — AegisPR's real merged PRs to public repos — is compensated
in Utility by 14 real-target evals and downloadable apply-ready artifacts,
and in Architecture by the verify+drift loop AegisPR lacks.

## What would still beat us (honest)
- A competitor shipping live re-probe verification + drift before Dec 26/31
  would erase our widest margins. None surveyed has either.
- ChartLock/Gatekeeper-scale test counts (300+) remain a raw-rigor edge; our
  32 tests are probe-paired and claim-mapped, but a judge weighting test
  volume alone could still prefer them on that single axis — repaid above.

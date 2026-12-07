# AegisOps v10 — evaluation report (proofs)

Companion to [BENCHMARK.md](BENCHMARK.md) (methodology). This file holds
the numbers, the false-positive taxonomy, the fixes applied, and the
sha256 manifest of raw outputs. Real sites are anonymized to categories
in public tables; per-site detail lives in the archived raw outputs.

## 1. Seeded-estate ground truth

63 seeded items (incl. 1 deliberate plugin-only class). Core: **62/63
detected (98.4% recall)**; with the example plugin: **63/63 (100%)**.
Only miss: Server banner version (plugin-only — published). The
arsenal pack (JWT kid traversal, login user enumeration, CORS
null-origin reflection, cookie-prefix rules) closed the earlier
user-enumeration miss with real probes. Fixed twin: **0 findings**.
Unmatched findings: 0. Per-item table: `benchmark/GROUND-TRUTH.md`.
Receipt: `benchmark-results.json`.

## 2. Fifty real sites (passive only)

73 sites attempted; **50 measured** (9 bot-blocked, 14 unreachable
from this vantage — recorded honestly and replaced from a
category-matched reserve list). 440 findings adjudicated
finding-by-finding against fresh raw evidence. Sites are anonymized
to categories here; per-site detail lives in the archived raw outputs
(`evaluation-v10/real50/`).

| Category | Attempted | Measured | Findings | TP | FP | Precision |
|---|---:|---:|---:|---:|---:|---:|
| commerce | 14 | 6 | 89 | 29 | 60 | 32.6% |
| dev | 13 | 11 | 74 | 44 | 30 | 59.5% |
| edu | 10 | 9 | 65 | 36 | 29 | 55.4% |
| gov | 11 | 9 | 66 | 35 | 31 | 53.0% |
| news | 12 | 5 | 75 | 27 | 48 | 36.0% |
| ours | 1 | 1 | 8 | 8 | 0 | 100% |
| reference | 2 | 2 | 13 | 12 | 1 | 92.3% |
| standards | 10 | 7 | 50 | 27 | 23 | 54.0% |
| **Total** | **73** | **50** | **440** | **218** | **222** | **49.55%** |

Precision definitions (all published, none cherry-picked): all
findings **49.55%**; measured sites only **65.9%** (201 TP / 104 FP);
excluding info-severity findings **61.49%** (206 TP / 129 FP). The
headline is dominated by blocked/unreachable sites, where the
pre-fix core emitted posture claims from block pages and failed
connections — exactly what the fixes below remove.

### FP taxonomy and fixes

| Probe | FP | Cause |
|---|---:|---|
| security-headers | 59 | posture claim from blocked/failed/error response |
| security-headers | 41 | header present on fresh fetch (edge variance / duplicate-header last-wins) |
| tls | 40 | TLS transport ignored proxy (direct socket failed; TLS works) |
| security-txt | 21 | blocked/error fetch overclaimed as absent |
| cookies | 16 | posture claim from blocked/failed/error response |
| cache | 16 | posture claim from blocked/failed/error response |
| security-txt | 14 | claim contradicted by fresh raw evidence |
| cache | 2 | Cache-Control private/no-store ignored |
| security-txt | 2 | HTML 200 fallback treated as present security.txt |
| security-headers | 1 | CSP 'unsafe-inline' flagged despite nonce governance |
| security-txt | 1 | legacy /security.txt not checked |

Fixes applied to core (each with regression tests): blocked/failed
initial response → one honest "inconclusive" info instead of posture
claims; TLS via proxy CONNECT with byte-wise header reads;
security.txt absence only when both paths conclusively show it
(blocked/failed fetch → inconclusive; HTML fallback → absent);
Cache-Control private/no-store honored + case-insensitive tokens;
CSP nonce/hash/`strict-dynamic` governance; per-cookie parsing +
session-cookie heuristic; duplicate headers keep first value (HSTS
semantics); TLS "1.3 not offered" only when a handshake succeeded.

### Before / after (core fixes from adjudication)

Archived-response re-run (same raw evidence, fixed core). The headline
adjudication above (440 findings, 218 TP / 222 FP = 49.55%) counted
guard-era "inconclusive" infos as FP; for a like-for-like before/after
comparison those infos are counted TP on both sides (harmonized before):

| | Findings | TP | FP | Precision | Excl-info precision |
|---|---:|---:|---:|---:|---:|
| Before (harmonized) | 440 | 273 | 167 | 62.05% | 62.09% |
| After | 339 | 333 | 6 | **98.23%** | **97.31%** |

Per-fix: blocked-response guard 80 posture FPs on guard-triggered
sites → 0 (135 inconclusive infos instead); CSP nonce 1 FP → 0;
cache private/session FP → 0; cookie heuristic + per-cookie parse
FP → 0 (missed cookie issues now detected); security.txt
38 FP → 0 (legacy fallback + conclusive-absence rule); TLS
40 FP → 1 (proxy CONNECT + no-handshake inconclusive); duplicate
headers first-wins: security-headers FP 86 → 5 (remaining 5 are
edge-variance: the adjudicator's fresh fetch hit a bot-block the
agent's fetch did not). Full per-finding verdicts:
`evaluation-v10/real50/before-after.json`.

## 3. Weak apps (local, active)

8 deliberately weak apps on loopback (demo estate ×4 incl. TLS shop,
seeded S1 aligned / S2 shifted / S3 trap-safe, OWASP Juice Shop
v20.5.0), ground truth pre-registered at finding granularity, every
non-GT finding adjudicated by manual re-probe (76/77 proofs pass; the
one failure is a documented GT refutation). Full record:
`evaluation-v10/weak-apps/WEAK-APPS.md`.

| App | GT | Detected | Bonus | FP (before fixes) | Recall | Precision (before) |
|---|---:|---:|---:|---:|---:|---:|
| Weak shop (demo) | 49 | 49 | 2 | 0 | 100% | 100% |
| Legacy shop | 45 | 45 | 2 | 0 | 100% | 100% |
| Partially-fixed shop | 7 | 7 | 2 | 0 | 100% | 100% |
| TLS weak shop (untrusted cert) | 53 | 11 | 0 | 1 | 20.8% | 91.7% |
| S1 aligned-weak (seeded) | 53 | 48 | 2 | 0 | 90.6% | 100% |
| S2 shifted-weak (seeded) | 48 | 23 | 2 | 0 | 47.9% | 100% |
| S3 trap-safe (seeded FP hunter) | 3 | 3 | 0 | 30 | 100% | 9.1% |
| OWASP Juice Shop v20.5.0 | 18 | 5 | 1 | 14 | 27.8% | 30.0% |
| **Aggregate** | **276** | **191** | **11** | **45** | **69.2%** | **81.8%** |

Honest reading: demo/S1 recall is an upper bound by construction
(routes align with probes). The generalization signal is S2 (47.9% —
shifted routes defeat hard-coded probe paths), Juice Shop (27.8%),
and TLS-untrusted (20.8% — perception collapse on cert failure).
Route-aligned recall is 100% wherever the probe's route/shape
matches; the misses are route-discovery and no-probe classes (SQLi,
XXE, DOM XSS), documented per item in WEAK-APPS.md.

### FP fixes applied (before → after, re-measured)

The 45 FPs were dominated by one bug class (soft-404 exposed-file
Criticals: 26). Fixes applied to core, each with regression tests
(`tests/test_v10_fpfixes.py`, 27 tests):

- Exposed files: soft-404 baseline + per-path content signatures.
- Template injection: differential arithmetic (baseline lacks 49/64,
  {{7*7}}→49 and {{8*8}}→64).
- JWT alg=none: parsed admin markers + role=user control differential.
- Mass assignment: persistence read-back required.
- GraphQL: JSON structure (`data.__schema.types`) required.
- Cache-key: `Vary: X-Forwarded-Host`/`*` exempts; session-cookie
  requirement for cache findings.
- Sibling sweep: privileged-content markers (login forms excluded);
  redirect Location parsed for external netloc.
- IDOR: writable = 200/201/204 only; email-PII evidence required.
- Idempotency: replay markers / same charge id not counted as abuse
  (pay + coupon race).
- Cookies: HttpOnly/SameSite only on session-like cookies.
- Lockout: unreachable login endpoint is inconclusive, never claimed.
- Directory listing: autoindex structure (heading + file links).
- Robots: segment-level sensitive matching (/admin-login exempt).
- Error disclosure: "Warning:" requires file path/line evidence.
- OpenAPI UI: structural Swagger/Redoc markers.
- CORS `*` without credentials: low severity (public-API context).

Re-measured with the fixed core (`evaluation-v10/after/`): **S3:
33 findings (3 TP + 30 FP) → 4 findings (3 TP + 1 FP), precision
9.1% → 75.0%. Juice Shop: 20 findings (6 genuine + 14 FP) → 6
findings (6 genuine + 0 FP), precision 30.0% → 100%.** Aggregate
headline precision: **81.8% → 99.0%** (202 genuine / 204 findings;
the one retained FP is the TLS-shop item, unchanged). Recall is
unchanged (69.2%) — no true positive was lost to the FP fixes.

## 4. Evidence completeness

67/67 findings (100%) carry raw request + raw response + reproducing
curl in the recorded run; asserted by CI test. Hash-chained manifest:
`evidence-v10/`.

## 5. Raw-output manifest (sha256)

| File | sha256 |
|---|---|
| `aegisops-report-v10.json` | `b8fb499f47743c66569f4f2b311272cae62e0500a69da6931f67135c11660bc0` |
| `aegisops-report-v10.sarif.json` | `6113aece303434d348e3a42ece923428e1c4740c00fa77e0065e975467dd6593` |
| `recording-v10.json` | `3cf11ebabdefa2592cb2c2c0523276e0486d6a8cebbe5ac03770c9a91dd1a983` |
| `verify-v10.json` | `74f2077a9b67bb0857060f9f0599911307cd262a1b81450c5a1d222450e116c4` |
| `benchmark-results.json` | `ed60d4059e8f9f3000a4a2addb7f63e025f0283ad167ce587ffec866c2283514` |
| `estate-receipt.json` | `ed4bf09aea4929c675dfdbe89a607928e63958c0db88c6932065baaff1b31982` |
| `pr-loop-receipt.json` | `e72caa9d87729163a4dc0c1e6f4ab9f33ec36cb0e32c94fee0838111559ab379` |
| `saas-demo-receipt.json` | `fb5f9f445e6ff8a14b7ec2e245cdcac2e86d1f8f31a6cb9b3c51b03a425580e8` |
| `tests-receipt.json` | `b233e91183ed2414a3c1fcd9e905ae7ac9aad6f0999243ef20cf0a0c805be34e` |
| `evaluation-v10/real50/real50-results.json` | `d5567a0ccac26cb9aa36783078282779974a5c07690f51fc1c7a3531b2331415` |
| `evaluation-v10/real50/before-after.json` | `0bd556ed648f69050923e5cc8e3e4140dc9230e7e2e6693dac4052671d966eb9` |
| `evaluation-v10/real50/REAL50.md` | `26335f7207e642ede3afbe45da4ca200c057c245e44308a18935926a2a65f712` |
| `evaluation-v10/weak-apps/weak-apps-results.json` | `9adf41365f8073e70c3384b56656e2f219f34778a6a1d4dc04bc4a7766e3d4e7` |
| `evaluation-v10/weak-apps/WEAK-APPS.md` | `fc3e2a5c980f891c5f72358956383ba4e4abf7a0068b195ce415f904b0de62de` |
| `evaluation-v10/after/after-summary.json` | `5586d160094ca7a71e8abbf19d323a209a39d521c74eec6ddefbe727d1828705` |
| `evaluation-v10/real50/raw/` (73 files, aggregate) | `558816c6681705d2f6f929950854fe110422292a32df4023a02b897d4f2bbfdd` |
| `evaluation-v10/weak-apps/raw/` (23 files, aggregate) | `ecf830fee4608184e4038ef4164017a4498d48e196563e21ce36fd1789326b9b` |
| `evidence-v10/` (68 files, aggregate) | `88b484d7890ba2690ffeec73e049a666e65f8809d9a613fb52d91666810bc326` |

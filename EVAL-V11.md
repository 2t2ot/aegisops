# AegisOps v11 evaluation — weak-apps re-run + real-50 precision

Date: 2026-12-07 (evening session). Core: live v11 `aegisops/` (route
discovery, 8 new probe classes, TLS unverified-retry transport).
Method identical to EVAL-V10.md Track B: full active mode, seed 42,
parallel 1, loopback only, pre-registered GT (276 items), every
non-GT finding adjudicated with rationale in
`evaluation-v11/weak-apps/analyze.py`. GT denominator unchanged from
v10; five items reclassified from "no-probe" to coverable because v11
adds their probe classes (S1-49 SQLi, S1-51 XXE, S2-46 SQLi, S2-48
XXE, J24 SQLi). DVGA was not re-run: its pinned 2022-era dependencies
no longer build on Python 3.12 after the VM replacement; v10 DVGA
numbers stand as historical and DVGA is excluded from both headlines
(it was excluded from the v10 headline aggregate too).

## Headline

| Metric | v10 | v11 |
|---|---|---|
| Weak-apps recall (276 GT) | 69.2% (191/276) | **85.5% (236/276)** |
| Weak-apps precision | 99.0% | **99.6% (265 TP / 1 FP)** |
| Real-50 precision (archived replay) | 98.23% (333/6) | **98.23% (333/6)** |
| Test suite | 1,048 | **1,133+ (see V11-NOTES)** |
| Evidence completeness | 100% | **100% (67/67)** |
| Benchmark (seeded estate) | 62/63 core | **62/63 core, 63/63 plugin, 0 FP fixed** |

## Per-app (v11)

| App | GT | Detected | Bonus | FP | Recall | v10 recall |
|---|---|---|---|---|---|---|
| weak-shop | 49 | 49 | 6 | 0 | 100% | 100% |
| legacy-shop | 45 | 45 | 6 | 0 | 100% | 100% |
| partially-fixed | 7 | 7 | 2 | 0 | 100% | 100% |
| tls-weak-shop (untrusted cert) | 53 | 49 | 6 | 0 | **92.4%** | 20.8% |
| s1-aligned | 53 | 50 | 4 | 0 | **94.3%** | 88.7% |
| s2-shifted | 48 | 27 | 4 | 0 | **56.2%** | 47.9% |
| s3-trap | 3 | 3 | 0 | 1 | 100% (prec 75%) | 100% (prec 75%→) |
| juice-shop | 18 | 6 | 1 | 0 | **33.3%** | 27.8% |

Fixed twins: 0 findings on every fixed twin except the TLS fixed
twins, whose only findings are 2 genuine residuals (10-day
self-signed demo certificate). The v10 TLS-fixed-untrusted FP storm
(10 FPs from TLS-blocked observation) is gone: 0 FPs.

## What moved, and why

- **TLS-untrusted 20.8% → 92.4%.** Root cause in v10: every request
  died at certificate verification, so HTTP-layer probes observed
  nothing. v11 retries once over an unverified context on cert-verify
  failure and marks the exchange (`X-AegisOps-TLS-Unverified-Retry`);
  the TLS probe still reports the certificate failure itself.
  Remaining misses: W20/W29/W32 (open-redirect/SSRF/sibling legs that
  need the weak shop's http:// behaviors) and T52 (deprecated-TLS
  matrix leg).
- **SQLi class (new).** Confirmed critical on S1 (`/api/search?q=`,
  error + boolean differential) and Juice Shop
  (`/rest/products/search?q=`). The Juice confirmation required
  string-closing boolean pairs: comment termination unbalances
  parenthesized queries (`SQLITE_ERROR: incomplete input`), and the
  LIKE pair must end `%'='` so the template's trailing `%'`
  completes an equality. S2-46 (numeric concat `/api/items?id=`)
  remains missed — the route is published nowhere S2 exposes; the
  numeric pair itself is unit-proven.
- **XXE class (new).** Critical on S1 `/api/xml` and S2 `/soap` via
  file-read proof (`file:///etc/os-release` content reflected;
  content never echoed into evidence) after the loopback-canary leg.
  Fixed twins silent.
- **Route discovery.** S2 47.9% → 56.2%: gains are S2-24
  (`/private/keys.txt` via robots-advertised dir + secret-filename
  probing), S2-43 (`/internal/metrics`), S2-44 (`/api/spec.json`),
  S2-48 (XXE). The remaining S2 class-only misses (`/find`, `/out`,
  `/hello`, workflow routes) are published in no source S2 exposes —
  no links, no JS strings, no sitemap, empty OpenAPI operations.
  That is the honest ceiling of published-source discovery; closing
  it needs wordlist route fuzzing, which is a different noise/consent
  tradeoff and was not added silently.
- **Juice Shop 27.8% → 33.3%.** Gain: J24 SQLi confirmed. Discovery
  now harvests 147 JS routes (relative `rest/…` paths and
  `${host}/…` template paths included) and prioritizes parameterized
  API routes under the cap. Remaining misses are authenticated /
  business-logic classes (basket IDOR, admin mass-assignment, JWT
  key confusion, login-bypass SQLi via POST) and J02 DOM XSS, whose
  source→sink flow lives in Angular internals the conservative
  static scan does not claim.
- **S3 trap precision held at 75%** (1 FP: wildcard-CORS low on a
  public read-only API, adjudicated FP in v10 too; suppressing it
  would lose the genuine Juice J19 detection).

## Real-50 precision

Archived-response replay with the v11 core reproduces the v10
after-fix numbers exactly: **98.23% (333 TP / 6 FP)**. This is
expected and stated plainly: the passive probe logic did not change
in v11, and archived replay bypasses the transport layer where the
TLS-retry fix lives. The transport fix is measured where it can be —
the weak-apps TLS runs above. A live 50-site re-scan was not run in
this session (archived replay is the pre-registered method).

## Honest limits

- S2-style targets that publish no route inventory cap discovery
  recall; wordlist fuzzing is future work, not claimed here.
- SQLi probe is GET-parameter based; POST-body injection (J01) is
  out of scope for this version.
- DOM-XSS detection is a conservative source→sink scan; framework
  dataflow (Angular/React) is not modeled.
- DVGA not re-run (dependency rot, above).

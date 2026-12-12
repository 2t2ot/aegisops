# AegisOps evaluation — Dec 7, 2026

Method: full 26-probe suite on our own loopback targets; **passive mode**
(one GET for header/cookie/cache posture + `security.txt` + TLS handshake)
on public targets. No vulnerability probing of third-party systems.
Runtime is wall-clock for the agent run. Verify rate exists only where a
remediated deployment was re-probed.

| Target | Mode | Score | C | H | M | L | I | Total | Verify (resolved/open/new) | Runtime |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|---:|
| Bundled weak shop (loopback, ours) | full | 13 | 7 | 13 | 11 | 7 | 0 | 38 | 38/0/0 | 0.63s |
| Bundled fixed twin (loopback, ours) | full | 100 | 0 | 0 | 0 | 0 | 0 | 0 | — | 0.32s |
| example.com | passive | 82 | 0 | 1 | 2 | 4 | 1 | 8 | — | 4.54s |
| Wikipedia | passive | 82 | 0 | 1 | 2 | 4 | 1 | 8 | — | 8.62s |
| Python.org | passive | 89 | 0 | 1 | 0 | 3 | 1 | 5 | — | 8.59s |
| MDN Web Docs | passive | 98 | 0 | 0 | 0 | 2 | 1 | 3 | — | 9.95s |
| AegisOps demo site (ours) | passive | 85 | 0 | 1 | 1 | 4 | 1 | 7 | — | 5.67s |
| GitHub | passive | 96 | 0 | 0 | 1 | 1 | 1 | 3 | — | 9.25s |
| Cloudflare | passive | 90 | 0 | 0 | 3 | 1 | 1 | 5 | — | 4.62s |
| Mozilla | passive | 99 | 0 | 0 | 0 | 1 | 1 | 2 | — | 7.12s |
| Apache Software Foundation | passive | 94 | 0 | 0 | 1 | 3 | 1 | 5 | — | 7.78s |
| Node.js | passive | 86 | 0 | 1 | 1 | 3 | 1 | 6 | — | 10.8s |
| W3C | passive | 91 | 0 | 0 | 2 | 3 | 1 | 6 | — | 5.92s |
| GNU | passive | 89 | 0 | 1 | 0 | 3 | 1 | 5 | — | 7.98s |
| ICANN | passive | 97 | 0 | 0 | 0 | 3 | 1 | 4 | — | 7.18s |
| PHP.net | passive | 90 | 0 | 1 | 0 | 2 | 1 | 4 | — | 5.86s |

## Notes

- **Bundled weak shop (loopback, ours)** (http://127.0.0.1:18785): Verify = re-probe of the remediated twin (same run).
- **Bundled fixed twin (loopback, ours)** (http://127.0.0.1:18786): Post-remediation deployment.
- **example.com** (https://example.com): Posture snapshot; no remediation applied, so no verify rate.
- **Wikipedia** (https://www.wikipedia.org): Posture snapshot; no remediation applied, so no verify rate.
- **Python.org** (https://www.python.org): Posture snapshot; no remediation applied, so no verify rate.
- **MDN Web Docs** (https://developer.mozilla.org): Posture snapshot; no remediation applied, so no verify rate.
- **AegisOps demo site (ours)** (https://2t2ot.github.io/aegisops/): Posture snapshot; no remediation applied, so no verify rate.
- **GitHub** (https://github.com): Posture snapshot; no remediation applied, so no verify rate.
- **Cloudflare** (https://www.cloudflare.com): Posture snapshot; no remediation applied, so no verify rate.
- **Mozilla** (https://www.mozilla.org): Posture snapshot; no remediation applied, so no verify rate.
- **Apache Software Foundation** (https://www.apache.org): Posture snapshot; no remediation applied, so no verify rate.
- **Node.js** (https://nodejs.org): Posture snapshot; no remediation applied, so no verify rate.
- **W3C** (https://www.w3.org): Posture snapshot; no remediation applied, so no verify rate.
- **GNU** (https://www.gnu.org): Posture snapshot; no remediation applied, so no verify rate.
- **ICANN** (https://www.icann.org): Posture snapshot; no remediation applied, so no verify rate.
- **PHP.net** (https://www.php.net): Posture snapshot; no remediation applied, so no verify rate.

## Claim → evidence

| Claim | Evidence |
|---|---|
| 43 findings (7C/18H/11M/7L) on the weak demo incl. 5 OSV dependency advisories | `aegisops-report-v9.json` (recorded run, Dec 7) + `tests/test_agent.py::test_weak_target_findings` |
| 26 probes (13 base + 7 v8 + 6 v9 detectors), OWASP/CWE-mapped | `aegisops/tools.py` + `aegisops/owasp.py`; per-detector tests in `tests/test_v8_detectors.py` + `tests/test_v9_detectors.py` |
| Verify loop 38 resolved / 5 open (dependency advisories) / 0 new | `aegisops-report-v9.json` verify block; `tests/test_agent.py::test_verify_against_fixed_target` |
| Drift monitoring catches seeded change (XSS fixed, /.aws/credentials exposed) | `demo/run_drift.py` → `drift-report.md` |
| 14 real public targets measured passively | eval table above (passive mode; no third-party probing) |
| Fixed target scores 100/100 | `tests/test_agent.py::test_fixed_target_is_clean`; eval row above |
| SARIF 2.1.0 export is structurally valid | `aegisops/sarif.py::validate_sarif` + `tests/test_v9.py::test_sarif_structure_and_crossrefs` |
| Downloadable remediation files (.patch/configs) | `aegisops/agent.py::build_downloadable_artifacts` + `tests/test_v9.py::test_downloadable_artifacts_generated_and_written` |
| Passive mode never probes third parties | `tests/test_v9.py::test_passive_mode_excludes_intrusive_checks` |
| Interactive demo never fakes live results | `static-demo/index.html` labels recorded vs live/CORS-limited checks; `tests/test_v9.py::test_demo_labels_recorded_vs_live` |
| Zero third-party dependencies | stdlib-only imports across `aegisops/` (`grep -r "^import\|^from" aegisops/`) |

## Limitations (honest)

- Passive public-target rows measure header/TLS/cookie posture only; they
  say nothing about those sites' application-layer security.
- Full-suite detectors probe conventional route shapes (`/api/orders/{id}`,
  `/fetch`, `/greet`, `/admin`, `/go`, `/api/coupons/redeem`). Real estates
  need route discovery (crawling/OpenAPI import) before every check fires.
- The race detector uses 4 barrier-synchronized threads and a fresh coupon
  per run; it proves the class, it is not a calibrated race harness.
- SSRF detection proves loopback read-back; redirect-to-internal and
  DNS-rebinding variants are not yet covered.
- Dependency findings depend on OSV reachability; when OSV is unreachable
  the agent reports `OSV lookup unavailable` instead of guessing.
- Browser demo live checks are bounded by CORS: cross-origin responses
  expose only safelisted headers, so header findings require the local
  agent run (labeled as such in the UI).

_Generated by `demo/run_eval.py`. Re-run to refresh._

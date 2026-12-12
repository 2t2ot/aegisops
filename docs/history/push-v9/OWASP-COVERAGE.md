# OWASP Top 10 (2021) coverage — AegisOps v9

| OWASP Top 10 (2021) | Probes | Findings (recorded v9 run) | CWE |
|---|---:|---:|---|
| A01:2021 Broken Access Control | 5 | 6 | CWE-22, CWE-601, CWE-862, CWE-915 |
| A02:2021 Cryptographic Failures | 1 | 0 |  |
| A03:2021 Injection | 2 | 2 | CWE-1336, CWE-79 |
| A04:2021 Insecure Design | 4 | 7 | CWE-362, CWE-444, CWE-525, CWE-841 |
| A05:2021 Security Misconfiguration | 8 | 17 | CWE-1059, CWE-200, CWE-538, CWE-548, CWE-693, CWE-942 |
| A06:2021 Vulnerable and Outdated Components | 1 | 5 | CWE-1104 |
| A07:2021 Identification and Authentication Failures | 3 | 4 | CWE-347, CWE-614, CWE-640 |
| A08:2021 Software and Data Integrity Failures | 1 | 1 | CWE-502 |
| A10:2021 Server-Side Request Forgery | 1 | 1 | CWE-918 |
| **Total** | **26** | **43** | |

Coverage: 26 probes across 9 OWASP categories; the recorded weak-target run produced findings in 8 of them. Every finding in `aegisops-report-v9.json` and the SARIF export carries its OWASP category + CWE.

Probe→category mapping lives in `aegisops/owasp.py`; every finding in the JSON report, SARIF export, and demo carries its OWASP category + CWE id. Coverage is mechanical, not marketing: `tests/test_v9.py` asserts every recorded finding is annotated and the probe counts sum to 26.

Honest gaps: **A09:2021 Security Logging and Monitoring Failures** has no black-box probe (log pipelines are not observable from outside); AegisOps partially compensates with drift monitoring (scheduled re-probe diffs = external monitoring). **A02** produced 0 findings on the loopback HTTP demo (TLS probe needs an HTTPS target; it fires on the passive real-target eval where applicable).

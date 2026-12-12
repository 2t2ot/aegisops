# Independent benchmark — AegisOps vs Nuclei (local loopback labs)

Run: 2026-12-12 ~02:37–03:00 UTC, VM loopback only (127.0.0.1), no external
targets, no real data. Reproduce: `bash scripts/run_benchmark.sh webgoat`
(jar in `targets/`, see hashes). Raw outputs + SHA256SUMS in `raw/`.
Tools: AegisOps (this repo, `--deep --seed 42`, authz-file loopback lab),
Nuclei v3.11.1, templates v10.5.3 (14,158 installed; subset below).

**No recall claim is made**: no ground-truth enumeration of these apps'
vulnerabilities was performed, so counts below are findings, not coverage.

## Losses first

### Where AegisOps missed (WebGoat, unauthenticated)
- **All lesson vulnerabilities behind authentication** (SQLi, XSS, XXE, JWT,
  access-control lessons, etc.): the run was unauthenticated, discovered
  only **3 routes**, and reported **0** injection/auth findings. This is the
  single biggest gap in this run — deep mode without an auth profile sees
  the login wall, not the app.
- 4 of its 7 findings are low-severity hygiene (missing Permissions-Policy /
  Referrer-Policy, no correlation id, no security.txt) and 2 are header
  findings (CSP high, HSTS medium — HSTS on a loopback HTTP lab is arguably
  noise). Only **1 of 7** is an exploitable exposure.
- Runtime 112s for 1 unauthenticated target.

### Where Nuclei missed (WebGoat, same URL)
- **0 matches** in 525s with 6,516 templates loaded
  (`-tags cve,misconfig,exposure,default-login -severity low,medium,high,critical`,
  `-ni` no interactsh, rate-limit 50). Only 174 HTTP connections made —
  most templates did not fire requests against this target/path.
- Specifically missed the unauthenticated **`/WebGoat/actuator/env`**
  exposure that AegisOps flagged critical and we manually verified
  (HTTP 200, JSON property sources incl. system properties). Likely cause:
  actuator templates probe root paths (`/actuator/env`), not the
  `/WebGoat/` context prefix. Path-prefixed apps are a Nuclei blind spot
  in this configuration.
- Also reported none of the missing-header findings (header templates are
  mostly `info` severity, excluded by our `low+` filter — configuration
  choice, disclosed).

### Targets that could not run (exact blockers, no numbers invented)
| Target | Blocker |
|---|---|
| Juice Shop 20.5.0 | Release tarball downloaded complete (62,722,709 B, sha256 `555199de…`), but extraction hit VM **EDQUOT** at 6,480 / 17,995 files (187 MB extracted). Partial tree + tarball deleted to restore quota. Needs ~18k-file headroom. |
| DVWA | Clone fetched, then flagged by an execution-risk check; **not run** pending explicit human go-ahead. Clone deleted (quota). |
| NodeGoat | Requires MongoDB; no `mongod` on VM, no Docker. `npm install` file count would also exceed quota (cf. Juice Shop). Not attempted. |
| crAPI | Docker multi-service only; no Docker on VM. Not attempted. |
| ZAP | Present in `~/tools/bin` but heavy (JVM + add-ons) under current RAM/quota pressure; skipped, not attempted. |

VM quota note: home is under a binding quota (EDQUOT) despite 38 GB free on
disk — WebGoat 2025.3 jar (149 MB) truncated at ~115 MB twice; 2023.4 jar
(101,947,142 B, sha256 `db37949d…`) fit and was used. Version choice was
quota-driven, disclosed here. Jar deleted after the run to free quota;
re-download per script header.

## Results (the one completed side-by-side)

### WebGoat 2023.4 — http://127.0.0.1:8080/WebGoat/ (unauthenticated)
| | AegisOps deep | Nuclei (subset above) |
|---|---|---|
| Findings | **7** (1 critical, 1 high, 1 medium, 4 low) | **0** |
| Runtime | 112 s | 525 s (scan completed, 174 HTTP conns) |
| Overlap | — | none (Nuclei empty set) |
| Unique | actuator/env exposure (verified TP), CSP, HSTS, Permissions-Policy, Referrer-Policy, correlation-id, security.txt | — |

AegisOps findings verbatim: critical exposed-files `/actuator/env`;
high missing CSP; medium missing HSTS; low missing Permissions-Policy,
missing Referrer-Policy, no request-correlation id, no security.txt.
Posture score 69/100. Raw: `raw/webgoat-aegisops.json` (sha256 `a8b73cd1…`),
`raw/webgoat-nuclei.jsonl` (empty, sha256 `e3b0c442…`).

Fairness notes: unauthenticated-only handicaps both tools (WebGoat's real
vulns are post-auth); Nuclei severity floor `low+` excluded its info-level
header templates; AegisOps deep mode is its active mode, Nuclei subset is
tag-filtered, not the full 14k template set. A fairer rematch: authenticated
profiles for both, Nuclei `-severity info+` or full templates, root-path
target (Juice Shop) once file quota allows.

## Artifacts
- `scripts/run_benchmark.sh` — reproducible runner (known wart: pid-file
  write failed once under EDQUOT; server was killed manually, ports verified free).
- `scripts/authz-loopback.json` — loopback-lab authorization context.
- `raw/` — aegisops json/log/time, nuclei jsonl/log, runner log, server log
  (tail), juice-extract.err, target-hashes.txt, SHA256SUMS.txt.
- Total wall time ≈ 23 min including downloads and failed installs.

## Authenticated rerun attempt (Dec 12, Claude-loop round 1)

WebGoat 2023.4 jar re-downloaded and booted on loopback; registration
via /register.mvc returned validation errors for every credential shape
tried (form fields are JS-submitted; session-bound), so no authenticated
session could be established from the harness. Authenticated IDOR-lesson
confirmation therefore remains NOT DONE — recorded as a blocker, not a
result. Jar deleted after the attempt (quota). The verifier itself is
covered by tests/test_importers_round1.py against a loopback double.

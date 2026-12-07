# AegisOps — Autonomous Security-Posture Agent

![Python](https://img.shields.io/badge/Python-stdlib%20only-blue)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![Tests](https://img.shields.io/badge/tests-unittest-success)

**AegisOps turns one URL into a prioritized security fix plan — then proves what actually closed.**

- **Live demo:** https://2t2ot.github.io/aegisops/
- **Repository:** https://github.com/2t2ot/aegisops
- **Demo video:** https://youtu.be/y2BTcwhJQDo

AegisOps is not another scanner that dumps findings and stops. It runs a closed
agent loop:

```text
PERCEIVE → PLAN → ACT → VERIFY
```

1. **Perceive** — probe the target with real HTTP/TLS/OSV checks.
2. **Plan** — deduplicate and rank findings by severity, exposure, and recurrence.
3. **Act** — generate GitHub issue drafts, nginx/Apache hardening snippets, and a
   prioritized fix plan with retest commands.
4. **Verify** — re-perceive the fixed deployment and report resolved, still-open,
   and newly introduced findings.

The deterministic planner works offline with no API key. An LLM can be layered
on later for explanation and re-ranking, but the agent never depends on one to
be useful or safe.

## Verified demo result

The bundled demo runs against an intentionally weak loopback shop, checks two
known-vulnerable npm dependencies against the live OSV database, generates
remediation artifacts, then verifies the remediated twin.

| Metric | Result |
|---|---:|
| Posture score (weak target) | **13/100** |
| Findings | **33** |
| Critical findings | **6** |
| High findings | **8** |
| Medium findings | **11** |
| Low findings | **7** |
| Info findings | **1** |
| Remediation artifacts | **22** |
| GitHub issue drafts | **14** |
| Verify loop: resolved | **32** |
| Verify loop: still open | **1 (OSV lookup unavailable)** |
| Verify loop: newly introduced | **0** |
| Tests | **14 green** |

The one still-open item is honest: OSV was unreachable from the build
environment, so AegisOps reports "OSV lookup unavailable" instead of inventing
dependency results. Re-run with network access and the dependency findings
populate. Every web finding — including all seven v8 detectors — resolves on
the fixed target.

The six critical findings:

- `/.env`, `/.git/config`, `/server-status`, `/actuator/env` publicly reachable
- SSRF: the URL-fetch endpoint reads an internal service (guard fail-open)
- Unauthenticated IDOR: sequential order objects readable and writable, with
  email PII

**v8 detectors** (each fires on the weak target, stays silent on the fixed
one, and ships with a regression test): SSRF guard fail-open, IDOR/BAC
matrix, cache-key poisoning (unkeyed `X-Forwarded-Host` + missing `Vary`),
spurious state transitions (cancel-after-ship, double-pay, negative
quantity), race/idempotency (single-use coupon redeemed concurrently),
template injection, and incomplete-fix sibling sweeps (`/admin` guarded,
`/admin/` open; `//` redirect bypass).

## Quickstart

Clone and run the complete demo:

```bash
git clone https://github.com/2t2ot/aegisops.git
cd aegisops
python3 demo/run_demo.py
```

That writes:

- `aegisops-report-v8.json`
- `aegisops-report-v8.md`
- `aegisops-report-v8.html`

Run the test suite:

```bash
python3 -m unittest discover -s tests -v
```

## Run the dashboard

Start the intentionally weak demo target in one terminal:

```bash
python3 demo/target_server.py
```

Start the AegisOps dashboard in another terminal:

```bash
python3 -m aegisops.server
```

Open http://127.0.0.1:8790 and run the agent against
`http://127.0.0.1:8765`.

To inspect the remediated twin used by the verify loop:

```bash
python3 demo/fixed_target_server.py
```

The fixed target listens on `http://127.0.0.1:8766`.

## CLI usage

Run against one target and write JSON by default:

```bash
python3 -m aegisops.agent http://127.0.0.1:8765
```

Include dependency auditing from the bundled demo manifest:

```bash
python3 -m aegisops.agent http://127.0.0.1:8765 demo/package.json
```

Write a Markdown report:

```bash
python3 -m aegisops.agent http://127.0.0.1:8765 demo/package.json --format md
```

Write a standalone HTML report:

```bash
python3 -m aegisops.agent http://127.0.0.1:8765 demo/package.json --format html
```

Use AegisOps as a CI gate. This exits with status `1` when a high-or-worse
finding is present:

```bash
python3 -m aegisops.agent http://127.0.0.1:8765 demo/package.json --fail-on high
```

Run targets from a file:

```bash
python3 -m aegisops.agent --targets demo/targets.txt demo/package.json --format md
```

Python dependency manifests are also supported:

```bash
python3 -m aegisops.agent http://127.0.0.1:8765 requirements.txt --format md
```

## Architecture

```text
Targets + dependency manifests
              │
              ▼
┌──────────────────────────────────────────────────────────────┐
│ PERCEIVE                                                     │
│ HTTP/TLS probes · exposed-path checks · cookie/CORS analysis │
│ reflection + redirect canaries · OSV dependency lookup       │
└──────────────────────────────────────────────────────────────┘
              │
              ▼
┌──────────────────────────────────────────────────────────────┐
│ PLAN                                                         │
│ Deduplication · severity × exposure × recurrence ranking     │
│ capped posture score · auditable decision trace              │
└──────────────────────────────────────────────────────────────┘
              │
              ▼
┌──────────────────────────────────────────────────────────────┐
│ ACT                                                          │
│ GitHub issue drafts · header snippets · nginx/Apache blocks  │
│ prioritized fix plan · exact retest commands                 │
└──────────────────────────────────────────────────────────────┘
              │
              ▼
┌──────────────────────────────────────────────────────────────┐
│ VERIFY                                                       │
│ Re-perception after fixes · resolved / still-open / new      │
│ cross-deployment comparison by finding title                 │
└──────────────────────────────────────────────────────────────┘
```

### Components

- `aegisops/agent.py` — agent loop, scoring, prioritization, artifacts, CLI.
- `aegisops/tools.py` — perception probes and OSV/manifest parsing.
- `aegisops/report.py` — Markdown and standalone HTML report renderers.
- `aegisops/server.py` — local dashboard and `/api/run` endpoint.
- `demo/target_server.py` — intentionally weak loopback target.
- `demo/fixed_target_server.py` — remediated twin for verification.
- `demo/run_demo.py` — one-command end-to-end demonstration.
- `tests/test_agent.py` — regression tests for findings, scoring, reports, and CLI behavior.
- `tests/test_v8_detectors.py` — per-detector fire-on-weak / silent-on-fixed tests for the seven v8 checks.

## Checks catalogue

| Check | What AegisOps proves |
|---|---|
| Security headers | Missing CSP, HSTS, frame, sniffing, referrer, and permissions protections |
| Information disclosure | `X-Powered-By` stack/version leakage |
| Exposed sensitive paths | `.env`, Git metadata, backups, credentials, PHP info, SVN metadata, server status, and actuator endpoints |
| Cookies | Missing `HttpOnly`, `SameSite`, and HTTPS `Secure` protections |
| Cache safety | Authenticated responses incorrectly marked publicly cacheable |
| CORS | Wildcard or reflected origins, especially with credentials |
| HTTP methods | TRACE and other risky advertised verbs |
| Directory listing | Autoindex exposure on common file/static/upload paths |
| Reflection | A unique canary reflected verbatim, indicating an XSS candidate sink |
| Open redirect | External destinations accepted by common redirect parameters |
| Disclosure readiness | Missing RFC 9116 `security.txt` contact |
| TLS | Near-expiry certificates and deprecated TLS versions on HTTPS targets |
| Dependencies | Live OSV lookup for npm and PyPI packages, with CVSS-based severity mapping and fixed-version guidance when OSV provides it |
| SSRF guard (v8) | URL-fetch endpoints read an internal canary via loopback spellings — fires only on canary read-back, never on status codes |
| IDOR / BAC (v8) | Sequential objects readable unauthenticated; write-verb probe and PII presence climb the severity ladder |
| Cache-key safety (v8) | Unkeyed `X-Forwarded-Host` reflected in a publicly cacheable response; cookie-setting responses cacheable without `Vary: Cookie` |
| State machine (v8) | Illegal lifecycle transitions accepted: cancel-after-ship, double payment, negative quantity |
| Race / idempotency (v8) | Single-use coupon redeemed by multiple concurrent requests (barrier-synchronized) |
| Template injection (v8) | `{{7*7}}` / `${7*7}` evaluated server-side instead of staying literal |
| Sibling sweep (v8) | Guarded path holds but a sibling spelling (`/admin/`, `//host`) reaches the same surface — the incomplete-fix pattern |

## How verification works

A scanner saying “fixed” is not evidence. AegisOps stores the pre-fix finding
set, re-runs perception against the remediated deployment, and separates the
result into:

- **Resolved** — present before, absent after.
- **Still open** — present before and after.
- **Newly introduced** — absent before, present after.

`verify_against()` compares by finding title so a fix deployed on a different
host or port does not hide closure behind a URL change. In the bundled demo,
32 findings resolve, the single OSV-unavailable notice remains open because
the build environment had no OSV route, and no regressions are introduced.

## Posture score

The score uses capped per-severity deductions. This prevents a pile of lows
from masking a critical, while still distinguishing a badly exposed estate
from a clean one:

- Critical: 16 points each, capped at 48
- High: 8 points each, capped at 24
- Medium: 3 points each, capped at 10
- Low: 1 point each, capped at 5

The weak demo scores **13/100**. The fixed web target scores **100/100** when
run without the intentionally vulnerable demo packages.

## Roadmap

- Scheduled runs with drift alerts and posture history.
- One-click fix pull requests for header and configuration findings.
- Authenticated checks behind explicit scope and credential configuration.
- Multi-tenant SaaS dashboard with team approvals and audit history.
- Broader dependency ecosystems and lockfile-native parsing.
- Optional LLM explanations constrained by the deterministic evidence trace.

## Honest limits

AegisOps is a focused posture agent, not a replacement for a full penetration
test. Current limits are explicit:

- Probes are intentionally non-destructive and do not exploit findings.
- Reflection detection proves unescaped reflection; it does not claim browser
  execution in every context.
- Authenticated application workflows, business-logic flaws, and chained
  privilege escalation require scoped test accounts and deeper application
  modeling.
- TLS checks cover certificate expiry and negotiated version, not a complete
  cipher-suite audit.
- OSV results depend on OSV availability and the accuracy of supplied package
  versions.
- The demo target is synthetic and loopback-only; production use should be
  limited to systems you own or are explicitly authorized to test.

## Safety

Only run AegisOps against systems you own or have explicit permission to test.
The bundled targets bind to loopback and contain demo-only secrets.

## License

Hackathon prototype by ashly (Mustafa Mohamed), GitHub: `2t2ot`.

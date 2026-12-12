# AegisOps v11 — session notes (Dec 7 2026 evening)

Built on v10 per ashly's continuous-improvement directive. Nothing
published (media gate: v10 preview still with ashly). All work is
local and commit-ready.

## Live fetch (approved by ashly 16:59 EET)

- `static-demo-v11/index.html` fetches
  `https://raw.githubusercontent.com/2t2ot/aegisops/main/demo-data.json`
  at load (6s abort), falls back to the bundled `demo-data.json`.
- The `#dataSource` badge labels live data "LIVE · results fetched
  <timestamp>" and the fallback "Snapshot · bundled recorded run
  (Dec 7 2026 · live fetch unavailable: …)". Static data is never
  presented as live.
- `demo-data.json` now also sits at repo root so the raw URL resolves
  after publish. Verified locally: `node --check` clean, local
  serve returns index 200 + data 200 (67 findings), both live-path
  and fallback-path logic exercised. The sandbox proxy cannot reach
  raw.githubusercontent.com, so the live leg itself is verified by
  code path + local serve, not by an end-to-end fetch from here.

## New capability

1. **Route discovery** (`aegisops/discovery.py`): harvests routes
   from HTML links/forms, JS bundles (absolute, relative `rest/…`,
   and `${host}/…` template paths; 2MB bundle reads), source maps,
   robots.txt, sitemap.xml, OpenAPI specs (incl. empty-operations
   paths), plus a bounded 1-level crawl. Parameterized API routes
   are prioritized under the 80-route cap; numeric JS fragments are
   dropped. Same-origin only.
2. **TLS perception fix**: cert-verify failure retries once
   unverified, exchange marked; HTTPError bodies are read (DB error
   evidence). TLS-untrusted weak-apps recall 20.8% → 92.4%.
3. **New probe classes** (50 checks total, was 42):
   - `sqli` — error-signature + boolean differentials (string, OR,
     LIKE, comment, and numeric pairs; row-returning baselines).
     Confirmed = both legs; single leg = labeled candidate.
   - `xxe` — loopback canary fetch (critical), benign file-read
     proof via /etc/hostname or /etc/os-release (critical, content
     never echoed), internal-entity expansion (medium surface).
   - `dom-xss` — conservative source→sink scan, sanitizer-exempt.
   - `prototype-pollution` — read-back proof that rejects stored
     `__proto__` echoes (S2 eval FP fixed in-probe).
   - `subdomain-takeover` — DoH CNAME + service fingerprint.
   - `discovered-reflection` / `discovered-ssti` /
     `discovered-open-redirect` — v10 differentials on discovered
     routes.
4. **Discovery-extended probes**: exposed-files probes secret
   filenames under discovered sensitive dirs with generic
   secret-content signatures; directory-listing covers discovered
   dirs and empty listings whose heading names the exact path;
   monitoring checks `/internal/metrics`-style paths; OpenAPI probe
   covers `/api/spec.json`.
5. **Mappings**: OWASP/CWE, CIS/SOC2/ATT&CK, ISO 27001, and
   attack-path chaining rules for all 8 new checks (mapping sets
   kept in sync by test).
6. **Replay**: recordings store the probe set + discovered route
   inventory; replay restricts to the recording's probes (pre-v11
   recordings → v10 set) and reuses stored routes. recording-v11
   replays hash-identical, 0 misses.

## Numbers

- Tests: 1,048 (v10) → **1,138** (90 v11 tests across
  test_v11_discovery/probes/tls/mapping), full suite 3× green.
- Demo estate run: 67 findings (9C/29H/20M/9L), score 13 → 100
  fixed, verify 60 resolved / 5 still-open (dependency advisories) /
  0 new, fix survival 74/74, evidence completeness 100% (67/67),
  24 attack paths. Identical finding set to v10 on the demo estate
  (it seeds no SQLi/XXE/PP; new probes correctly silent, fixed twin
  0 findings).
- Benchmark: 62/63 core, 63/63 with plugin, 0 fixed-twin FPs.
- Weak-apps: recall **85.5%** (236/276), precision **99.6%**
  (265 TP / 1 FP). Per-app detail in EVAL-V11.md.
- Real-50 archived precision: **98.23%** (333/6), unchanged —
  passive logic untouched; transport fix measured on weak-apps TLS.

## Files

- Core: `aegisops/discovery.py` (new), `tools.py`, `agent.py`,
  `owasp.py`, `compliance.py`, `attackpath.py`, `replay.py`.
- Tests: `tests/test_v11_*.py` (4 files).
- Eval: `evaluation-v11/weak-apps/` (results + raw), 
  `evaluation-v11/real50/`, `EVAL-V11.md`.
- Demo: `demo/run_demo_v11.py`, `demo/build_static_demo_v11.py`,
  `static-demo-v11/` (index + demo-data.json + artifacts),
  `demo-data.json` (repo root), `aegisops-report-v11.*`,
  `recording-v11.json`, `verify-v11.json`, `evidence-v11/`,
  `artifacts-v11/`, `OWASP-COVERAGE-v11.md`.

## Not done / next

- Publish round stays gated on ashly's v10 approval; v11 demo/video
  refresh belongs to that round.
- S2-style unpublished routes need wordlist fuzzing (future,
  consent/noise tradeoff to decide explicitly).
- POST-body SQLi and framework-aware DOM-XSS dataflow are the next
  probe-class gaps (J01/J02).
- DVGA re-run needs a dependency refresh (2022 pins vs Python 3.12).

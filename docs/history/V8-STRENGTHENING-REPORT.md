# AegisOps v8 strengthening report

Dec 7, 2026. Order (ashly): "استخدم كل اللي درسته عشان تقوي مشروع AegisOps
لأقوى حاجة ممكنة". v7 is preserved intact as fallback (`v7-backup/` code
snapshot + untouched `demo-video-v7.mp4` / `aegisops-captions-v7.srt` /
`preview/preview-v7-35-60.mp4`). **Nothing was uploaded** — media gate:
ashly approves `preview/preview-v8.mp4` before any publish step.

## Numbers: v8 vs v7

| Metric | v7 | v8 |
|---|---:|---:|
| Findings | 26 (4C/7H/8M/7L) | **33 (6C/8H/11M/7L/1I)** |
| Posture, weak target | 13/100 | 13/100 (capped deductions saturate; severity mix is deeper) |
| Posture, fixed target | 100/100 | 100/100 |
| Remediation artifacts | 19 (11 issue drafts) | **22 (14 issue drafts)** |
| Verify loop | 21 resolved / 5 open / 0 new | **32 resolved / 1 open / 0 new** |
| Tests | 7 OK | **14 OK** (7 original + 7 v8 detector tests) |
| Probes | 13 | **20** (13 + 7 v8 detectors) |

The single still-open item is `OSV lookup unavailable` (info): OSV was
unreachable from the build environment on Dec 7, so the agent reports the
gap instead of inventing dependency findings. v7's 5 OSV findings came from
a reachable OSV. Re-running `demo/run_demo.py` with OSV reachable will
populate dependency findings and change the totals; the publish checklist
says to re-run and refresh numbers if OSV is back at publish time.

## Detectors added (study source → code → evidence)

All in `aegisops/tools.py`, wired into `AegisAgent.perceive()`, ranked in
`plan()` with exposure bonuses. Each has a weak-target case that fires, a
fixed-target control that stays silent, and a regression test in
`tests/test_v8_detectors.py`.

1. **SSRF guard fail-open** (`check_ssrf_surface`, critical) — study: R-151/
   R-152 (Tsai SSRF engine, parser-pair differential) + Wave-97 MCP fetch
   fail-open. Probes `/fetch?url=` with `127.0.0.1` and `localhost`
   spellings; fires only on internal-canary read-back, never on status
   codes. Weak: canary returned via both spellings (guard blocklists only
   metadata spellings). Fixed: resolves host, refuses private/loopback/
   link-local, fails closed → silent.
2. **IDOR/BAC matrix** (`check_idor_bac`, critical) — study: R-148 BAC
   ladder (reach → verb → object value → boundary). Reads two sequential
   objects unauthenticated; escalates when bodies carry PII and a write
   verb is not refused 401/403. Weak: orders 1001+1002 readable with email
   PII, PUT returns 200. Fixed: 401 on read and write → silent.
3. **Cache-key poisoning** (`check_cache_key`, high+medium) — study:
   R-160/R-161 (Kettle cache research) + godiego cache engine. Sends
   `X-Forwarded-Host: aegisops-poison.example`; fires when the poisoned
   host is reflected in a publicly cacheable response, and when a
   cookie-setting cacheable response lacks `Vary: Cookie`. Fixed: host
   header ignored, `private, no-store`, `Vary` present → silent.
4. **Spurious state transitions** (`check_state_transitions`, 2×high +
   medium) — study: R-193 spurious-transition law (L11-3 protocol state
   machines). Creates an order, ships it, then tries cancel-after-ship,
   double-pay, and negative quantity; a correct machine answers 409/400.
   Weak: all three accepted. Fixed: explicit transition table → silent.
5. **Race / idempotency** (`check_idempotency_race`, high) — study:
   R-161 race conditions + Wave-97 commerce races (Saleor/Vendure).
   Four barrier-synchronized concurrent single-use coupon redemptions
   (fresh code per run); fires when more than one wins. Weak: 4/4 win
   (check-then-act with sleep window). Fixed: atomic check-and-set under
   lock → exactly one winner → silent.
6. **Template injection** (`check_template_injection`, high) — study:
   Superset viewer Jinja crossing + n8n sandbox escape (Dec 7). Probes
   `{{7*7}}` / `${7*7}`; fires only when evaluated to 49 and the literal
   payload is gone. Weak: naive engine evaluates. Fixed: HTML-escaped
   data → silent.
7. **Incomplete-fix sibling sweep** (`check_sibling_sweep`, high+medium)
   — study: R-150 B0-vs-M divergence (original blocked, sibling breaches,
   positive control). `GET /admin` is guarded (B0) while `/admin/` serves
   the admin page (M); `/go?next=//example.com` bypasses the prefix
   redirect guard. Fixed: canonical guard on the route family,
   relative-only redirects → silent.

Supporting changes: `http_send()` body-capable helper; demo servers moved
to `ThreadingHTTPServer` (the race detector needs real concurrency);
per-code coupon state so repeated runs stay deterministic; exposure
bonuses for the new checks in `plan()`.

## Test evidence

`python3 -m unittest discover -s tests` → **14 tests OK** (run twice).
New: `test_cache_key`, `test_idor_bac` (asserts critical: PII + write),
`test_state_transitions` (all three titles), `test_idempotency_race`,
`test_ssrf_surface` (asserts canary evidence), `test_template_injection`,
`test_sibling_sweep` (both siblings) — each asserts fire-on-weak and
silent-on-fixed. Original suite updated only where v8 changed ground
truth (weak server-only score 21 → 13; posture-counts fixture = v8 counts
6C/8H/11M/7L/1I → 13; threaded server). `test_fixed_target_is_clean`
still asserts 100/100 and zero critical/high on the fixed target;
`test_verify_against_fixed_target` still asserts zero still-open/new.

## Deliverables

- Reports: `aegisops-report-v8.json/.md/.html` (v7 reports untouched).
- Screenshots: `screenshots-v8/01..08` (08-v8-detectors is new; all
  logic-checked visually — numbers on every screen match the v8 report).
- Video: `demo-video-v8.mp4` (133.6s, Piper TTS narration, measured
  −14.02 LUFS integrated, no burned-in captions; frames logic-checked),
  `aegisops-captions-v8.srt`, `preview/preview-v8.mp4` (25s v8-detectors
  segment with audio, for ashly's approval).
  sha256: video `a5e1216b…`, preview `0706c8f0…`, SRT `40e0f5c4…`.
  v7 untouched: video `0289d26b…`, SRT `c01de026…` (hash-verified).
- Builders: `build_screenshots_v8.py`, `build_video_v8.py` (voice model
  re-downloaded to `voices/` — the /tmp copy from v7 was wiped).
- README numbers + checks catalogue updated; `PUBLISH-CHECKLIST.md`
  carries a v8 addendum with exact publish deltas.

## Honest limits

- Detectors probe conventional route shapes (`/api/orders/{id}`, `/fetch`,
  `/greet`, `/admin`, `/go`, `/api/coupons/redeem`). Real estates need
  route discovery (crawling/OpenAPI import) before these checks generalize;
  that is the v9 frontier, along with authenticated multi-account BAC.
- The race detector uses 4 threads and a fresh coupon code per run; it
  proves the class on the demo but is not a calibrated race harness.
- SSRF detection proves loopback read-back on the same host; it does not
  yet test redirect-to-internal or DNS-rebinding variants.
- OSV numbers in this build reflect an unreachable OSV (see above).

## Publish steps remaining (after ashly approves the preview)

1. ashly watches `preview/preview-v8.mp4` → approve (or request changes).
2. GitHub: upload v8 paths per `PUBLISH-CHECKLIST.md` v8 addendum;
   verify README + Pages render v8 numbers.
3. YouTube: upload `demo-video-v8.mp4` Unlisted; add
   `aegisops-captions-v8.srt` as the English subtitle track; verify CC.
4. Devpost SLAY + Zyrelyx: swap video URL + gallery to v8; verify
   SUBMITTED 5/5 and embeds play v8.
5. Cleanup: delete v6 on YouTube only after embeds verify; delete local
   v6/v7 video files per checklist; keep v8.

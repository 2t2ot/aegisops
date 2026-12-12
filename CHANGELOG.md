# Changelog

## v16.6.0 (Dec 12, 2026) — round 6: state-verified write-class BOLA

- Write-class confirmation (`confirm_write_idor`): status codes never
  confirm a write. Snapshot -> owner control canary (state change
  verified by re-read, restored) -> attacker canary -> owner re-read
  decides confirmed/clean/suspected -> restore verified, outcome in
  evidence either way. DELETE variant: object gone on owner re-read =
  confirmed (sandbox disposable, no restore, stated). Sandbox-only:
  refused before any request against a live target (tested: zero
  requests sent). Wired into `discover_and_confirm(sandbox=...)`.
- Lab gained weak PUT /api/orders/:id + DELETE /api/invoices/:id and
  clean PUT /api/notes/:id; sibling sweep now catches write siblings.
- 11 new tests (fake-pool unit + lab integration): weak write
  confirmed + state restored, clean write silent, lying-200 never
  confirmed. Lab is ours/seeded — proves pipeline, not recall; no
  benchmark number changes.
- Claude round 6 applied (verified in code first): sandbox enforced
  not asserted (loopback-only host check; public host refused/raises
  pre-request), no-op snapshot stability control (background mutation
  = inconclusive), restore failure reports DIRTY + no blind retry.
  Rejected/deferred: second framework (dilutes Express claim),
  more write variants (stop extending). Next per Claude: Juice Shop
  authed run (1-day cap), seeded recall n>=30, claims ledger.
- Claims ledger (`python3 -m aegisops verify`, aegisops/verify.py):
  every headline claim -> local PASS/FAIL check or NOT-RERUN frozen
  artifact with sha256; losses are rows. README: "confirmed" defined
  once; 85.5% row moved below held-out, labeled self-selected/not
  held out; seeded 3/4 labeled n=4 not a rate. +6 tests (17 round).

## v16.5.0 (Dec 12, 2026) — Claude-loop round 5 (ship rule)

- Suppression rule fix (safety): role restriction demotes ONLY when
  plainly singleton/privileged (admin/internal); user-level role +
  object-ID stays a visible candidate with conflict recorded —
  a role check is not ownership evidence. Reason code
  `privileged-role-restricted`. 11 new tests (role + auth-name).
- Suppression re-audit of the frozen 14 (post-freeze, documented):
  13 verified safe, 0 unverified, **1 real false negative** —
  corrected from "0 confirmed FN". Addendum in
  benchmarks/held-out/RESULTS.md; original tagged result kept.
- Seeded-mutation recall (benchmarks/seeded-recall/): ownership-
  removal plants 0/12 plantable; idiom-injection plants repo-idiom
  auth 0/4 vs canonical 4/4; auth-name recognition broadened
  (verifyJWT/*Checker/validateUser/isLoggedIn; generic `validate`
  deliberately not auth) → 3/4 on same plants (dev set).
- Hand-verified 6 suspected-real + 1 re-audit finding; individual
  private disclosure drafts prepared (gitignored), nothing sent.
- Packaging: docs/SUBMISSION.md (real/measured/not), docs/
  RECORDING.md (90s static-frame script), clean-room timing ~23s
  venv+install+demo (same VM). Hard code freeze Dec 19.

## v16.4.0 (Dec 12, 2026) — Claude-loop round 4

- Public-by-design suppression: demote, never delete. Positive
  evidence only (optional-auth middleware, @public marker,
  public:true config) AND no sensitive-field references in the
  handler; route name alone never suppresses; adversarial fixture
  (public-looking route returning email/password stays a candidate,
  conflict recorded). Suppressed items stay in static reports and in
  SARIF as suppression entries with reason + evidence
  (`aegisops static <repo> --sarif`). 7 new tests.
- Held-out run: criteria/rubric/query pre-registered and committed
  before selection (benchmarks/held-out/PREREGISTRATION.md), frozen
  tag heldout-freeze-v16.4.0, 30 repos static-only. Losses first:
  15 candidates, 6/15 labeled real (suspected, unconfirmed; review
  rate 40%, Wilson CI 20-64%), 6 FP, 3 public-by-design, 24/30 repos
  zero candidates, suppression audit 0 confirmed FN / 13 unverified
  intra-role. Deviations logged in RESULTS.md; no recall claim.
- README first screen: 30-second demo with output, held-out +
  real-repo rows in honest-numbers table, SAFETY/limits links,
  sample proof bundle + static SARIF in docs/examples/ (synthetic,
  redacted).

## v16.3.0 (Dec 12, 2026) — Claude-loop round 3

- Zero-setup demo (`python3 -m aegisops demo`, aegisops/demo.py): one
  command boots a seeded app we wrote (loopback, random port,
  node:http only, no npm install), two users per role, one real BOLA
  plus decoys in the reader's blind-spot styles. Full loop candidate
  -> control -> attacker -> confirmed -> fix diff -> 5-step sandbox
  proof. Measured on our VM: time-to-first-confirmed 0.96s, decoy
  false-confirmations 0, total 4.08s. Labeled in its first output
  line as our own demo; never in benchmark tables; no target
  parameter exists, so it cannot be pointed at another host.
- Reader blind spots fixed in FP-frequency order: role middleware
  (roleAuthorization(['admin'])), ownership checks in named
  controllers (loggedUser/author shapes, frontend/backend same-name
  collision resolved toward controllers), verifyAccessToken/
  VerifyToken auth names, config-object route tables. Paired
  vulnerable/safe fixtures per blind spot; every dismissal carries an
  auditable suppressed_reason code.
- Same-20 re-run (dev set, tuned on it — no held-out claim):
  candidates 20 -> 11, false positives 17/20 -> 8/20 (remaining 8 are
  public-by-design conduit routes), 3 suspected-genuine retained.
- Static-only tier (`python3 -m aegisops static <repo>`, Action
  repo-path input): "static candidates with reasons, not confirmed",
  visibly separate section in Action summary; confirmed list always
  empty in this tier.
- 13 new tests (tests/test_round3_demo_reader.py).

## v16.2.0 (Dec 12, 2026) — Claude-loop round 2

- Credential config (aegisops/credentials.py): pre-seeded owner/attacker
  pair or bearer tokens via dict/JSON file/env; replaces registration
  guessing; secrets redacted in repr/errors. 12 new tests with bootstrap.
- Bootstrap helpers (aegisops/bootstrap.py): docker-compose / npm start /
  entry-file detection, wait-for-ready, scrubbed env (no inherited
  secrets), clear "couldn't run because X" errors.
- Action dry-run/report-only is now the default (dry-run: true); SARIF
  upload + PR comment only with dry-run: false. docs/SAFETY.md one page:
  what it sends, never does, minimal token scopes, clean-room install
  timing (venv 5.9s + pip install . 14.3s on our VM).
- Real-repo measurement (benchmarks/real-repos/RESULTS.md): 10 small
  public Express auth repos, selection fixed before analysis. Losses
  first: booted 1/10, authenticated 0/10, 20 static candidates,
  0 confirmations run, 0 confirmed. Manual audit (single reviewer):
  ~3/20 candidates look genuine (details withheld pending coordinated
  disclosure; private CANDIDATES.md is gitignored, never committed).
  Blockers: npm install timeouts via egress proxy, no MongoDB/MySQL in
  VM, reader blind spots measured and listed. Confirmation rate remains
  unmeasured — no claim made.

## v16.1.0 (Dec 12, 2026) — Claude-loop round 1

- SARIF-in verifier (aegisops/importers.py): ingest SARIF
  (Semgrep/CodeQL/Snyk), Nuclei JSONL, ZAP JSON; confirm access-control
  candidates against staging (owner control + attacker); metric with
  denominators ("% confirmed vs triaged away").
- Root action.yml: per-PR verifier/scan, SARIF upload, proof-bundle
  PR comment.
- Proof bundle hardening: victim/attacker/control + before/after +
  diff, redacted before hashing; explicit redaction leak test.
- README claim narrowing: Express end-to-end scope first sentence,
  "sandbox-verified", denominators, design-partners line, ownership
  proof = technical evidence of control, not legal authorization.
- Safety: read-only default for live targets (write-class confirmation
  sandbox-only, enforced + tested); private/metadata IP deny tested
  (metadata never lifted by lab opt-in).
- Benchmark harness: benchmarks/independent/run_all.py one command,
  raw counts + dev vs held-out split. Authenticated WebGoat rerun
  attempted, blocked at registration — documented, not claimed.
- Rejected/deferred per review: dashboard/SaaS expansion, new probes,
  MCP expansion, test-count marketing.

## v16.0.0 (Dec 12, 2026) — friend's-review release

- Root cleanup: versioned folders, old reports, self-scoring files moved to
  docs/history/ (git history preserved).
- Badges/links fixed to sableproof/aegisops (account renamed from 2t2ot).
- README slimmed to one page; wedge (finding -> PR -> retest -> proof) first.
- docs/THREAT-MODEL.md + docs/CASE-STUDY.md added.
- Safety-layer bypass + parser fuzz tests (tests/test_safety_fuzz.py).
- Packaging: pyproject [project] (pip-installable, console entry point),
  Dockerfile, release workflow (sigstore signing + CycloneDX SBOM).
  PyPI publish pending trusted-publisher registration.

## v15 (Dec 10, 2026)

- Framework-aware DOM-XSS dataflow: the `dom-xss` check now runs a
  flow-sensitive taint engine — multi-hop assignments with
  clean-reassignment kill, destructuring, template literals,
  interprocedural helper summaries (sink-param / return-taint /
  sanitizing-return), sanitizer aliases and numeric-coercion
  recognition, framework sources (router params) and sinks (React
  `dangerouslySetInnerHTML`, Vue `v-html`, Angular trust bypass +
  `[innerHTML]`, Svelte `{@html}`, jQuery HTML insertion), and
  postMessage origin-check modeling. Findings carry the full taint
  path. Eval: 18/18 weak/fixed pairs, 4/0 HTTP bundles
  (`evaluation-v15/domxss.json`); +49 tests (1391 green). Check
  count unchanged (52) — the existing check deepened. Also: demo
  benchmark harness now authorizes its loopback lab targets
  explicitly (v14 gate had silently degraded it to passive), and
  both demo twins no longer crash on operator-object credentials.
  See V15-NOTES.md.

## v14 (Dec 8, 2026)

Hardening release driven by an external security review. Every item
below was verified in code before and after the change; v14 entries
list only work actually built in this cycle.

### Cryptography (`aegisops/safety.py`)

- Credential storage upgraded from the v10 custom HMAC-XOR keystream
  (same key for encryption and MAC) to authenticated encryption:
  AES-256-GCM via the `cryptography` package (new `requirements.txt`),
  with a vendored ChaCha20-Poly1305 fallback verified against the
  RFC 8439 AEAD test vector for zero-dependency runs. Versioned v2
  envelope records the algorithm.
- HKDF-SHA256 key separation: credential-encryption key and
  audit-checkpoint key derive independently from the master keyfile.
- Legacy v1 credential blobs still decrypt and migrate to v2 on read;
  `rotate_credentials()` re-encrypts a store under a new keyfile.
- Audit log gains HMAC-signed checkpoints (head + count + timestamp,
  separate checkpoint file). A file owner who rewrites history and
  recomputes the hash chain — undetectable in v13 — now fails
  checkpoint verification; truncation is detected too.

### Authorization & network policy (PR-1 / PR-2)

- Centralized authorization engine (`aegisops/authz.py`): one
  `AuthorizationContext` gate for CLI, HTTP API, scheduler, retest,
  webhooks, and MCP. Deep probing requires in-scope context plus
  satisfied ownership; caller-supplied ownership flags are never
  trusted without stored/live verification.
- SSRF destination policy (`aegisops/netpolicy.py`): strict URL
  canonicalization, obfuscated-IP decoding, destination
  classification (metadata/loopback/private/link-local/CGNAT/…),
  DNS-rebinding defense via resolve-once + IP pinning, per-redirect
  revalidation, optional per-tenant allowlists.

### GitHub Action (`integrations/github-action/`)

- Fixed shell injection: inputs no longer interpolate into `run:`
  blocks. They pass via `env:` to a validated `run-scan.sh` (URL
  scheme allowlist, mode/fail-on allowlists, token/path format
  checks, bash arrays, every expansion quoted). Hostile-input tests
  assert no injection executes.
- Third-party actions pinned to full commit SHAs.

### Server reliability (`aegisops/server.py`)

- Scheduler no longer swallows exceptions: structured JSON logging,
  per-schedule error isolation, and an error counter surfaced on the
  new unauthenticated `/healthz` endpoint.
- `/api/run` honors `Idempotency-Key` (duplicate key replays the
  original run), enforces a per-tenant concurrency cap (default 2,
  `AEGISOPS_MAX_CONCURRENT_PER_TENANT`; excess → HTTP 429), and
  supports cancellation (`POST /api/runs/<run_id>/cancel`, honored
  between probes).

### Confidence & finding lifecycle (`aegisops/lifecycle.py`)

- Deterministic per-finding confidence (High/Medium/Low) from
  evidence signals — differential confirmation, reproducibility,
  independent signal count, bundle completeness, known
  false-positive patterns. Never LLM-derived; rubric documented in
  code.
- Stable finding fingerprints (detector + normalized target +
  normalized evidence anchor) with a per-tenant lifecycle store:
  first/last seen, seen count, `verification_state`
  (Confirmed/Unconfirmed/Inconclusive/AcceptedRisk/Resolved/Reopened),
  and regression detection (Resolved → Reopened).

### Evidence redaction (`aegisops/evidence.py`)

- Bundles redact Authorization/Cookie/Set-Cookie/X-Api-Key headers,
  Bearer/Basic credentials, JWT-shaped strings, AWS key shapes, URL
  userinfo passwords, and `api_key=`/`password=`-style assignments
  before hashing, storage, or export, using
  `<redacted:sha256:xxxxxxxx>` correlation markers.

### Docs & CI

- `SECURITY.md`, this changelog, `docs/THREAT-MODEL.md`, and ADRs
  001–003 (authorization engine, cryptography, tenant isolation).
- CI workflows: lint/type/test/pip-audit, CodeQL, gitleaks secret
  scan, Syft SBOM — all actions SHA-pinned. (Workflow files are
  written locally; pushing them requires a token with workflow
  scope, so they are not claimed as live until pushed.)

### Not in v14 (roadmap, honestly)

- Real GitHub PR creation: `prloop.py` still produces a PR *package*
  (patch + PR body + retest plan) only. A GitHub App integration is
  roadmap (see `SAAS-ROADMAP.md`), not built.
- Postgres/queue/worker hosting, dashboard redesign, billing.

## v13 (2026-12-08)

- Fixed empty-token ownership bypass: an empty/short ownership token
  no longer satisfies the well-known-file check (`token in body` was
  vacuously true). Tokens must carry the `aegisops-verify=` prefix
  plus ≥16 chars of entropy on both DNS-TXT and well-known paths.
- Replay determinism: volatile error text moved out of finding
  `evidence` into `detail`, so live and replayed runs hash
  identically.
- 1,170 tests green at tag.

## v12 (2026-12-08)

- POST/JSON injection suite (`sqli-post`, `nosqli`), 52 checks,
  environment-labeled finding counts, 1,166 tests.

## v11 (2026-12-07)

- Route discovery, SQLi/XXE/DOM-XSS/prototype-pollution probes,
  honest-claims benchmark pass (85.5% headline on weak apps), MIT
  license.

## v10 and earlier

- See `V10-NOTES.md`, `V11-NOTES.md`, `V12-NOTES.md`, `V13-NOTES.md`
  and the versioned reports in the repo root.

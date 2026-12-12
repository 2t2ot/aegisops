# Phase 1 — IDOR/BOLA end-to-end (Express)

Blueprint (ashly, Dec 12 2026): discovery → confirmation → LLM root-cause
fix → 5-step sandbox proof → PR. Phase 1 scope is IDOR/BOLA only, one
framework (Express — chosen because the two-account authz matrix already
existed in `tools.py:check_authz_boundary` and Node labs run without
Docker). Injection/XSS/SSRF are Phase 3 and were not built.

## v16 existing vs gaps (honest map)

| Blueprint piece | v16 state | Phase 1 |
|---|---|---|
| Ownership proof before offensive checks | `safety.verify_ownership` + `authz.AuthorizationContext` gate | reused; `idor.prove_ownership` (loopback needs explicit lab flag) |
| Repo + staging link | absent | `idor.ProjectLink` |
| Code reading (routes/models/authz locations) | absent (runtime discovery only) | `idor.read_express_code` static Express parser, target code never executed by reader |
| Endpoint↔code map | absent | `idor.endpoint_code_map` (method/path/file/line/middleware/auth/ownership) |
| Two accounts per role, session/JWT + refresh | single pair, cookie only | `idor.AccountPool`: 2/role, JSON+form login, cookie+JWT, refresh-on-401, Spring-style session-first form login |
| Discovery ordered authz-first | 52 probes mixed | object endpoints, missing-ownership-check first |
| Confirmation = attack + normal control | matrix existed, no states | `idor.confirm_idor`; states confirmed/suspected/clean/not-tested; control failure = not-tested, never guessed |
| Root-cause fix + sibling sweep | generic fix text | deterministic ownership-check patch at fetch site + sibling sweep; LLM explanation optional, evidence-bound validator, source labelled |
| 5-step sandbox proof | verify loop + mutations (runtime) | `idor.sandbox_proof`: (a) attack old ✓ (b) attack fails new incl. encoding/trailing-slash variants (c) legit works (d) project tests (e) regression test added+passing |
| PR package only after proof | prloop wrote packages unconditionally | `idor.write_pr_package` refuses unless all 5 pass; human merges |
| Product security | redaction, tenant server, audit log, kill switch | verified + tested: secrets never in LLM payload (test), prompt-injection output rejected by validator (test), per-job isolation = patched copy in work dir + loopback-only lab flag |

Dependency decision: **stdlib only kept** — nothing in Phase 1 blocked on
it (urllib, regex static analysis, difflib). Drop only when a phase
proves it blocks; no heavy deps added. Lab app uses real Express 4
(`demo/express_idor_lab/`, node_modules gitignored, `npm install` to run).

## Evidence (Dec 12 2026, loopback only, canaries)

Lab loop (`python3 demo/run_idor_phase1.py`, exit 0):
- `[confirmed]` GET /api/orders/:id — bob read alice's order (marker leaked)
- `[confirmed]` GET /api/invoices/:id — sibling, same pattern
- `[clean]` GET /api/notes/:id — ownership enforced, attacker 403
- Fix: deterministic-template, root cause app.js:69; sibling sweep found invoices
- Sandbox proof 5/5 pass; PR package written
  (patch sha256 `021f254d…`, evidence sha256 `7c53898c…`,
  `demo/express_idor_lab/evidence/phase1-evidence.json`)

**Phase Gate — app NOT ours: PASS.** WebGoat 2023.4 (jar sha256
`db37949d…`, loopback, deleted after capture), authenticated IDOR lesson:
control tom reads own profile (Tom Cat, 2342384); attacker session reads
`/IDOR/profile/2342388` → Buffalo Bill marker leaked → **confirmed**
(`demo/run_webgoat_gate.py`, evidence
`benchmarks/independent/raw/phase1-webgoat-gate.json` sha256 `76bd5437…`).
Gate scope honesty: confirmation proven on the foreign app; fix+proof+PR
proven on the Express lab (WebGoat source fix is out of scope — no repo
link, and the lesson is intentionally vulnerable).

Quota note: VM byte/file quota bound hard during the gate; freed by
deleting regenerable lab venvs (crewai/ray) and the jar after capture.

## Known limits

- Express parser is regex/brace-matching, not a full AST: dynamic route
  registration, re-exported routers across files with `app.use` prefixes,
  and TypeScript decorators are not resolved yet (prefix mounting is
  parsed for presence, not joined). Unseeded endpoints report
  `not-tested`, never silently dropped.
- Fix template assumes `ownerId` + `req.user.id` + admin role naming;
  other schemas need template variants (Phase 2).
- LLM fix *explanation* is optional and validated; the patch is always
  deterministic. No LLM key was used in this run — labelled as such.
- Write-side IDOR (PUT/DELETE) confirmation exists in the v10 matrix but
  Phase 1 pipeline confirmation is read-side; write-side is Phase 2.

# Real-repo measurement — AegisOps v16.2.0 (Express IDOR/BOLA)

Date: 2026-12-12. Selection fixed before analysis: see `SELECTION.md` (10 repos,
no substitutions). Local labs only, loopback, scrubbed dummy env, read-only GET
confirmation design. No PRs/issues, no maintainer contact, nothing published.
Script: `run_measurement.py`; local Semgrep rules: `semgrep-rules.yaml`;
raw outputs + SHA256SUMS per repo under `raw/<repo>/`; merged `raw/all-summaries.json`.

## Losses first (the headline)

- **Confirmed findings: 0 / 20 static candidates. Authenticated confirmations run: 0.**
- Booted: **1/10**. Authenticated (two local accounts via AccountPool): **0/10**.
- Boot/auth was fully attempted on repos 1–4 only. Repos 6–10 got a static-only
  pass and repo 5 was interrupted (below). This measurement therefore does
  **not** estimate real-world confirmation rate; it mostly measures how hard
  these repos are to boot/authenticate in this VM and how noisy the static
  reader is. Any "0 confirmed" claim without those denominators would be dishonest.
- Manual audit of all 20 candidates (single reviewer): only **3/20** look like
  genuine missing-ownership candidates; 17/20 are false positives
  (admin-only routes, public-by-design resources, or author checks in
  controllers the reader cannot see). Static precision in this sample ≈ 15%.

## Full table (all 10, selection order)

Candidate = `read_express_code` object endpoint (`:param`) with `has_auth`
and no ownership check in the route-handler span. Not-tested =
candidates − confirmed − unconfirmed.

| # | Repo (commit) | Attempted | Booted | Authenticated | Endpoints read | Candidates | Confirmed | Unconfirmed | Not-tested | Semgrep hits | Exact reason / note |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | aichbauer/express-rest-api-boilerplate (`fa0fa7cf8979`) | yes | no | no | 1 | 0 | 0 | 0 | 0 | 0 | `npm install` exceeded 300s timebox (proxy latency ~20s/fetch, old dep tree). Reader found only `ALL /private/*`; routes are config objects, invisible to the reader. |
| 2 | trulymittal/API-Authentication-NodeJs (`04a2706aa02b`) | yes | no | no | 5 | 0 | 0 | 0 | 0 | 0 | `npm install` exceeded 300s timebox. No object endpoints; `verifyAccessToken` middleware not recognised as auth by reader regex. |
| 3 | adnanrahic/securing-restful-apis-with-jwt (`1115a8145569`) | yes | **yes** | no | 9 | 0 | 0 | 0 | 0 | 1 | Installed in 78s, booted on loopback. Register at `/api/auth/register` timed out (no MongoDB in VM); AccountPool login failed on 9 path variants. `VerifyToken` (capital V) not recognised as auth; `GET/DELETE /:id` user routes had no auth middleware in reader view. |
| 4 | dipakkr/node-auth (`31f5852961d8`) | yes | no | no | 2 | 0 | 0 | 0 | 0 | 0 | Installed in 33s; process exited rc=1 on MongoDB connection failure before answering loopback. |
| 5 | MarkKhramko/nodejs-express-jwt (SHA not captured) | partial | no | no | 1 | 0 | 0 | 0 | 0 | 0 | Runtime restart killed the run during this repo; orphaned clone deleted under execution-risk hold. Static capture pre-restart only; boot/auth not attempted. |
| 6 | davellanedam/node-express-mongodb-jwt-rest-api-skeleton (`50b15eb84fb6`) | static-only | no | no | 21 | 6 | 0 | 0 | 6 | 0 | Install attempts SIGTERM-killed by environment load (twice, ~3–4 min in). Static-only pass. All 6 candidates manually adjudicated admin-only (below). |
| 7 | CROSP/blog-api-nodejs-example (`cc5f0dc6f7fd`) | static-only | no | no | 9 | 0 | 0 | 0 | 0 | 6 | Static-only pass. Reader saw no auth middleware on post/user `/:id` routes (auth applied elsewhere), so 0 candidates despite 6 Semgrep param-lookup hits in `app/handler/post.js`. |
| 8 | fazt/mern-crud-auth (`55bb6e20a4ce`) | static-only | no | no | 10 | 3 | 0 | 0 | 3 | 2 | Static-only pass. All 3 candidates manually adjudicated suspected missing-ownership (details withheld pending coordinated disclosure); **not confirmed** — never booted. |
| 9 | TonyMckes/conduit-realworld-example-app (`5e127d8569b3`) | static-only | no | no | 21 | 11 | 0 | 0 | 11 | 9 | Static-only pass. All 11 manually adjudicated false positives / public-by-design (below). |
| 10 | fsojitra/Registration-Login-and-CRUD-Action-using-MERN-stack (`ea9775f20c92`) | static-only | no | no | 7 | 0 | 0 | 0 | 0 | 0 | Static-only pass. CRUD via POST body ids (`/update-product` etc.), no `:param` object endpoints for the reader to flag. |
| | **Total** | **10** | **1** | **0** | **86** | **20** | **0** | **0** | **20** | **18** | |

## Denominators

- Repos attempted (static): 10/10. Boot attempted: 4/10 (repos 1–4; repo 5
  interrupted, repos 6–10 static-only after environment kills).
- Booted: 1/4 boot-attempted (1/10 overall). Authenticated: 0/1 booted.
- Candidates confirm-tested: 0/20. Confirmed: 0. Unconfirmed (clean/suspected
  after a real owner/attacker test): 0. Not-tested: 20/20.
- Manual audit sample: all 20 candidates across 3 repos (single reviewer).

## Manual audit sample (single-reviewer, handler/controller code read)

- **One repo — 3/3 candidates look genuine (suspected, unconfirmed).**
  List/create handlers are owner-scoped; the three object handlers fetch
  by id alone with no owner scope. Repo/endpoint details are withheld
  from this public file pending coordinated disclosure (private
  `CANDIDATES.md`, not committed). Needs a booted two-account test
  before anyone calls this confirmed.
- **davellanedam skeleton — 6/6 false positives.** Every candidate route
  (`GET/PATCH/DELETE /:id` for cities and users) also carries
  `roleAuthorization(['admin'])` on the next line; the reader's middleware
  capture missed it. Admin-only by design, not ordinary-user IDOR.
- **TonyMckes/conduit — 11/11 false positives / public-by-design.**
  RealWorld articles/profiles/comments are public resources; follow/favorite
  act for the caller; article update/delete check
  `loggedUser.id !== article.author.id` in the controller, which the
  route-file reader cannot see.

## What this says about AegisOps (reader + confirmation)

1. **Auth-middleware recognition is brittle**: `verifyAccessToken` and
   `VerifyToken` missed (regex is case-sensitive, fixed name list); auth
   applied via `app.use` mounts or config-object routes is invisible
   (repos 1, 5, 7). Candidate generation silently under-counts.
2. **Ownership checks in controllers are invisible** when routes delegate to
   named handlers (repo 9), and **role middleware on following lines** is
   missed (repo 6) — together these produced 17/20 false positives.
3. **Body-id CRUD is invisible** (repo 10: POST `/update-product` with id in body).
4. **Confirmation never got to run**: no MongoDB/MySQL in the VM, npm installs
   through the egress proxy take minutes (two 300s timeouts), and the
   environment SIGTERM-killed long installs after a runtime restart.
   AccountPool's username/password-JSON + `token`-field capture also remains
   untested against a real app (the one booted app died at register on Mongo).
5. Semgrep local rules (18 hits) complemented the reader where it was blind
   (repo 7: 6 hits vs 0 candidates; repo 8: corroborated) but also cannot
   adjudicate ownership alone.

## Methodology

- Selection: `gh search repos`, JS, non-fork/non-archived, 30–1000 stars,
  ≤~4 MB, Express+auth description; stratified 5 auth-API + 5 CRUD/object;
  fixed in `SELECTION.md` before any clone/analysis; no substitutions.
- Per repo, serially: shallow clone (`--depth 1`) into `work/`, commit SHA,
  `read_express_code`, Semgrep 1.187.0 with local `semgrep-rules.yaml`
  (3 authz patterns, no downloads), raw outputs + hashes under `raw/<repo>/`.
- Boot attempt (repos 1–4): `npm install --ignore-scripts --omit=dev`
  (serialized, 300s timebox, shared cache under `work/`, since deleted),
  start entry from `scripts.start`/`main`/convention on a random loopback
  port, scrubbed env (PATH/HOME/PORT/NODE_ENV + dummy JWT/DB values;
  proxy/CA vars passed to npm only, never to the app), wait-for-ready 30s.
  `--ignore-scripts` noted: native deps (bcrypt/sqlite3) may fail at runtime.
- Auth/confirm design (never reached): register two local accounts via the
  app's own register endpoint, login via `AccountPool`, `confirm_idor`
  read-only GET with owner marker, owner-control required.
- Harness fixes during the run (same fixed list, disclosed): Semgrep wrapper
  needs real `$HOME`; npm needs proxy+CA vars or it hangs; prod-only installs
  + shared cache + maxsockets for proxy latency. Repo 1 was re-run after
  these fixes and still timed out; its recorded result is the final run.
- Cleanup: all clones, `node_modules`, and the npm cache deleted; `work/` empty.

## Honest limits

- n=10, small/star-modest Express apps only; not representative of production
  Express services. Boot/auth denominator is 4, confirmation denominator is 0.
- Static-only pass for repos 6–10 was an environment-driven deviation from the
  plan, recorded per-repo above; a re-run in a quieter VM with MongoDB/MySQL
  available (or in-memory substitutes) is needed before any confirmation-rate
  or precision/recall claim.
- Manual audit is single-reviewer and read route+controller code only;
  suspected ≠ confirmed. No external disclosure was made or attempted.

## Round-3 addendum (v16.3.0, same 20-candidate denominator, dev set)

Reader blind spots fixed in FP-frequency order (conduit 11, skeleton 6):
role middleware detection (`roleAuthorization(['admin'])`), ownership
checks in named controllers (incl. `loggedUser.id !== article.author.id`,
same-name frontend/backend collision resolved toward controllers),
auth names `verifyAccessToken`/`VerifyToken`, config-object routes.
Every dismissal carries an auditable `suppressed_reason` code.

Re-run on the same 3 candidate repos at the same commits
(`50b15eb84fb6`, `5e127d8569b3`, `55bb6e20a4ce`), static only, clones
deleted after capture: candidates **20 -> 11** (3 suspected-genuine
retained, 8 public-by-design conduit routes remain), suppressed 9
(6 role-restricted, 3 ownership-check-in-controller). False positives
in this sample: **17/20 -> 8/20**. Caveat, loudly: we tuned on these
20, so they are now a dev set; no held-out precision claim. The 8
remaining FPs are public-by-design resources a static reader cannot
adjudicate — that is what dynamic confirmation (and the labeled
static-only tier) is for. Confirmation rate still unmeasured.

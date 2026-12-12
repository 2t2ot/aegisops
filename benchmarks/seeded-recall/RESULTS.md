# Seeded-mutation recall — results (aggregate only)

Date: 2026-12-12. Local copies only; mutated copies deleted, never
published. This is **seeded recall** — bugs planted by a method we
chose — not real-world recall. Repo names in `raw/` (gitignored).

## Losses first

- **Ownership-removal plants: 0/12 plantable.** None of the 12
  zero-candidate held-out repos had a readable ownership check on
  any object endpoint, so Claude's remove-the-check plant could not
  be performed. Zero candidates there does not mean clean; it means
  the reader sees no authed object surface to judge.
- **Idiom-injection plants: repo-idiom auth 0/4 surfaced, canonical
  `requireAuth` 4/4.** Injecting a known-vulnerable object route
  using each repo's own most-common auth-middleware name
  (verifyJWT, userChecker, validate, validateUser) surfaced
  **none**; the identical route with `requireAuth` surfaced in all
  4 repos that had a readable object route (8/12 had none — mostly
  auth-only boilerplates). Auth-name recognition, not route layout,
  was the wall.
- After broadening auth-name recognition (verifyJWT/*Checker/
  validateUser/isLoggedIn; generic `validate` deliberately still
  not auth), re-measurement on the same plants: **repo-idiom 3/4**
  (the `validate` miss is deliberate and documented), canonical
  4/4. This set is now dev for that fix; no held-out claim.

## Numbers

| Metric | Count |
|---|---|
| Zero-candidate repos attempted | 12 |
| Ownership-removal plantable | 0/12 |
| Repos with readable object route | 4/12 |
| Idiom plants surfaced (before fix) | 0/4 (Wilson 95% CI 0–49%) |
| Canonical plants surfaced | 4/4 (CI 51–100%) |
| Idiom plants surfaced (after fix, dev set) | 3/4 |

Known limits this establishes: auth middleware named outside the
recognized patterns is invisible; ownership checks in shapes the
reader cannot link to a route (service layer, nested
`job.companies.user_id`, query-scoping) are invisible; 8/12 sampled
repos expose no readable object route at all. Next recall claim
needs a fresh pre-registered set after the Dec 19 freeze.

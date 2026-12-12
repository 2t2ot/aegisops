# Held-out static run — results (aggregate only)

Date: 2026-12-12. Pre-registration: `PREREGISTRATION.md`, committed
before selection; frozen tag `heldout-freeze-v16.4.0`. Static tier
only — nothing booted, no requests to deployed instances, no
maintainer contact. Single reviewer, rubric-first labeling. This
measures the **candidate review rate**, not exploit precision, and
makes **no recall claim** (no ground truth).

## Losses first

- **15 candidates from 30 repos; only 6/15 (40%) labeled real**
  (suspected missing ownership, unconfirmed). 6/15 false positives,
  3/15 public-by-design, 0 unclear.
- 24/30 repos produced zero candidates; 4/30 produced zero readable
  endpoints (reader blind spots / non-Express layouts). Candidate
  yield is thin: this sample cannot support a tight precision claim.
- Suppression audit (all 14 suppressed): 1 ownership-check correct;
  13 role-restricted demotions where intra-role ownership is **not
  proven** by the role check alone — labeled unverified, not safe.
  0 confirmed suppression false negatives, 13/14 unverified.

## Numbers

| Metric | Count |
|---|---|
| Repos attempted (static) | 30 |
| Endpoints read | 376 |
| Repos with ≥1 candidate | 6/30 |
| Candidates | 15 |
| Labeled real (suspected, unconfirmed) | 6/15 = 40% (Wilson 95% CI 20–64%) |
| Public-by-design | 3/15 |
| False positives | 6/15 |
| Unclear | 0/15 |
| Suppressed (demoted, auditable) | 14 (13 role-restricted, 1 ownership-check) |
| Suppression audit | 14/14 reviewed; 0 confirmed real, 13 unverified intra-role |

False-positive causes (reader blind spots, recorded not fixed on this
set): ownership validation in a service layer (3), userId threaded
through validator/controller (2), token-as-credential route matched
as auth (1). Public-by-design: social like/unlike/comment on public
posts (3). Suspected-real details are withheld pending coordinated
disclosure (private file, not committed); no repo with an unresolved
suspected issue is named here.

## Deviations from pre-registration (logged)

1. The first 4 search queries yielded only 3 repos passing all
   filters (staleness: most tutorial repos untouched >18 months).
   Same filters, 14 additional queries added in `select.py` until 30
   passed. Selection remained mechanical encounter order.
2. Toy-app exclusion (<15 routes) was not applied as substitution:
   reader endpoint count is itself a reader-quality signal, so
   substituting on it would bias the sample. All 30 kept; 9/30 had
   ≥15 endpoints read, 21/30 fewer — reported, not hidden.
3. Labeling required re-cloning the 6 candidate repos to read
   controller/service code (route snippets alone were insufficient).
   Same frozen reader output; no re-run, no tuning.

## What this does not show

Confirmation rate on real apps (still unmeasured; round-2 boot wall
1/10 stands), recall, or production representativeness (search-drawn
small Express apps skew tutorial/boilerplate). Next held-out claim
needs a fresh pre-registered set; this set is now dev for any fix
motivated by its false-positive causes.

## Addendum (round 5, post-freeze): suppression re-audit

The frozen result above stands as tagged. Hand re-audit of all 14
suppressed items against controller code (documented post-freeze
change, no longer held out):

- Before (as labeled): 1 verified safe, 13 unverified, 0 real.
- After: **13 verified safe, 0 unverified, 1 real.** The 13 role
  demotions split into 8 admin-only (privileged, verified), 4
  user-level-role routes whose controllers do verify ownership in
  a nested shape the reader misses, and **1 user-level-role route
  with no ownership check at all — a genuine suppression false
  negative** (details withheld pending coordinated disclosure).
  "0 confirmed false negatives" was not a clean result; it is
  corrected here to 1/14.
- Rule fix shipped v16.5.0: role restriction demotes only when
  plainly singleton/privileged (admin/internal); user-level role +
  object-ID stays a visible candidate with the conflict recorded.
  Under the new rule that false negative surfaces as a candidate;
  the 4 controller-verified routes also surface (false positives
  until nested-ownership reading lands).

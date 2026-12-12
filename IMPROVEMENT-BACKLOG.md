# Improvement backlog (reordered Dec 12 product direction)

Done: Phase 1 IDOR/BOLA Express end-to-end + WebGoat gate; Claude-loop
rounds 1-5 (SARIF-in verifier, credential config/bootstrap, zero-setup
demo + reader blind spots, public-by-design suppression + held-out run,
privileged-only role suppression + seeded recall + packaging);
round 6 state-verified write-class BOLA (sandbox-only).

Next, biggest lever first:
1. Juice Shop authed run (Claude round 6, 1-day hard cap): Express +
   sqlite, two pre-registered accounts, read+write class, publish
   whatever happens; if it does not boot/auth in a day, record and drop.
   Confirmation rate on real apps still unmeasured (boot 1/10, 0 confirmed).
2. Seeded recall at usable n (>=30 plants, >=10 repos not used for
   tuning, by category with interval) — replaces quoting 3/4.
3. Coverage report + mutation testing on detectors.
4. Retry other blocked benchmarks (Juice Shop, NodeGoat, crAPI) locally vs
   Nuclei/ZAP. DVWA needs ashly's explicit go-ahead (Dec 12) — do not
   silently retry.
5. Freeze Dec 19; SLAY final sync Dec 24, Zyrelyx Dec 30. Packaging
   only after freeze.

Hands-items (reported Dec 12, do not re-ask): PyPI trusted-publisher
registration; workflow-scope token for release workflow.

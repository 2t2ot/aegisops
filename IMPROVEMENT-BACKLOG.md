# Improvement backlog (reordered Dec 12 product direction)

Done: Phase 1 IDOR/BOLA Express end-to-end + WebGoat gate; Claude-loop
rounds 1-5 (SARIF-in verifier, credential config/bootstrap, zero-setup
demo + reader blind spots, public-by-design suppression + held-out run,
privileged-only role suppression + seeded recall + packaging);
round 6 state-verified write-class BOLA (sandbox-only).

Next, biggest lever first:
1. Confirmation rate on real apps (still unmeasured: boot 1/10,
   0 confirmed) — sqlite/in-memory Express targets that boot without
   Mongo/MySQL; publish losses first.
2. Coverage report + mutation testing on detectors.
3. Retry blocked benchmarks (Juice Shop, NodeGoat, crAPI) locally vs
   Nuclei/ZAP. DVWA needs ashly's explicit go-ahead (Dec 12) — do not
   silently retry.
4. Freeze Dec 19; SLAY final sync Dec 24, Zyrelyx Dec 30. Packaging
   only after freeze.

Hands-items (reported Dec 12, do not re-ask): PyPI trusted-publisher
registration; workflow-scope token for release workflow.

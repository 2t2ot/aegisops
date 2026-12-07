# AegisOps drift report v10 — posture time machine

Runs: weak (baseline) (13/100) → drifted (XSS fixed, /.aws exposed) (13/100) → fixed (100/100)

## Baseline → drifted (seeded deploy: XSS fixed, /.aws/credentials exposed)

- Resolved: 1
- New: 1
- Drifted: 2

## Regression semantics

If the weak estate returned after the fixed run, 54 findings would be closed→reopened regressions and fire monitoring alerts (see saas-demo-receipt.json).

The demo timeline scrubber uses history-v10.json pairwise diffs: pick any two runs → score delta + new/resolved/drifted.

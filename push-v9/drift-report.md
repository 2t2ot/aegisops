# AegisOps drift report — scheduled re-probe diff

Seeded change between runs: XSS reflection fixed; /.aws/credentials newly exposed.
Posture score: 13 → 13 · Findings: 38 → 38

## Resolved since last run
- ✅ User input reflected unescaped (XSS candidate)

## New since last run
- 🔴 Sensitive file publicly reachable: /.aws/credentials

## Drifted (same finding, changed evidence/severity)
- 🟡 Double payment accepted (no idempotency on pay transition)
- 🟡 Spurious state transition: shipped order can be cancelled

AegisOps drift mode re-probes on a schedule and diffs runs, so a deploy that fixes one hole while opening another is caught the same day — continuous posture monitoring, not one-shot scanning.

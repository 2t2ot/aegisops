# AegisOps v13 notes (Dec 8, 2026)

## Security fix: empty-token ownership bypass (critical)

`verify_ownership_wellknown` checked `token in body`. An empty token is a
substring of every body, so `--deep --require-ownership` with no token
passed the ownership gate against any host answering 200 on every path
(SPA catch-alls) and continued active probing. Found by external code
review; reproduced locally before the fix (run completed, score 82/100).

Fix (`aegisops/safety.py`): `_valid_ownership_token` requires the
`aegisops-verify=` prefix plus at least 16 chars of entropy (generated
tokens carry 32 hex). Empty, whitespace, short, and non-string tokens
refuse on both the DNS-TXT and well-known paths and at the
`verify_ownership` entry point.

Verified after the fix:
- Local catch-all server (200 on every path), `--deep
  --require-ownership`, no token → `REFUSED: ownership not verified ...`
  exit 3, zero probe traffic.
- Same server serving a generated token at
  `/.well-known/aegisops-verification.txt` with `--ownership-token` →
  `Ownership verified ... via well-known`, run proceeds.
- Regression tests: `EmptyTokenOwnershipRefusalTests` (empty,
  whitespace, short, None tokens refused on both paths; generated token
  still verifies).

## Replay determinism fix: volatile evidence text

The findings hash covers `evidence`. The OSV-unavailable finding put the
raw exception text in `evidence`, so a live run ("Tunnel connection
failed: 403...") hashed differently from its replay ("OSV replay status
0") and `hash match` failed. Evidence is now the stable string
"OSV API unreachable"; the original error moves to `detail`, which the
hash canon excludes. The same volatile-evidence pattern in the probe
error path (`agent.py`) and plugin crash path (`plugins.py`) got the
same treatment (stable evidence + `detail`).

Regression test: `OsvReplayHashStabilityTests` — live-style and
replay-style errors produce identical `findings_hash`, with each error
preserved in `detail`.

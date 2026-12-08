# Security policy

AegisOps is a security tool; its own security matters. This policy is
deliberately honest about what a small, pre-launch project can promise.

## Supported versions

| Version | Supported |
|---|---|
| v14 (current development) | Yes — security fixes land here first |
| v13 | Critical fixes only, until v14 is tagged |
| <= v12 | No |

## Reporting a vulnerability

Please report suspected vulnerabilities privately, not as public
issues:

- Preferred: GitHub private vulnerability reporting on this repository
  (Security tab → "Report a vulnerability"), if enabled.
- Alternative: open a GitHub issue titled "security contact request"
  with no technical details, and a maintainer will arrange a private
  channel.

Include: affected version/commit, a minimal reproduction against a
target you own, and the impact you believe it has. Do not test against
third-party systems you are not authorized to test — AegisOps' own
authorization model (see `docs/THREAT-MODEL.md`) applies to its
researchers too.

## What to expect (no fake SLAs)

This is a small open-source project, not a vendor with a staffed
security team. Honestly:

- We aim to acknowledge reports within a few days, but there is no
  guaranteed response time and no 24/7 coverage.
- Confirmed vulnerabilities get a fix on the development branch and a
  note in `CHANGELOG.md`; credit is given to the reporter unless they
  ask otherwise.
- There is currently **no paid bug-bounty program** for AegisOps
  itself. Reports are welcome on a goodwill basis; we will not pretend
  otherwise.
- Coordinated disclosure: please give us a reasonable window to fix
  before publishing details. We will keep you informed of progress
  rather than going silent.

## Scope notes

- AegisOps is designed to run only against systems the operator owns
  or is authorized to test. Deep (active) probing requires verified
  domain ownership (DNS TXT or `/.well-known/aegisops-verification.txt`)
  for non-loopback targets; see `docs/adr/ADR-001-authorization-engine.md`.
- Findings that amount to "the scanner can be pointed at a target the
  operator chose" are operator misuse, not vulnerabilities — the
  authorization gate, scope allowlists, and SSRF destination policy
  exist to bound that, and bypasses of *those* controls are in scope.

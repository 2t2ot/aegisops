# ADR-001: Centralized authorization engine

Status: Accepted (v14, PR-1)

## Context

Through v13, authorization to probe was enforced piecemeal: the agent
checked ownership when `require_ownership` was set, the server passed
an ownership token through, the scheduler ran whatever was scheduled,
retests re-probed without re-checking, and the MCP server had its own
path. An external review (and the v13 empty-token bypass) showed how
fragile per-path checks are: any entry path that forgets a check
becomes an unauthenticated active scanner. AegisOps' core promise —
"only probe what you're authorized to probe" — needs exactly one
gate, used everywhere.

## Decision

Introduce `aegisops/authz.py` with a single trusted object,
`AuthorizationContext`, and a single decision function,
`check_scope(ctx, target_url, requested_mode)`:

- **Safe (passive) mode never requires a context.** Headers/TLS/public
  files only; zero attack-shaped requests.
- **Deep (active) mode requires a context** that (a) exists, (b) is
  unrevoked and unexpired, (c) whose scope (hosts/ports/mode) covers
  the target, and (d) whose ownership is satisfied.
- **Ownership is satisfied only by proof**: a live DNS-TXT or
  `/.well-known/aegisops-verification.txt` verification
  (`safety.verify_ownership`, with the v13 token-format floor), which
  builds the context via `context_from_ownership`, or a stored tenant
  context recorded after such a verification. A caller-supplied
  context dict may declare scope, but its `ownership_verified` flag is
  never trusted on its own — the server re-derives it from storage or
  live verification (`server._resolve_deep_context`).
- **Every entry path goes through the gate**: CLI, HTTP API
  (`/api/run`), scheduler (deep schedules without a valid context are
  refused and recorded, never run), retest (retesting a deep run is
  itself active probing and requires a still-valid context; refusing
  beats silently downgrading to passive and falsely reporting
  findings resolved), deploy webhooks, and MCP `scan_target`/`retest`.
- Refusals raise `AuthorizationError`, surfaced as `safety.ScopeError`
  at the agent boundary for backward compatibility with existing
  refusal handling (CLI exit 3, HTTP 403).

Network-destination safety (SSRF) is a separate, complementary layer
(`aegisops/netpolicy.py`, PR-2): authorization decides *whether we may
probe this target at all*; netpolicy decides *whether this process may
connect to the address a URL resolves to*, including redirect hops
and DNS-rebinding defense. Both must pass.

## Consequences

- One place to audit, one place to test (`tests/test_v14_authz.py`).
  New entry paths inherit safety by construction if they call the
  gate; a path that bypasses it is a code-review red flag.
- Deep-mode UX costs a verification step per target/tenant (stored
  contexts amortize it). Loopback lab targets keep working without
  ownership ceremony in local development paths that explicitly allow
  them.
- Contexts carry expiry/revocation, so authorization is a lease, not
  a permanent grant — re-verification is required after expiry.
- Verification status: the authz module, server resolution, scheduler
  refusal, retest gating, and MCP gating were read in code during
  v14 integration; end-to-end hosted behavior (multi-instance context
  storage) is roadmap and not claimed.

# AegisOps threat model (v14)

AegisOps is an active security scanner. Its threat model is unusual:
the product *sends attack-shaped traffic on purpose*, so the primary
risk is that traffic going somewhere it must not, or the tool's own
data (credentials, findings, evidence) leaking or being forged.

## Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Authorization to probe (ownership proofs, scope) | `AuthorizationContext`, tenant records, CLI flags | Probing a system without authorization is the worst failure this product can have — legal and ethical, not just technical |
| Test-account credentials | Encrypted credential store (`safety.py`), in-memory auth profiles | Reusable logins to customer estates |
| Findings + evidence bundles | Tenant run store, evidence dirs, SARIF exports | A customer's vulnerability map; also the proof that a finding is real |
| API keys (tenant) | Hashed at rest (sha256), shown once | Full access to a tenant workspace |
| Audit log | Hash-chained JSONL + signed checkpoints | The record that probing stayed authorized |
| The operator's network position | The host running the agent | A scanner is an SSRF/confused-deputy machine if its destinations are attacker-controlled |
| CI supply chain | GitHub Action, workflows | The action runs in customers' CI with their tokens |

## Actors

1. **Operator** — runs AegisOps against estates they own. Trusted,
   but fallible: may paste a wrong URL, reuse a token, or run deep
   mode against staging that shares infra with production.
2. **Tenant user** — authenticated API-key holder in the hosted core.
   Trusted for their own workspace only; must never reach another
   tenant's data or exceed their authorized scope.
3. **Target-side attacker** — controls a scanned site (or a page on
   it): serves redirects to internal addresses, DNS-rebinding
   answers, hostile headers/bodies, bot-block pages designed to make
   the scanner lie.
4. **CI input attacker** — controls workflow inputs (branch names,
   dispatch inputs, PR titles) reaching the GitHub Action.
5. **File-system attacker / dishonest insider** — can read or rewrite
   local files (audit log, credential store, evidence) but does not
   hold the relevant keys.
6. **Network attacker** — on-path between agent and target; can
   observe plaintext traffic, tamper with unencrypted responses.

## Trust boundaries

- **CLI / API / MCP / scheduler → agent gate.** Every entry path must
  pass the same authorization check; no path may construct trust from
  unvalidated caller fields.
- **Agent → network.** Every outbound request crosses into
  attacker-influenced territory (DNS answers, redirects). The
  destination policy is the boundary control.
- **Target responses → findings.** Response data is untrusted input
  to detectors and reports; evidence is recorded verbatim (then
  redacted) and never executed.
- **Tenant → tenant.** The store scopes every read/write by tenant;
  cross-tenant reads return 404, not 403 (no existence oracle).
- **Disk → verifier.** Files on disk are not trusted by verification
  code: hash chains, signed checkpoints, and AEAD tags decide.

## Threats and v14 mitigations

| Threat | Mitigation (v14) | Residual risk |
|---|---|---|
| Deep probing without ownership (incl. empty-token bypass, v13) | Centralized `AuthorizationContext` gate on every entry path; ownership from live DNS-TXT/well-known verification or stored post-verification context only; token format floor (prefix + ≥16 chars) | Ownership proves domain control, not that every host/path in scope is safe to probe; operator judgment still required |
| SSRF / confused deputy via target redirects or DNS rebinding | `netpolicy`: canonicalization (parser-differential defense), obfuscated-IP decoding, destination classification (metadata/loopback/private/CGNAT blocked by default), resolve-once + IP pinning with Host/SNI preserved, per-redirect revalidation | Lab flags (`allow_loopback_lab`/`allow_private_lab`) deliberately lift categories — misconfiguration reopens the hole; TLS to pinned IPs relies on correct SNI handling |
| Shell injection via GitHub Action inputs | Inputs via `env:` only; validated `run-scan.sh` (allowlists, format regexes, bash arrays, quoted expansions); SHA-pinned actions; hostile-input tests | The action still runs with the caller's `GITHUB_TOKEN` permissions; least-privilege `permissions:` in caller workflows remains the caller's job (example workflow shows `contents: read` + `security-events: write`) |
| Credential theft from disk | AES-256-GCM (or RFC 8439-verified ChaCha20-Poly1305 fallback), HKDF-separated keys, 0600 keyfile/store, rotation, legacy migration | Master keyfile on the same disk as the store: an attacker with both files wins. Keyfile custody (separate volume/secret manager) is an operator responsibility, documented in ADR-002 |
| Audit-log rewrite by file owner | Hash chain **plus** HMAC-signed checkpoints under a separated audit key; truncation and rewrite-and-recompute both detected | Checkpoint security depends on the audit key not being co-located with a hostile writer; checkpoints are only as fresh as the last append |
| Evidence bundles leaking secrets | Pre-storage redaction (auth/cookie/API-key headers, Bearer/Basic, JWT/AWS shapes, kv assignments) with correlation markers; idempotent re-redaction on export | Pattern-based: novel secret formats can slip through; redaction is defense-in-depth, not a guarantee — treat bundles as sensitive anyway |
| Cross-tenant data access | Tenant-scoped store paths with traversal guards, hashed API keys + constant-time compare, 404 on cross-tenant reads | JSON-file store is demo-scale; hosted launch moves to Postgres with row-level scoping (roadmap) |
| Scanner overload / abuse of targets | Per-target token-bucket rate limiting in transport, per-tenant concurrency cap (429), kill switch + run cancellation, scheduler error isolation | Rate limits bound request rate, not total scan duration; very large estates still need operator-chosen pacing |
| False findings eroding trust | Deterministic confidence rubric (differential + reproducibility + signal independence), FP-pattern caps, lifecycle states incl. Inconclusive, evidence bundles per finding | Confidence is a heuristic over recorded signals, not proof; a High-confidence finding can still be wrong if the target lies consistently |
| Supply-chain compromise of CI | SHA-pinned actions everywhere, CodeQL + gitleaks + pip-audit + SBOM workflows, `requirements.txt` minimal (one dependency) | Workflows are authored but not yet pushed (workflow-scope token pending); until then CI claims are local-only |

## Out of scope / accepted risks

- **Operator with valid ownership probing their own production** —
  authorized by design; Safe Mode is the default and deep mode is
  opt-in, but AegisOps cannot judge business risk.
- **Host compromise** — if the machine running AegisOps is fully
  compromised, in-memory credentials and keys are exposed. No
  mitigation claimed.
- **Real-money / destructive testing** — excluded by policy; probes
  are designed non-destructive, but "non-destructive" is a design
  goal verified on weak-app benchmarks, not a formal guarantee
  against every possible target.

## Verification

Each mitigation above has tests in `tests/test_v14_*.py` (authz,
netpolicy via tools integration, crypto, action hardening,
reliability, confidence/lifecycle + redaction). Claims in this
document are limited to what those tests and the cited code
demonstrate.

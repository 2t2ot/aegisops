# AegisOps improvement backlog

Ranked by judge-visible capability jump per session. Every item ships
with weak-fire/fixed-silent proof on local weak apps and test growth.
Honest-claims rules (Dec 8 critique pass) apply to all docs.

## Shipped

- **v11 (Dec 7):** route discovery, SQLi/XXE/DOM-XSS/prototype-pollution/
  subdomain-takeover probes, TLS perception fix, live-fetch demo.
  50 checks, 1,138 tests, weak-apps recall 85.5%.
- **v12 (Dec 8):** POST/JSON injection suite (`sqli-post` form+JSON,
  `nosqli` operator auth-bypass with $eq control) closing J01;
  environment-labeled finding counts (67 with OSV / 63 without) in
  JSON + Markdown + HTML from one function; CI workflow refreshed
  locally (push pending ashly's workflow-scope approval).
  52 checks. See V12-NOTES.md.

## Next (ranked)

1. **Framework-aware DOM-XSS dataflow (J02)** — taint tracking through
   common SPA patterns (React/Vue sinks, sanitizer recognition beyond
   name matching). Biggest remaining probe-class gap.
2. **Authenticated multi-account depth** — role-matrix differential:
   same object across 3+ principals (owner / peer / admin), write-path
   IDOR, tenant-boundary probes with per-principal evidence.
3. **GraphQL suite** — batching/alias abuse, field-suggestion schema
   reconstruction when introspection is off, depth/complexity probes
   (non-destructive), mutation authz differentials.
4. **SSRF out-of-band via local listener** — loopback canary already
   exists for XXE; generalize to URL-fetch parameters with
   timing + callback correlation.
5. **JWT attack depth** — RS256→HS256 confusion with fetched JWKS,
   `jku`/`x5u` header injection against local weak app, weak-secret
   dictionary check (bounded, local wordlist).
6. **Cache-poisoning depth** — unkeyed header/cookie reflection
   differentials with cacheability proof (second-request persistence).
7. **OpenAPI/API ingestion depth** — request-body schema fuzzing from
   spec (types, required fields), undocumented-method differentials.
8. **Coverage dashboard per OWASP category** — demo surface showing
   probe coverage + last-fire evidence per category.
9. **PR-loop auto-fix quality** — framework-aware patches (Express/
   Django/Flask snippets) with retest proof per patch.
10. **Race-condition depth** — single-packet-style parallel bursts on
    discovered state-changing POST routes (bounded, local only).

## Standing rules

- Weak-apps headline benchmark stays the published number (apps we
  did not build); seeded-estate numbers are a regression gate only.
- Real-site recall is never claimed; passive mode = "passive checks
  only", never legal authorization.
- No CI claims in README/Devpost until the workflow file is in the
  repo (needs ashly's one-time workflow-scope approval).
- Media gate: any video change needs ashly's preview approval;
  motion-free, highlight frames never cover text.

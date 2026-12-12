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
- **v14 (Dec 8):** security-hardening release (centralized
  authorization/scope engine, tenant isolation, SSRF network
  policy, AES-256-GCM crypto, signed audit checkpoints, lifecycle
  confidence). CI workflows pushed and green; 1,342 tests.
  See V14-NOTES.md.
- **v15 (Dec 10):** framework-aware DOM-XSS dataflow (J02) —
  flow-sensitive taint, interprocedural helper summaries,
  sanitizer aliases + numeric coercion, React/Vue/Angular/Svelte/
  jQuery sinks, router sources, postMessage origin modeling.
  18/18 eval pairs, +49 tests. See V15-NOTES.md.

## Next (ranked)

1. **Authenticated multi-account depth** — role-matrix differential:
   same object across 3+ principals (owner / peer / admin), write-path
   IDOR, tenant-boundary probes with per-principal evidence.
2. **GraphQL suite** — batching/alias abuse, field-suggestion schema
   reconstruction when introspection is off, depth/complexity probes
   (non-destructive), mutation authz differentials.
3. **SSRF out-of-band via local listener** — loopback canary already
   exists for XXE; generalize to URL-fetch parameters with
   timing + callback correlation.
4. **JWT attack depth** — RS256→HS256 confusion with fetched JWKS,
   `jku`/`x5u` header injection against local weak app, weak-secret
   dictionary check (bounded, local wordlist).
5. **Cache-poisoning depth** — unkeyed header/cookie reflection
   differentials with cacheability proof (second-request persistence).
6. **OpenAPI/API ingestion depth** — request-body schema fuzzing from
   spec (types, required fields), undocumented-method differentials.
7. **Coverage dashboard per OWASP category** — demo surface showing
   probe coverage + last-fire evidence per category.
8. **PR-loop auto-fix quality** — framework-aware patches (Express/
   Django/Flask snippets) with retest proof per patch.
9. **Race-condition depth** — single-packet-style parallel bursts on
   discovered state-changing POST routes (bounded, local only).
10. **DOM-XSS cross-file module resolution** — follow imports across
    same-origin script files so helpers defined in another bundle
    resolve (v15 resolves same-file helpers only).

## Standing rules

- Weak-apps headline benchmark stays the published number (apps we
  did not build); seeded-estate numbers are a regression gate only.
- Real-site recall is never claimed; passive mode = "passive checks
  only", never legal authorization.
- No CI claims in README/Devpost until the workflow file is in the
  repo (needs ashly's one-time workflow-scope approval).
- Media gate: any video change needs ashly's preview approval;
  motion-free, highlight frames never cover text.

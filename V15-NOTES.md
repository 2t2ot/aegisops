# AegisOps v15 notes (Dec 10, 2026)

Capability jump: **framework-aware DOM-XSS dataflow** (backlog J02,
the biggest remaining probe-class gap). The v11 detector was a
line-based source→sink scan: single-file, name-matched sanitizers,
no function boundaries, no framework sinks. v15 replaces
`evaluate_dom_xss` in `aegisops/tools.py` with a flow-sensitive
taint engine (`_DomFlow`).

## What the engine does

- **Flow-sensitive taint**: sequential statement processing;
  multi-hop assignments, `+=`, destructuring (`const {id} =
  useParams()`), member flows (`o.html = …`), template literals.
  A clean reassignment kills taint — `q = location.hash; q = 'safe'`
  no longer fires.
- **Interprocedural summaries** (bounded fixpoint): helper functions
  are summarized as *returns-tainted-by-param*, *returns-source*, or
  *sinks-param*. `render(tainted)` fires when `render` sinks its
  parameter; `el.innerHTML = wrap(tainted)` fires when `wrap`
  returns its parameter; a helper returning
  `DOMPurify.sanitize(x)` makes `clean(tainted)` clean. Chained
  helpers resolve.
- **Sanitizer modeling beyond name matching**: sanitizer-call spans
  are removed before taint evaluation (partial sanitization still
  fires: `sanitize(a) + b`), aliases are tracked
  (`const clean = DOMPurify.sanitize`, `const {sanitize} =
  DOMPurify`), and numeric coercion (`Number`, `parseInt`) is
  recognized as markup-safe.
- **Framework sources**: `useParams()`, `useSearchParams()`,
  `useLocation()`, `route.query/params`, `searchParams.get()`, plus
  the classic `location.*`, `document.referrer/URL/cookie`,
  `window.name`, `URLSearchParams`.
- **Framework sinks**: React `dangerouslySetInnerHTML` (`__html:`),
  Vue `v-html`, Angular `bypassSecurityTrustHtml()` and
  `[innerHTML]`, Svelte `{@html}`, jQuery `.html()`/`.append()`/…
  and the `$(taintedHtml)` constructor, `insertAdjacentHTML`,
  `srcdoc`, plus `eval`/`Function`/string-`setTimeout` at high
  severity. Framework text interpolation (React `{x}`, Vue
  `{{ x }}`, Angular `{{ x }}`) is escaped by the framework and is
  deliberately **not** a sink.
- **postMessage modeling**: `event.data` is a source only when the
  handler performs no origin validation. Handlers comparing
  `e.origin`, checking an allowlist (`allowedOrigins.includes`),
  sanitizing the data, or writing via `textContent` stay silent;
  named handlers are resolved.
- **Evidence**: every finding carries its full taint path, e.g.
  `source useParams( -> id destructured (line 3) -> argument to
  render() -> sink .innerHTML assignment inside render() (line 1)`.

## Robustness fixes found by the full-suite run

- DOM-XSS titles are now source+sink-specific: the agent dedupes
  by (title, target), and one generic title collapsed distinct
  flows into a single finding.
- The NoSQLi probe's operator-object usernames crashed both demo
  twins' login handlers (`TypeError: unhashable type: 'dict'`),
  resetting connections and cascading into unrelated probe errors
  under parallel load. Both twins now treat non-string
  credentials as invalid input (the seeded weakness is
  enumeration/auth behavior, not a handler crash).
- `sqli-post` isolates per-candidate failures (one bad candidate
  leg is inconclusive, not a probe error), and route handling in
  the POST-injection probes tolerates missing route fields.

## Proof

- `demo/run_domxss_eval.py` → `evaluation-v15/domxss.json`:
  **18/18 weak/fixed pattern pairs pass** (weak fires, fixed
  silent), and the HTTP bundle check fires 4 findings on the weak
  SPA bundle, 0 on the fixed twin.
- `tests/test_v15_domxss.py`: 49 new tests (unit patterns +
  loopback HTTP integration + end-to-end agent deep run).
  Full suite: **1391 passed, 1 skipped** (v14: 1342 + 1 skipped),
  green 3× (see session report for runtimes).
- The seeded-estate benchmark gate holds. Re-running
  `demo/run_benchmark.py` exposed a v14 integration gap: the
  benchmark constructed default (now passive) agents, so active
  probes were refused and the gate silently degraded to 18/63.
  The harness now builds deep-mode agents with an explicit
  loopback lab `AuthorizationContext` (`lab_agent()`), restoring
  the gate: **60/63 core, 61/63 with plugin** in this VM, where
  the only misses are the two OSV dependency items (OSV lookup
  unavailable from this network — the run reports the labeled
  "OSV lookup unavailable" notice instead) plus the seeded
  plugin-only banner miss. With OSV reachable that is the
  published 62/63 (63/63 with plugin). Fixed twin: 0 findings.
  The committed `benchmark-results.json` (OSV-available recorded
  run) is unchanged.

## Honest limits

- Static analysis only: no JS execution. Taint through
  `eval`-built code, dynamic property names, cross-file module
  graphs, and minified/bundled code with renamed identifiers is
  out of scope for this engine (same-file helpers are resolved;
  cross-file imports are not).
- The weak-apps headline (85.5% recall, v11 measurement) is
  unchanged: v15 is measured separately in
  `evaluation-v15/domxss.json` until the weak-apps aggregate is
  re-measured with the new engine.
- Check count stays 52: v15 deepens the existing `dom-xss` check
  rather than adding a new probe class.

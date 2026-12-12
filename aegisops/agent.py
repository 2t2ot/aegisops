"""AegisOps — autonomous security-posture agent.

Agent loop: PERCEIVE (run tools) -> PLAN (prioritize by severity x exposure)
-> ACT (emit fix artifacts: GitHub issue drafts / header snippets / tickets)
-> VERIFY (re-check after fix, close the loop).

The reasoning layer is pluggable: a deterministic planner ships by default
(works offline, zero keys); if AEGISOPS_LLM_API_KEY is set, an LLM ranks and
explains findings. The agent never needs the LLM to be safe or useful.
"""
import json, os, sys, time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse
from . import tools
from .owasp import annotate as _annotate_owasp
from .compliance import annotate_compliance as _annotate_compliance
from .attackpath import build_paths as _build_paths
from .risk import estate_risk as _estate_risk
from .evidence import bundle_for_finding as _bundle_for_finding
from .evidence import bundle_for_config_finding as _bundle_for_config_finding

SEV_WEIGHT = {"critical": 100, "high": 60, "medium": 30, "low": 10, "info": 1}

# Capped per-severity deductions: many lows cannot mask a critical, and a
# long finding list still yields a readable score instead of flatlining at 0.
SEV_DEDUCTION = {"critical": (16, 48), "high": (8, 24), "medium": (3, 10),
                 "low": (1, 5), "info": (0, 0)}

def posture_score(findings):
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    deduction = 0.0
    for sev, (per, cap) in SEV_DEDUCTION.items():
        deduction += min(cap, per * counts.get(sev, 0))
    return max(0, round(100 - deduction))

def _header_value(name):
    return {
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    }.get(name, "")

def build_downloadable_artifacts(findings, targets):
    """Remediation files a judge/operator can download and apply (v9).

    Emits full server-config files, a unified .patch template, and an
    RFC 9116 security.txt — not just snippets. Pure function of the finding
    set so the demo builder can regenerate identical files from a recorded
    run.
    """
    artifacts = []
    # Only "Missing X header" titles name a header to add; value findings
    # ("CSP allows 'unsafe-inline'…") must not become bogus header names.
    _known = {"Content-Security-Policy", "Strict-Transport-Security",
              "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy",
              "Permissions-Policy"}
    header_names = sorted({f["title"][len("Missing "):-len(" header")]
                           for f in findings
                           if f["check"] == "security-headers"
                           and f["title"].startswith("Missing ")
                           and f["title"].endswith(" header")
                           and f["title"][len("Missing "):-len(" header")] in _known})
    exposed = sorted({f["title"].rsplit(": ", 1)[-1]
                      for f in findings if f["check"] == "exposed-files"
                      and f["title"].rsplit(": ", 1)[-1].startswith("/")})
    # Defense in depth: block the canonical sensitive set, not only the
    # paths observed live (config scan checks the same canonical list).
    canonical = ["/.env", "/.git/config", "/.aws/credentials", "/backup.sql",
                 "/server-status", "/actuator/env"]
    exposed = sorted(set(exposed) | set(canonical))
    if header_names or exposed:
        nginx_lines = ["# AegisOps hardening — include inside the server {} block.",
                       "# Generated from live findings; review before deploying."]
        for n in header_names:
            nginx_lines.append(f'add_header {n} "{_header_value(n)}" always;')
        if exposed:
            nginx_lines += ["",
                            "# Block sensitive paths AegisOps found publicly reachable:"]
            for p in exposed:
                nginx_lines.append(f"location = {p} {{ return 404; }}")
            nginx_lines.append("location ~ /\\.(env|git|svn|aws) { return 404; }")
        artifacts.append({"type": "nginx-config", "title": "aegisops-nginx-hardening.conf",
                          "body": "\n".join(nginx_lines) + "\n"})
        apache_lines = ["# AegisOps hardening — place in the VirtualHost or .htaccess.",
                        "# Generated from live findings; review before deploying.",
                        "<IfModule mod_headers.c>"]
        for n in header_names:
            apache_lines.append(f'  Header always set {n} "{_header_value(n)}"')
        apache_lines.append("</IfModule>")
        if exposed:
            apache_lines += ["", "# Block sensitive paths AegisOps found publicly reachable:"]
            for p in exposed:
                apache_lines.append(f'<LocationMatch "^{p}$">\n  Require all denied\n</LocationMatch>')
        artifacts.append({"type": "apache-config", "title": "aegisops-apache-hardening.conf",
                          "body": "\n".join(apache_lines) + "\n"})
        patch_lines = ["--- a/nginx.conf", "+++ b/nginx.conf",
                       "@@ server block: add AegisOps hardening headers @@"]
        for n in header_names:
            patch_lines.append(f'+    add_header {n} "{_header_value(n)}" always;')
        for p in exposed:
            patch_lines.append(f"+    location = {p} {{ return 404; }}")
        artifacts.append({"type": "patch", "title": "aegisops-hardening.patch",
                          "body": "\n".join(patch_lines) + "\n"})
    if any(f["check"] == "security-txt" for f in findings):
        artifacts.append({"type": "security-txt", "title": "security.txt",
                          "body": ("# RFC 9116 — replace the placeholder contact with a monitored mailbox,\n"
                                   "# then publish at /.well-known/security.txt\n"
                                   "Contact: mailto:security@example.com\n"
                                   "Expires: 2027-12-31T23:59:59.000Z\n"
                                   "Preferred-Languages: en\n")})
    return artifacts


ARTIFACT_FILENAMES = {
    "nginx-config": "aegisops-nginx-hardening.conf",
    "apache-config": "aegisops-apache-hardening.conf",
    "patch": "aegisops-hardening.patch",
    "security-txt": "security.txt",
    "fix-plan": "aegisops-fix-plan.md",
    "nginx-snippet": "aegisops-nginx-headers.txt",
    "apache-snippet": "aegisops-apache-headers.txt",
}


def write_artifacts(actions, outdir):
    """Write downloadable remediation files. Returns the paths written."""
    os.makedirs(outdir, exist_ok=True)
    written = []
    used_names = set()
    for a in actions:
        name = ARTIFACT_FILENAMES.get(a["type"])
        if a["type"] == "github-issue":
            slug = "".join(c if c.isalnum() else "-" for c in a["title"].lower())[:60].strip("-")
            name = f"issue-{slug}.md"
        if not name:
            continue
        if name in used_names:
            stem, dot, ext = name.rpartition(".")
            n = 2
            candidate = f"{stem}-{n}{dot}{ext}" if dot else f"{name}-{n}"
            while candidate in used_names:
                n += 1
                candidate = f"{stem}-{n}{dot}{ext}" if dot else f"{name}-{n}"
            name = candidate
        used_names.add(name)
        path = os.path.join(outdir, name)
        with open(path, "w") as fh:
            fh.write(a["body"] if a["body"].endswith("\n") else a["body"] + "\n")
        written.append(path)
    return written


class AegisAgent:
    def __init__(self, targets, packages=None, log=print, passive=True,
                 auth=None, parallel=8, plugins_dir=None, config_dir=None,
                 seed=None, records_range=(100, 10000), canary_log_url=None,
                 scope=None, require_ownership=False, ownership_token=None,
                 rate_limit_rps=None, audit_log_path=None, kill_switch=None,
                 mode=None, vibe=None, authorization_context=None,
                 should_cancel=None):
        self.targets = targets
        self.packages = packages or []
        self.log = log
        # Safe Mode (v10 product mode): passive checks only — zero
        # attack-shaped requests. Deep Mode: full probes. v14 (PR-1):
        # the default is safe/passive; active probing (deep mode or
        # passive=False) must pass the centralized authorization gate
        # in perceive() — a valid AuthorizationContext covering the
        # target plus satisfied ownership verification. Unknown modes
        # are rejected here, before any traffic.
        if mode is not None and mode not in ("safe", "deep"):
            raise ValueError(
                f"unknown scan mode: {mode!r} (expected 'safe' or 'deep')")
        if mode == "safe":
            passive = True
        elif mode == "deep":
            passive = False
            hosts = {(urlparse(t).hostname or "") for t in targets}
            if not hosts <= {"127.0.0.1", "localhost", "::1"}:
                require_ownership = True
        self.mode = mode or ("safe" if passive else "deep")
        from .authz import coerce_context
        self.authorization_context = coerce_context(authorization_context)
        self.passive = passive  # passive: header/TLS/cookie posture only (third-party safe)
        self.auth = auth  # scope-gated test-account profile (dict) or None
        self.parallel = max(1, int(parallel))
        self.plugins_dir = plugins_dir
        self.config_dir = config_dir
        self.seed = seed
        self.records_range = records_range
        self.canary_log_url = canary_log_url
        self.vibe = vibe or {}  # AI-generated-apps pack config (supabase/firebase)
        # Safety & trust (v10): scope allowlist, ownership gate, rate
        # limiting, hash-chained audit log, kill switch.
        self.scope = list(scope or [])
        self.require_ownership = require_ownership
        self.ownership_token = ownership_token
        self.rate_limit_rps = rate_limit_rps
        self.kill_switch = kill_switch
        # v14 (Worker C): server-set cancellation callback, checked
        # between probes like the kill switch. None = never cancelled.
        self.should_cancel = should_cancel
        self.cancelled = False
        self.halted = False
        self._audit = None
        if audit_log_path:
            from .safety import AuditLog
            self._audit = AuditLog(audit_log_path)
        self.findings = []
        self.trace = []  # agent decision trace (shown in demo/dashboard)
        self.probe_timings = []
        self.exchanges = []  # every recorded HTTP exchange (evidence/replay)
        self._initial_records = {}  # per-target first-GET exchange (header-probe evidence)
        self._discovered_routes = {}  # per-target v11 route inventory (stored in recordings)
        self._plugin_registry = None
        self._plugin_errors = []

    def _step(self, phase, msg):
        self.trace.append({"phase": phase, "message": msg})
        self.log(f"[{phase}] {msg}")

    def _audit_event(self, event_type, detail=None):
        if self._audit is not None:
            self._audit.append(event_type, detail or {})

    def _kill_triggered(self):
        return self.kill_switch is not None and self.kill_switch.triggered()

    def _cancel_triggered(self):
        try:
            return bool(self.should_cancel and self.should_cancel())
        except Exception:
            return False

    def _probe_tasks(self, url, headers, status=200, routes=None, initial_body=""):
        """(probe_name, callable) list for one target. Passive set is the
        frozen v9 third-party-safe profile; full mode adds runtime probes,
        the scope-gated auth pack, plugins, and the honeytoken check.

        FP guard (50-site adjudication): when the initial GET failed
        (status 0) or returned a bot-block/challenge status (403/429/503),
        header-derived posture claims would describe the block page, not
        the site — those probes report one honest "inconclusive" info
        instead of missing-header findings.
        """
        def inconclusive(check):
            reason = ("target unreachable (connection failed)" if status == 0
                      else f"HTTP {status} looks like a bot-block/challenge response")
            return [{"check": check, "severity": "info",
                     "title": f"{check} posture inconclusive",
                     "target": url,
                     "evidence": f"initial GET: {reason}; header posture not measured",
                     "why": "Claims drawn from a failed or blocked response would describe the block page, not the site.",
                     "fix": "Re-run from a network position the site serves normally."}]
        if status == 0 or status in (403, 429, 503):
            header_tasks = [(name, (lambda n=name: inconclusive(n)))
                            for name in ("security-headers", "cookies", "cache")]
        else:
            header_tasks = [
                ("security-headers", lambda: tools.check_security_headers(url, headers)),
                ("cookies", lambda: tools.check_cookies(url, headers)),
                ("cache", lambda: tools.check_cache_headers(url, headers)),
            ]
        tasks = header_tasks
        if self.passive:
            tasks.append(("security-txt", lambda: tools.check_security_txt(url)))
            parsed = urlparse(url)
            if url.startswith("https://") and parsed.hostname:
                tasks.append(("tls", lambda: tools.check_tls(parsed.hostname, parsed.port or 443)))
                tasks.append(("https-redirect", lambda: tools.check_https_redirect(url)))
            # Passive plugins DO run in passive mode (only active/auth
            # plugins are excluded) — the plugin filter below handles it.
            if self._plugin_registry:
                from .plugins import run_plugin_probe
                for probe in self._plugin_registry.probes():
                    if probe["passive"] and not probe["auth"]:
                        tasks.append((probe["name"],
                                      (lambda p: lambda: run_plugin_probe(p, url))(probe)))
            return tasks
        tasks += [
            ("exposed-files", lambda: tools.check_exposed_paths(url, routes)),
            ("cors", lambda: tools.check_cors(url)),
            ("http-methods", lambda: tools.check_methods(url)),
            ("directory-listing", lambda: tools.check_directory_listing(url, routes)),
            ("reflection", lambda: tools.check_reflection(url)),
            ("open-redirect", lambda: tools.check_open_redirect(url)),
            ("security-txt", lambda: tools.check_security_txt(url)),
            ("cache-key", lambda: tools.check_cache_key(url)),
            ("idor-bac", lambda: tools.check_idor_bac(url)),
            ("state-machine", lambda: tools.check_state_transitions(url)),
            ("race", lambda: tools.check_idempotency_race(url)),
            ("ssrf", lambda: tools.check_ssrf_surface(url)),
            ("template-injection", lambda: tools.check_template_injection(url)),
            ("sibling-sweep", lambda: tools.check_sibling_sweep(url)),
            ("jwt-none", lambda: tools.check_jwt_none(url)),
            ("jwt-kid", lambda: tools.check_jwt_kid(url)),
            ("user-enumeration", lambda: tools.check_user_enumeration(url, self.auth)),
            ("path-traversal", lambda: tools.check_path_traversal(url)),
            ("mass-assignment", lambda: tools.check_mass_assignment(url)),
            ("object-injection", lambda: tools.check_object_injection(url)),
            ("graphql-introspection", lambda: tools.check_graphql_introspection(url)),
            ("reset-poisoning", lambda: tools.check_reset_host_poisoning(url)),
            ("monitoring", (lambda: inconclusive("monitoring")) if (status == 0 or status in (403, 429, 503))
             else (lambda: tools.check_monitoring_signals(url, headers, routes))),
            ("robots-disclosure", lambda: tools.check_robots_disclosure(url)),
            ("sourcemap-exposure", lambda: tools.check_sourcemaps(url)),
            ("openapi-exposure", lambda: tools.check_openapi_exposure(url)),
            ("error-disclosure", lambda: tools.check_error_disclosure(url)),
            ("vibe-keys", lambda: tools.check_js_secrets(url)),
            # v11: discovery-driven + new probe classes (EVAL-V10 weakest
            # areas: shifted routes, SQLi/XXE/DOM-XSS classes).
            ("discovered-routes", lambda: tools.check_discovered_routes(url, routes or [])),
            ("sqli", lambda: tools.check_sqli(url, routes)),
            # v12: POST/JSON injection suite (v11 SQLi was GET-only).
            ("sqli-post", lambda: tools.check_sqli_post(url, routes)),
            ("nosqli", lambda: tools.check_nosqli(url, routes)),
            ("xxe", lambda: tools.check_xxe(url, routes)),
            ("dom-xss", lambda: tools.check_dom_xss(url)),
            ("prototype-pollution", lambda: tools.check_prototype_pollution(url, routes)),
            ("subdomain-takeover", lambda: tools.check_subdomain_takeover(url, initial_body)),
        ]
        if self.vibe.get("supabase_url"):
            tasks.append(("supabase-rls", lambda: tools.check_supabase_rls(
                self.vibe["supabase_url"], self.vibe.get("anon_key", ""),
                tuple(self.vibe.get("tables", ("users", "profiles", "orders"))))))
        if self.vibe.get("firebase_url"):
            tasks.append(("firebase-rules", lambda: tools.check_firebase_rules(
                self.vibe["firebase_url"])))
        if self.auth:
            tasks += [
                ("auth-session", lambda: tools.check_auth_session(url, self.auth)),
                ("authz-boundary", lambda: tools.check_authz_boundary(url, self.auth)),
                ("auth-lockout", lambda: tools.check_auth_lockout(url, self.auth)),
            ]
        parsed = urlparse(url)
        if url.startswith("https://") and parsed.hostname:
            tasks.append(("tls", lambda: tools.check_tls(parsed.hostname, parsed.port or 443)))
            tasks.append(("https-redirect", lambda: tools.check_https_redirect(url)))
        if self.canary_log_url:
            tasks.append(("honeytoken", lambda: tools.check_honeytoken(self.canary_log_url)))
        if self._plugin_registry:
            from .plugins import run_plugin_probe
            for probe in self._plugin_registry.probes():
                if probe["passive"] or not self.passive:
                    if probe["auth"] and not self.auth:
                        continue
                    tasks.append((probe["name"],
                                  (lambda p: lambda: run_plugin_probe(p, url))(probe)))
        # v11 replay fidelity: restrict to the recording's probe set.
        allowed = tools.replay_probes()
        if allowed is not None:
            tasks = [(n, fn) for n, fn in tasks if n in allowed]
        return tasks

    def _run_probe(self, url, name, fn):
        if self._cancel_triggered():
            self.cancelled = True
            self.halted = True
            self._audit_event("probe_skipped_cancelled", {"probe": name, "target": url})
            return name, [], [], 0.0
        if self._kill_triggered():
            self.halted = True
            self._audit_event("probe_skipped_kill_switch", {"probe": name, "target": url})
            return name, [], [], 0.0
        tools.start_evidence_recording()
        t0 = time.perf_counter()
        try:
            findings = fn() or []
        except Exception as e:  # probe isolation: surface, never crash the run
            findings = [{"check": name, "severity": "info",
                         "title": f"Probe '{name}' errored",
                         "target": url, "evidence": "probe raised an exception",
                         "detail": f"{type(e).__name__}: {e}"[:200],
                         "why": "A failing probe must be visible, not silently skipped.",
                         "fix": "Investigate the probe/target interaction."}]
        elapsed = time.perf_counter() - t0
        records = tools.stop_evidence_recording()
        # Evidence completeness (v10): every finding ships a non-empty
        # bundle. Header-based probes reuse the target's initial GET
        # exchange; TLS findings carry the handshake observation; a probe
        # that completed without HTTP gets a labeled synthetic record.
        bundle_records = list(records)
        if name == "tls" and not bundle_records:
            host = urlparse(url).hostname or ""
            for obs in tools.tls_observations_log():
                if obs.get("host") == host:
                    bundle_records.append({
                        "method": "TLS", "url": url, "request_headers": {},
                        "request_body": f"TLS handshake probe to {host}:443",
                        "status": 200, "response_headers": {},
                        "response_body": json.dumps(obs, indent=2, default=str)})
        if not bundle_records:
            bundle_records = list(self._initial_records.get(url) or [])
        for f in findings:
            f.setdefault("source", "runtime")
            use_records = bundle_records or [{
                "method": "GET", "url": url, "request_headers": {},
                "request_body": "", "status": 0, "response_headers": {},
                "response_body": (f"probe '{name}' completed without a recorded HTTP "
                                  f"exchange; finding evidence: {f.get('evidence', '')}")}]
            f["evidenceBundle"] = _bundle_for_finding(f, use_records)
        self._audit_event("probe_complete", {"probe": name, "target": url,
                                             "findings": len(findings),
                                             "seconds": round(elapsed, 4)})
        return name, findings, records, elapsed

    def _enforce_authorization(self):
        """Centralized authorization gate (v14 PR-1).

        Every run path funnels through perceive() (run, verify,
        verify_against, replay), so this is the ONE gate all entry
        paths pass. Safe/passive probing needs no context. Active
        (deep) probing requires, for every target: a valid
        AuthorizationContext whose scope covers the target (domain,
        port, mode, expiry, revocation — authz.check_scope) AND
        ownership verification satisfied (recorded on the context at
        build time, or live safety.verify_ownership with the supplied
        token; a successful live verification synthesizes a context so
        the legacy --require-ownership CLI flow keeps working).
        Scope is checked before any ownership traffic.
        """
        from .safety import verify_ownership, ScopeError
        from .authz import check_scope, context_for_targets
        if self.passive or not self.targets:
            self._audit_event("authorization_check",
                              {"mode": "safe", "ok": True,
                               "context": self.authorization_context is not None})
            return
        ctx = self.authorization_context
        if ctx is not None:
            for url in self.targets:
                ok, reason = check_scope(ctx, url, "deep")
                self._audit_event("authorization_check",
                                  {"target": url, "ok": ok, "reason": reason})
                if not ok:
                    raise ScopeError(
                        f"authorization refused: {reason} (target {url}); "
                        f"active probing refused")
        ownership_ok = bool(ctx and ctx.ownership_verified)
        method = ""
        if ownership_ok:
            method = ctx.ownership_method or ctx.authorization_method
        elif self.ownership_token or self.require_ownership:
            for url in self.targets:
                ok, m = verify_ownership(url, self.ownership_token or "")
                self._audit_event("ownership_check",
                                  {"target": url, "ok": ok, "method": m})
                if not ok:
                    raise ScopeError(
                        f"ownership not verified for {url} (DNS TXT or "
                        f"/.well-known/aegisops-verification.txt token required); "
                        f"active probing refused")
                method = m
                self._step("PERCEIVE", f"Ownership verified for {url} via {m}")
            ownership_ok = True
            if ctx is None:
                ctx = context_for_targets(self.targets, method)
                self.authorization_context = ctx
                for url in self.targets:
                    ok, reason = check_scope(ctx, url, "deep")
                    if not ok:
                        raise ScopeError(
                            f"authorization refused: {reason} (target {url}); "
                            f"active probing refused")
        if ctx is None:
            raise ScopeError(
                "authorization refused: active (deep) probing requires a "
                "valid AuthorizationContext covering the target; none "
                "supplied (supply an authorization context or verify "
                "ownership with --require-ownership --ownership-token); "
                "active probing refused")
        if not ownership_ok:
            raise ScopeError(
                f"ownership not verified for {self.targets[0]} (DNS TXT or "
                f"/.well-known/aegisops-verification.txt token required); "
                f"active probing refused")
        if ctx.per_target_rate_limit and not self.rate_limit_rps:
            self.rate_limit_rps = ctx.per_target_rate_limit
        for url in self.targets:
            self._step("PERCEIVE",
                       f"Authorization verified for {url} via "
                       f"{method or ctx.authorization_method or 'authorization-context'}")

    def perceive(self):
        # Safety gates run BEFORE any probe traffic.
        from .safety import enforce_scope, RateLimiter
        enforce_scope(self.targets, self.scope)
        self._enforce_authorization()
        # v14 integration: when the run carries an AuthorizationContext,
        # the transport's destination policy derives from it, so
        # per-tenant authorized domains/ports and lab flags bind every
        # outbound request of this run, redirects included. Lab flags
        # already installed by the operator/test harness are preserved
        # (never silently dropped). Passive runs without a context keep
        # the ambient policy (public-only default / env lab flags).
        if self.authorization_context is not None:
            from dataclasses import replace as _dc_replace
            from .netpolicy import NetPolicy
            _policy = NetPolicy.from_context(self.authorization_context)
            _current = tools.get_netpolicy()
            if _current.allow_loopback_lab or _current.allow_private_lab:
                _policy = _dc_replace(
                    _policy,
                    allow_loopback_lab=_policy.allow_loopback_lab
                    or _current.allow_loopback_lab,
                    allow_private_lab=_policy.allow_private_lab
                    or _current.allow_private_lab)
            tools.set_netpolicy(_policy)
        if self.rate_limit_rps:
            tools.set_rate_limiter(RateLimiter(rate_per_second=self.rate_limit_rps))
        if self.seed is not None:
            tools.set_seed(self.seed)
        if self.plugins_dir and self._plugin_registry is None:
            from .plugins import load_plugins
            self._plugin_registry, self._plugin_errors = load_plugins(self.plugins_dir)
            self._step("PERCEIVE", f"Loaded {len(self._plugin_registry)} plugin probe(s)"
                       + (f"; errors: {self._plugin_errors}" if self._plugin_errors else ""))
        for url in self.targets:
            if self._cancel_triggered():
                self.cancelled = True
                self.halted = True
                self._step("PERCEIVE", "Run cancelled — halting before next target")
                self._audit_event("run_cancelled", {"before_target": url})
                break
            if self._kill_triggered():
                self.halted = True
                self._step("PERCEIVE", "Kill switch triggered — halting before next target")
                self._audit_event("run_halted", {"before_target": url})
                break
            self._step("PERCEIVE", f"Probing {url}" + (" (passive)" if self.passive else ""))
            tools.start_evidence_recording()
            status, headers, initial_body = tools.http_get(url)
            initial_records = tools.stop_evidence_recording()
            self._initial_records[url] = initial_records
            self.exchanges += initial_records
            self._step("PERCEIVE", f"  -> HTTP {status}, {len(headers)} headers")
            # v11 route discovery (full mode only; passive profile stays
            # the frozen third-party-safe set). Discovery fetches are
            # evidence-recorded like probe traffic.
            routes = []
            replay_allowed = tools.replay_probes()
            stored_routes = tools.replay_routes()
            if stored_routes is not None and url in stored_routes:
                # Replay: reuse the recording's route inventory verbatim.
                routes = stored_routes[url]
                self._step("PERCEIVE", f"  -> replay: {len(routes)} recorded route(s)")
            elif (not self.passive and status != 0
                    and (replay_allowed is None or "discovered-routes" in replay_allowed)):
                from .discovery import discover_routes
                tools.start_evidence_recording()
                routes, disc_sources = discover_routes(url, initial_body)
                self.exchanges += tools.stop_evidence_recording()
                self._step("PERCEIVE", f"  -> discovered {len(routes)} route(s) "
                                       f"from {disc_sources or 'no sources'}")
            self._discovered_routes[url] = routes
            tasks = self._probe_tasks(url, headers, status, routes, initial_body)
            results = {}
            if self.parallel > 1 and len(tasks) > 1:
                with ThreadPoolExecutor(max_workers=self.parallel) as pool:
                    futures = {pool.submit(self._run_probe, url, name, fn): name
                               for name, fn in tasks}
                    for fut in futures:
                        name, findings, records, elapsed = fut.result()
                        results[name] = (findings, records, elapsed)
            else:
                for name, fn in tasks:
                    n2, findings, records, elapsed = self._run_probe(url, name, fn)
                    results[n2] = (findings, records, elapsed)
            # Deterministic merge order (probe name) regardless of completion order.
            for name in sorted(results):
                findings, records, elapsed = results[name]
                self.findings += findings
                self.exchanges += records
                self.probe_timings.append({"probe": name, "target": url,
                                            "seconds": round(elapsed, 4),
                                            "findings": len(findings)})
        if self.config_dir:
            from .configscan import scan_config_dir
            config_findings = scan_config_dir(self.config_dir)
            self._step("PERCEIVE", f"Config-as-code scan: {len(config_findings)} config finding(s)")
            for f in config_findings:
                fpath = os.path.join(self.config_dir, f.get("target", ""))
                try:
                    file_text = open(fpath).read()
                except Exception:
                    file_text = f.get("evidence", "")
                f["evidenceBundle"] = _bundle_for_config_finding(f, file_text, self.config_dir)
            self.findings += config_findings
        if self.packages:
            self._step("PERCEIVE", f"Checking {len(self.packages)} dependencies against OSV")
            tools.start_evidence_recording()
            dep_findings = tools.check_dependencies_osv(self.packages)
            dep_records = tools.stop_evidence_recording()
            self.exchanges += dep_records
            for f in dep_findings:
                f.setdefault("source", "runtime")
                f["evidenceBundle"] = _bundle_for_finding(f, dep_records)
            self.findings += dep_findings

    def plan(self):
        # Config/runtime merge: a config finding matching a runtime finding
        # (same check+title) attaches as config evidence on the runtime
        # finding (one weakness, two receipts); unmatched config findings
        # stand alone, source-labeled.
        runtime_by_key = {}
        for f in self.findings:
            if f.get("source") != "config":
                runtime_by_key[(f["check"], f["title"])] = f
        merged = []
        for f in self.findings:
            if f.get("source") == "config":
                twin = runtime_by_key.get((f["check"], f["title"]))
                if twin is not None:
                    twin["source"] = "runtime+config"
                    twin["config_evidence"] = f["evidence"]
                    continue
            merged.append(f)
        # Dedupe by (title, target), then rank severity x recurrence.
        seen, deduped = {}, []
        for f in merged:
            key = (f["title"], f["target"])
            if key not in seen:
                seen[key] = f
                deduped.append(f)
        counts = {}
        for f in deduped:
            counts[f["check"]] = counts.get(f["check"], 0) + 1
        exposure_bonus = {"exposed-files": 15, "cors": 12, "reflection": 10,
                          "open-redirect": 8, "dependencies": 8, "cookies": 5,
                          "ssrf": 15, "idor-bac": 14, "cache-key": 12, "race": 11,
                          "state-machine": 10, "template-injection": 12,
                          "sibling-sweep": 9, "jwt-none": 15, "jwt-kid": 15,
                          "user-enumeration": 6, "https-redirect": 6,
                          "path-traversal": 12, "mass-assignment": 13,
                          "object-injection": 12, "graphql-introspection": 7,
                          "reset-poisoning": 12, "auth-session": 13,
                          "authz-boundary": 14, "auth-lockout": 8,
                          "monitoring": 4, "robots-disclosure": 3,
                          "sourcemap-exposure": 9, "openapi-exposure": 8,
                          "error-disclosure": 6, "config-dockerfile": 10,
                          "honeytoken": 16}
        for f in deduped:
            f["priority"] = (SEV_WEIGHT.get(f["severity"], 1)
                             + exposure_bonus.get(f["check"], 0)
                             + 5 * (counts[f["check"]] - 1))
        # Deterministic order: priority desc, then title/target (replay-safe).
        self.findings = sorted(deduped, key=lambda f: (-f["priority"], f["title"], f["target"]))
        _annotate_owasp(self.findings)
        _annotate_compliance(self.findings)
        # v14 (Worker C): deterministic confidence + fingerprint +
        # initial verification_state per finding (lifecycle store
        # refines state across runs server-side).
        from .lifecycle import annotate_findings as _annotate_lifecycle
        _annotate_lifecycle(self.findings)
        self._step("PLAN", f"{len(self.findings)} findings ranked; top: "
                   + (self.findings[0]["title"] if self.findings else "none"))

    def act(self):
        actions = []
        header_findings = [f for f in self.findings if f["check"] == "security-headers"]
        for f in self.findings:
            if f["severity"] in ("critical", "high"):
                actions.append({"type": "github-issue",
                                "title": f"[AegisOps] {f['title']}",
                                "body": f"**Target:** {f['target']}\n**Severity:** {f['severity']}\n"
                                        f"**Evidence:** {f['evidence']}\n**Why it matters:** {f['why']}\n"
                                        f"**Fix:** {f['fix']}\n\n_Filed autonomously by AegisOps; re-run to verify closure._"})
            elif f["check"] == "security-headers":
                actions.append({"type": "header-snippet", "title": f["title"], "body": f["fix"]})
        if header_findings:
            names = sorted({f["title"].replace("Missing ", "").replace(" header", "")
                            for f in header_findings})
            nginx = "\n".join(f'add_header {n} "{_header_value(n)}" always;' for n in names)
            apache = "\n".join(f'Header always set {n} "{_header_value(n)}"' for n in names)
            actions.append({"type": "nginx-snippet", "title": "Hardening headers (nginx)",
                            "body": nginx})
            actions.append({"type": "apache-snippet", "title": "Hardening headers (Apache)",
                            "body": apache})
        if self.findings:
            steps = "\n".join(
                f"{i}. [{f['severity'].upper()}] {f['title']} — {f['fix']}"
                for i, f in enumerate(self.findings, 1))
            retest = "\n".join(f"python -m aegisops.agent {t}" for t in self.targets)
            actions.append({"type": "fix-plan", "title": "Prioritized fix plan + retest",
                            "body": f"Fix in priority order:\n{steps}\n\nRetest:\n{retest}"})
        actions += build_downloadable_artifacts(self.findings, self.targets)
        self._step("ACT", f"Generated {len(actions)} remediation artifacts "
                          f"({sum(1 for a in actions if a['type']=='github-issue')} issue drafts)")
        return actions

    def verify(self):
        """Re-run perception; report which previous findings persist."""
        before = {(f["title"], f["target"]) for f in self.findings}
        saved, self.findings = self.findings, []
        self.perceive()
        after = {(f["title"], f["target"]) for f in self.findings}
        fixed = before - after
        new = after - before
        still_open = after & before
        if any(t == "OSV lookup unavailable" for t, _tg in after):
            new = {(t, tg) for t, tg in new if t != "OSV lookup unavailable"}
            dep_keys = {(f["title"], f["target"]) for f in saved
                        if f.get("check") == "dependencies"}
            fixed -= dep_keys
            still_open |= dep_keys
        self._step("VERIFY", f"{len(fixed)} findings resolved, {len(still_open)} still open, "
                             f"{len(new)} newly introduced")
        self.findings = saved
        return {"resolved": sorted(fixed), "still_open": sorted(still_open),
                "new": sorted(new)}

    def verify_against(self, new_targets, fix_survival=True):
        """Verify closure against a post-fix deployment (possibly a new host/port).

        Compares by finding title so host/port changes do not mask closure.
        Then mutation-tests the fixes (v10): sibling variants of each
        resolved finding's payload are fired at the fixed deployment —
        a fix that only blocked the literal PoC is caught here.
        """
        before = {f["title"] for f in self.findings}
        before_checks = {f["title"]: f["check"] for f in self.findings}
        saved_targets, saved_findings = self.targets, self.findings
        self.targets, self.findings = list(new_targets), []
        self.perceive()
        after = {f["title"] for f in self.findings}
        fixed, new = before - after, after - before
        still_open = after & before
        # OSV outage during retest cannot verify dependency closure:
        # dependency findings stay open (listed in still_open, never
        # silently dropped); the outage notice is not "new".
        if "OSV lookup unavailable" in after:
            after.discard("OSV lookup unavailable")
            new.discard("OSV lookup unavailable")
            dep_titles = {t for t, c in before_checks.items() if c == "dependencies"}
            fixed -= dep_titles
            still_open |= dep_titles
            self._step("VERIFY", "OSV unavailable during retest: dependency "
                                 "findings held open (closure unverifiable)")
        self._step("VERIFY", f"post-fix deployment: {len(fixed)} findings resolved, "
                             f"{len(still_open)} still open, {len(new)} newly introduced")
        result = {"resolved": sorted(fixed), "still_open": sorted(still_open),
                  "new": sorted(new)}
        if fix_survival and new_targets:
            from .mutations import run_fix_survival
            resolved_checks = sorted({before_checks[t] for t in fixed})
            survival = run_fix_survival(list(new_targets)[0], resolved_checks)
            result["fixSurvival"] = survival
            self._step("VERIFY", f"fix-survival: {survival['summary']}"
                       + (f"; BREACHED: {[b['check'] + ':' + b['mutation'] for b in survival['breached']]}"
                          if survival["breached"] else ""))
        self.targets, self.findings = saved_targets, saved_findings
        return result

    def estate_rollup(self):
        """Multi-target estate scoring (v10): per-target scores + estate
        score weighting the worst target at 50% — one weak storefront
        drags the whole estate, which is how breaches actually work."""
        def _origin(u):
            p = urlparse(u)
            try:
                port = p.port or (443 if p.scheme == "https" else 80)
            except ValueError:
                port = p.netloc  # malformed port: fall back to netloc identity
            return (p.scheme, p.hostname, port)
        per_target = {}
        for url in self.targets:
            # Attribute by parsed origin, not string prefix: ":87712"
            # must not be attributed to target ":8771".
            tf = [f for f in self.findings if _origin(f["target"]) == _origin(url)]
            counts = {}
            for f in tf:
                counts[f["severity"]] = counts.get(f["severity"], 0) + 1
            per_target[url] = {"score": posture_score(tf), "findings": len(tf),
                               "counts": counts}
        scores = [v["score"] for v in per_target.values()] or [100]
        estate_score = round(0.5 * min(scores) + 0.5 * (sum(scores) / len(scores)))
        return {"estateScore": estate_score, "perTarget": per_target,
                "formula": "round(0.5 * worst-target score + 0.5 * mean target score)"}

    def run(self, record_path=None):
        self._step("START", f"AegisOps run over {len(self.targets)} target(s)")
        self._audit_event("run_start", {"targets": list(self.targets),
                                        "passive": self.passive,
                                        "scope": self.scope})
        self.perceive()
        self.plan()
        actions = self.act()
        score = posture_score(self.findings)
        paths = _build_paths(self.findings)
        risk = _estate_risk(paths, self.records_range[0], self.records_range[1])
        self._step("PLAN", f"{len(paths)} attack path(s) chained; worst blast radius "
                   f"{paths[0]['blast_radius'] if paths else 0}")
        from .evidence import bundle_completeness
        completeness = bundle_completeness(self.findings)
        result = {"score": score, "findings": self.findings, "actions": actions,
                  "scanMode": self.mode, "passive": self.passive,
                  "trace": self.trace, "probeTimings": self.probe_timings,
                  "attackPaths": paths, "risk": risk,
                  "evidenceCompleteness": completeness,
                  "discoveredRoutes": self._discovered_routes,
                  "halted": self.halted, "cancelled": self.cancelled}
        # v12: environment-labeled counts travel with the result so the
        # demo, README, and reports render identical arithmetic.
        from .report import environment_summary
        result["environment"] = environment_summary(result)
        if len(self.targets) > 1:
            result["estate"] = self.estate_rollup()
            self._step("DONE", f"Estate score: {result['estate']['estateScore']}/100 "
                               f"across {len(self.targets)} targets")
        self._step("DONE", f"Posture score: {score}/100")
        self._audit_event("run_complete", {"score": score,
                                           "findings": len(self.findings),
                                           "halted": self.halted})
        tools.set_rate_limiter(None)
        if record_path:
            from .replay import build_recording
            config_files = {}
            if self.config_dir and os.path.isdir(self.config_dir):
                for fname in sorted(os.listdir(self.config_dir)):
                    fpath = os.path.join(self.config_dir, fname)
                    if os.path.isfile(fpath):
                        try:
                            config_files[fname] = open(fpath).read()
                        except Exception:
                            pass
            config = {"targets": self.targets, "packages": self.packages,
                      "passive": self.passive, "mode": self.mode,
                      "authorization": (self.authorization_context.to_dict()
                                        if self.authorization_context else None),
                      "auth": self.auth,
                      "seed": self.seed if self.seed is not None else 42,
                      "parallel": 1, "records_range": list(self.records_range),
                      "config_dir": self.config_dir, "config_files": config_files,
                      "plugins_dir": self.plugins_dir,
                      "canary_log_url": self.canary_log_url}
            recording = build_recording(result, self.exchanges,
                                        tools.tls_observations_log(), config)
            with open(record_path, "w") as fh:
                json.dump(recording, fh, indent=2)
            self._step("DONE", f"Recording written to {record_path} "
                               f"(findings hash {recording['findingsHash'][:16]}…)")
        return result

SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

def main(argv=None):
    argv = list(argv if argv is not None else sys.argv[1:])
    if argv[:1] == ["demo"]:
        if len(argv) > 1:
            print("usage: aegisops demo  (no target argument: the demo "
                  "only ever runs against our seeded loopback app)")
            return 2
        from .demo import run_demo
        return 0 if run_demo()["ok"] else 1
    if argv[:1] == ["verify"]:
        if len(argv) > 1:
            print("usage: aegisops verify  (claims ledger, no arguments)")
            return 2
        from .verify import run_verify
        return 0 if run_verify()["ok"] else 1
    if argv[:1] == ["static"]:
        if len(argv) not in (2, 3) or (len(argv) == 3
                                       and argv[2] != "--sarif"):
            print("usage: aegisops static <repo-path> [--sarif]")
            return 2
        from .idor import static_report
        report = static_report(argv[1])
        if len(argv) == 3:
            from .sarif import render_static_sarif
            print(json.dumps(render_static_sarif(report), indent=2,
                             sort_keys=True))
            return 0
        print("## AegisOps static-only tier")
        print(report["label"] + " — nothing here is confirmed; "
              "confirmation needs a booted staging target.")
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    fmt = "json"
    fail_on = None
    passive = True  # v14: default is safe/passive; --deep opts into active probing
    artifacts_dir = None
    evidence_dir = None
    targets = []
    packages = []
    auth = {}
    parallel = 8
    plugins_dir = None
    config_dir = None
    record_path = None
    replay_path = None
    seed = None
    records_range = (100, 10000)
    canary_log_url = None
    scope = []
    require_ownership = False
    ownership_token = None
    rate_limit_rps = None
    audit_log_path = None
    kill_file = None
    jira_out = None
    jira_project = "SEC"
    compliance_out = None
    mode = None
    authz_file = None
    auth_file = None
    auth_keyfile = None
    save_auth_file = None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--format" and i + 1 < len(argv):
            fmt = argv[i + 1]; i += 2; continue
        if a == "--fail-on" and i + 1 < len(argv):
            fail_on = argv[i + 1].lower(); i += 2; continue
        if a == "--passive":
            passive = True; i += 1; continue
        if a == "--artifacts-dir" and i + 1 < len(argv):
            artifacts_dir = argv[i + 1]; i += 2; continue
        if a == "--evidence-dir" and i + 1 < len(argv):
            evidence_dir = argv[i + 1]; i += 2; continue
        if a == "--targets" and i + 1 < len(argv):
            targets += [l.strip() for l in open(argv[i + 1]) if l.strip().startswith("http")]
            i += 2; continue
        if a == "--auth-user" and i + 1 < len(argv):
            auth["username"] = argv[i + 1]; i += 2; continue
        if a == "--auth-pass" and i + 1 < len(argv):
            auth["password"] = argv[i + 1]; i += 2; continue
        if a == "--auth-other-user" and i + 1 < len(argv):
            auth.setdefault("other_user", {})["username"] = argv[i + 1]; i += 2; continue
        if a == "--auth-other-pass" and i + 1 < len(argv):
            auth.setdefault("other_user", {})["password"] = argv[i + 1]; i += 2; continue
        if a == "--victim-marker" and i + 1 < len(argv):
            auth["victim_marker"] = argv[i + 1]; i += 2; continue
        if a == "--parallel" and i + 1 < len(argv):
            parallel = max(1, int(argv[i + 1])); i += 2; continue
        if a == "--plugins" and i + 1 < len(argv):
            plugins_dir = argv[i + 1]; i += 2; continue
        if a == "--config-dir" and i + 1 < len(argv):
            config_dir = argv[i + 1]; i += 2; continue
        if a == "--record" and i + 1 < len(argv):
            record_path = argv[i + 1]; i += 2; continue
        if a == "--replay" and i + 1 < len(argv):
            replay_path = argv[i + 1]; i += 2; continue
        if a == "--seed" and i + 1 < len(argv):
            seed = int(argv[i + 1]); i += 2; continue
        if a == "--records-low" and i + 1 < len(argv):
            records_range = (int(argv[i + 1]), records_range[1]); i += 2; continue
        if a == "--records-high" and i + 1 < len(argv):
            records_range = (records_range[0], int(argv[i + 1])); i += 2; continue
        if a == "--canary-log" and i + 1 < len(argv):
            canary_log_url = argv[i + 1]; i += 2; continue
        if a == "--scope" and i + 1 < len(argv):
            scope.append(argv[i + 1]); i += 2; continue
        if a == "--require-ownership":
            require_ownership = True; i += 1; continue
        if a == "--ownership-token" and i + 1 < len(argv):
            ownership_token = argv[i + 1]; i += 2; continue
        if a == "--rate-limit" and i + 1 < len(argv):
            rate_limit_rps = float(argv[i + 1]); i += 2; continue
        if a == "--audit-log" and i + 1 < len(argv):
            audit_log_path = argv[i + 1]; i += 2; continue
        if a == "--kill-file" and i + 1 < len(argv):
            kill_file = argv[i + 1]; i += 2; continue
        if a == "--jira-out" and i + 1 < len(argv):
            jira_out = argv[i + 1]; i += 2; continue
        if a == "--jira-project" and i + 1 < len(argv):
            jira_project = argv[i + 1]; i += 2; continue
        if a == "--compliance-out" and i + 1 < len(argv):
            compliance_out = argv[i + 1]; i += 2; continue
        if a == "--safe":
            mode = "safe"; i += 1; continue
        if a == "--deep":
            mode = "deep"; i += 1; continue
        if a == "--mode" and i + 1 < len(argv):
            mode = argv[i + 1]; i += 2; continue
        if a == "--authz-file" and i + 1 < len(argv):
            authz_file = argv[i + 1]; i += 2; continue
        if a == "--auth-file" and i + 1 < len(argv):
            auth_file = argv[i + 1]; i += 2; continue
        if a == "--auth-keyfile" and i + 1 < len(argv):
            auth_keyfile = argv[i + 1]; i += 2; continue
        if a == "--save-auth-file" and i + 1 < len(argv):
            save_auth_file = argv[i + 1]; i += 2; continue
        if a.endswith("package.json"):
            packages += tools.parse_package_json(open(a).read())
        elif a.endswith("requirements.txt"):
            packages += tools.parse_requirements(open(a).read())
        elif a.startswith("http"):
            targets.append(a)
        i += 1
    if replay_path:
        from .replay import replay_recording
        recording = json.load(open(replay_path))
        def _factory(config):
            # Replay is offline (recording installed as transport, zero
            # network). Prefer the context snapshot stored at record
            # time; fall back to a replay context covering exactly the
            # recorded targets for pre-v14 recordings.
            from .authz import AuthorizationContext, context_for_replay
            ctx = AuthorizationContext.from_dict(config.get("authorization"))
            if ctx is None and not config.get("passive", True):
                ctx = context_for_replay(config["targets"])
            return AegisAgent(config["targets"], [tuple(p) for p in config["packages"]],
                              passive=config.get("passive", True),
                              authorization_context=ctx,
                              auth=config.get("auth"), parallel=1,
                              seed=config.get("seed", 42),
                              records_range=tuple(config.get("records_range", (100, 10000))),
                              config_dir=config.get("config_dir"),
                              plugins_dir=config.get("plugins_dir"),
                              canary_log_url=config.get("canary_log_url"))
        outcome = replay_recording(recording, _factory)
        print(f"Replay: hash match={outcome['hashMatch']} score match={outcome['scoreMatch']} "
              f"misses={len(outcome['misses'])}")
        print(f"  original {outcome['originalHash'][:16]}… replay {outcome['replayHash'][:16]}…")
        return 0 if outcome["hashMatch"] and not outcome["misses"] else 1
    if not targets:
        print("usage: python -m aegisops.agent <url> [url...] [package.json|requirements.txt] "
              "[--format json|md|html|sarif] [--fail-on critical|high|medium|low] "
              "[--targets file] [--passive|--deep|--mode safe|deep] [--authz-file FILE] "
              "[--require-ownership --ownership-token TOKEN] [--artifacts-dir DIR] [--evidence-dir DIR] "
              "[--auth-user U --auth-pass P [--auth-other-user U2 --auth-other-pass P2]] "
              "[--parallel N] [--plugins DIR] [--config-dir DIR] "
              "[--record FILE] [--replay FILE] [--seed N] [--canary-log URL]")
        return 2
    from .safety import KillSwitch, ScopeError
    if auth_file and auth_keyfile:
        from .safety import load_credentials
        auth = load_credentials(auth_file, auth_keyfile)
    if save_auth_file and auth_keyfile and auth:
        from .safety import save_credentials
        save_credentials(save_auth_file, auth_keyfile, auth)
        print(f"Saved encrypted auth profile to {save_auth_file}")
    authorization_context = None
    if authz_file:
        from .authz import AuthorizationContext
        authorization_context = AuthorizationContext.from_dict(
            json.load(open(authz_file)))
        if authorization_context is None:
            print(f"REFUSED: --authz-file {authz_file} is not a valid authorization context")
            return 3
    try:
        agent = AegisAgent(targets, packages, passive=passive, mode=mode,
                           auth=auth or None, parallel=parallel,
                           plugins_dir=plugins_dir, config_dir=config_dir,
                           seed=seed, records_range=records_range,
                           canary_log_url=canary_log_url, scope=scope,
                           require_ownership=require_ownership,
                           ownership_token=ownership_token,
                           authorization_context=authorization_context,
                           rate_limit_rps=rate_limit_rps,
                           audit_log_path=audit_log_path,
                           kill_switch=KillSwitch(kill_file) if kill_file else None)
    except ValueError as e:
        print(f"REFUSED: {e}")
        return 3
    try:
        result = agent.run(record_path=record_path)
    except ScopeError as e:
        print(f"REFUSED: {e}")
        return 3
    ext = {"json": "json", "md": "md", "html": "html", "sarif": "sarif.json"}.get(fmt, "json")
    out = os.environ.get("AEGISOPS_OUT", f"aegisops-report.{ext}")
    if fmt == "md":
        from .report import render_markdown
        with open(out, "w") as fh:
            fh.write(render_markdown(result))
    elif fmt == "html":
        from .report import render_html
        with open(out, "w") as fh:
            fh.write(render_html(result))
    elif fmt == "sarif":
        from .sarif import render_sarif
        with open(out, "w") as fh:
            json.dump(render_sarif(result), fh, indent=2)
    else:
        with open(out, "w") as fh:
            json.dump(result, fh, indent=2)
    print(f"\nReport written to {out}")
    if artifacts_dir:
        written = write_artifacts(result["actions"], artifacts_dir)
        print(f"Wrote {len(written)} remediation files to {artifacts_dir}/")
    if evidence_dir:
        from .evidence import write_evidence_dir
        manifest = write_evidence_dir(result["findings"], evidence_dir)
        print(f"Wrote {manifest['count']} evidence bundles to {evidence_dir}/ "
              f"(chain head {manifest['head'][:16]}…)")
    if jira_out:
        from .jira import write_jira_payloads
        written = write_jira_payloads(result["findings"], jira_out, project=jira_project)
        print(f"Wrote {len(written)} Jira issue payloads to {jira_out}/ (dry-run)")
    if compliance_out:
        from .compliance_report import write_compliance_report
        paths = write_compliance_report(result, compliance_out)
        print(f"Wrote compliance report: {', '.join(paths)}")
    for f in result["findings"]:
        print(f"  [{f['severity'].upper():8}] {f['title']}  ({f['target']})")
    if fail_on and any(SEV_RANK.get(f["severity"], 0) >= SEV_RANK.get(fail_on, 99)
                       for f in result["findings"]):
        print(f"FAIL: findings at or above '{fail_on}' present")
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

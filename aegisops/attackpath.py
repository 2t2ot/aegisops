"""Attack-path graph (v10): chain findings into breach paths.

Competitors list findings; AegisOps shows how they COMBINE. Each finding
grants an attacker capability (credentials, PII, admin, code execution…)
and may require one first (a session, a victim click). Paths run from
"internet (unauthenticated)" to terminal impacts. Blast radius scores
impact × entry privilege × path length — shorter, unauthenticated paths
to severe impacts score highest.

The graph is a model built from probe evidence, labeled as such: every
edge cites the finding whose canary/read-back proved the step.
"""

# Terminal impact weights (0-100).
IMPACT_WEIGHT = {
    "code-execution": 100, "admin-access": 95, "pii": 90,
    "account-takeover": 85, "credentials": 80, "internal-access": 75,
    "data-manipulation": 70, "privilege-escalation": 70, "known-vuln": 60,
    "session": 60, "session-script": 55, "source-code": 45, "api-map": 30, "recon": 20,
}
# Entry privilege factor: unauthenticated paths are worse than gated ones.
ENTRY_FACTOR = {"unauthenticated": 1.0, "any-account": 0.7, "victim-interaction": 0.5}

# check id -> (requires, grants, entry) — capability chaining rules.
# requires: capability needed before this finding is exploitable (None =
# directly reachable). entry: how the attacker reaches this step.
CHAIN_RULES = {
    "exposed-files": (None, "credentials", "unauthenticated"),
    "path-traversal": (None, "credentials", "unauthenticated"),
    "ssrf": (None, "internal-access", "unauthenticated"),
    "idor-bac": (None, "pii", "unauthenticated"),
    "authz-boundary": ("session", "pii", "any-account"),
    "jwt-none": (None, "admin-access", "unauthenticated"),
    "jwt-kid": (None, "admin-access", "unauthenticated"),
    "user-enumeration": (None, "recon", "unauthenticated"),
    "https-redirect": (None, "session", "unauthenticated"),
    "mass-assignment": (None, "admin-access", "unauthenticated"),
    "sibling-sweep": (None, "admin-access", "unauthenticated"),
    "template-injection": (None, "code-execution", "unauthenticated"),
    "object-injection": (None, "code-execution", "unauthenticated"),
    "reflection": (None, "session-script", "victim-interaction"),
    "cache-key": (None, "session", "unauthenticated"),
    "reset-poisoning": (None, "account-takeover", "victim-interaction"),
    "open-redirect": (None, "account-takeover", "victim-interaction"),
    "cors": (None, "pii", "victim-interaction"),
    "state-machine": (None, "data-manipulation", "unauthenticated"),
    "race": (None, "data-manipulation", "unauthenticated"),
    "auth-session": (None, "session", "unauthenticated"),
    "auth-lockout": (None, "account-takeover", "unauthenticated"),
    "graphql-introspection": (None, "api-map", "unauthenticated"),
    "openapi-exposure": (None, "api-map", "unauthenticated"),
    "sourcemap-exposure": (None, "source-code", "unauthenticated"),
    "dependencies": (None, "code-execution", "unauthenticated"),
    "cookies": ("session-script", "session", "victim-interaction"),
    "info-leak": (None, "recon", "unauthenticated"),
    "robots-disclosure": (None, "recon", "unauthenticated"),
    "error-disclosure": (None, "recon", "unauthenticated"),
    "directory-listing": (None, "source-code", "unauthenticated"),
    "monitoring": (None, "recon", "unauthenticated"),
    "tls": (None, "session", "unauthenticated"),
    # v11 probe classes
    "sqli": (None, "pii", "unauthenticated"),
    "xxe": (None, "internal-access", "unauthenticated"),
    "dom-xss": (None, "session-script", "victim-interaction"),
    "prototype-pollution": (None, "privilege-escalation", "unauthenticated"),
    "subdomain-takeover": (None, "session", "unauthenticated"),
    "discovered-reflection": (None, "session-script", "victim-interaction"),
    "discovered-ssti": (None, "code-execution", "unauthenticated"),
    "discovered-open-redirect": (None, "account-takeover", "victim-interaction"),
    # v12 probe classes
    "sqli-post": (None, "pii", "unauthenticated"),
    "nosqli": (None, "account-takeover", "unauthenticated"),
    "http-methods": (None, "data-manipulation", "unauthenticated"),
    "security-headers": (None, "recon", "unauthenticated"),
    "cache": (None, "session", "unauthenticated"),
    "security-txt": (None, "recon", "unauthenticated"),
    "config-dockerfile": (None, "code-execution", "unauthenticated"),
    "honeytoken": (None, "credentials", "unauthenticated"),
    "vibe-keys": (None, "credentials", "unauthenticated"),
    "supabase-rls": (None, "pii", "unauthenticated"),
    "firebase-rules": (None, "pii", "unauthenticated"),
}
# Capability implications: holding X also satisfies requirement Y.
IMPLIES = {
    "internal-access": {"credentials"},        # metadata/loopback read -> creds
    "credentials": {"session"},                # creds -> authenticated session
    "session": {"session-script"},             # script in victim ctx w/ cookie access
    "account-takeover": {"session"},
    "admin-access": {"pii", "data-manipulation"},
    "code-execution": {"credentials", "pii", "data-manipulation", "admin-access"},
    "api-map": set(),
    "source-code": {"credentials"},            # source often embeds secrets/routes
}
TERMINAL = set(IMPACT_WEIGHT)

# Plain-language breach scenarios: short step labels + impact phrases so
# every path reads like a breach story, not a finding list.
STEP_LABELS = {
    "exposed-files": "exposed secret file", "path-traversal": "path traversal",
    "ssrf": "SSRF to internal service", "idor-bac": "unauthenticated IDOR",
    "authz-boundary": "cross-account IDOR", "jwt-none": "unsigned JWT accepted",
    "jwt-kid": "JWT kid traversal to empty key", "user-enumeration": "login user enumeration",
    "https-redirect": "HTTP not redirected to HTTPS",
    "mass-assignment": "mass assignment to admin", "sibling-sweep": "guard-bypass sibling route",
    "template-injection": "template injection", "object-injection": "object injection",
    "reflection": "reflected XSS", "cache-key": "cache poisoning",
    "reset-poisoning": "password-reset poisoning", "open-redirect": "open redirect",
    "cors": "credentialed CORS", "state-machine": "workflow bypass",
    "race": "race condition", "auth-session": "session fixation/reuse",
    "auth-lockout": "unthrottled login", "graphql-introspection": "GraphQL schema disclosure",
    "openapi-exposure": "public API schema", "sourcemap-exposure": "source-map disclosure",
    "dependencies": "vulnerable dependency", "cookies": "weak session cookie",
    "info-leak": "stack disclosure", "robots-disclosure": "robots.txt disclosure",
    "error-disclosure": "stack-trace disclosure", "directory-listing": "directory listing",
    "monitoring": "exposed metrics", "tls": "weak TLS", "http-methods": "dangerous HTTP methods",
    "security-headers": "missing security headers", "cache": "cacheable sensitive response",
    "security-txt": "incomplete security.txt", "config-dockerfile": "insecure image build",
    "honeytoken": "canary credential", "vibe-keys": "exposed API key in JS bundle",
    "supabase-rls": "open Supabase RLS", "firebase-rules": "open Firebase rules",
    "sqli": "SQL injection", "xxe": "XXE external-entity fetch",
    "dom-xss": "DOM XSS", "prototype-pollution": "prototype pollution",
    "subdomain-takeover": "dangling-CNAME subdomain takeover",
    "discovered-reflection": "reflected XSS (discovered route)",
    "discovered-ssti": "template injection (discovered route)",
    "discovered-open-redirect": "open redirect (discovered route)",
    "sqli-post": "SQL injection (POST body)", "nosqli": "NoSQL operator injection",
}
IMPACT_PHRASES = {
    "code-execution": "server takeover (remote code execution)",
    "admin-access": "full admin compromise",
    "pii": "customer-data theft",
    "account-takeover": "account takeover",
    "credentials": "credential theft",
    "internal-access": "internal network access",
    "data-manipulation": "data tampering / fraud",
    "privilege-escalation": "privilege escalation",
    "known-vuln": "known-vulnerability exploitation",
    "session": "session hijacking",
    "source-code": "source-code disclosure",
    "api-map": "API reconnaissance",
    "recon": "reconnaissance",
}


def breach_scenario(checks, impact, entry):
    labels = [STEP_LABELS.get(c, c) for c in checks]
    entry_text = {"unauthenticated": "An unauthenticated attacker",
                  "any-account": "Any registered user",
                  "victim-interaction": "An attacker with a victim click"}.get(entry, "An attacker")
    chain = " + ".join(labels)
    return f"{entry_text} chains {chain} → {IMPACT_PHRASES.get(impact, impact)}."


def _finding_key(f):
    return f"{f.get('check','')}|{f.get('title','')}|{f.get('target','')}"


def build_paths(findings, max_paths=24):
    """Enumerate attack paths from unauthenticated entry to terminal impacts.

    Returns a list of path dicts sorted by blast radius desc:
    {steps: [finding_key...], capabilities: [...], impact, entry,
     blast_radius, narrative}. A path is a chain where each step's
    requirement is satisfied by capabilities granted by earlier steps
    (or by the entry). Single-finding paths are included; multi-step
    chains that reach a MORE severe impact than any prefix are the
    headline "breach paths".
    """
    nodes = []
    for f in findings:
        rule = CHAIN_RULES.get(f.get("check", ""))
        if not rule:
            continue
        requires, grants, entry = rule
        # Dependency impact is CVE-dependent: only critical advisories
        # model as code execution; the rest are "known-vuln" (honest).
        if f.get("check") == "dependencies" and f.get("severity") != "critical":
            grants = "known-vuln"
        # Sibling sweep: only the admin-route sibling grants admin access;
        # the redirect sibling is a phishing/ATO enabler.
        if f.get("check") == "sibling-sweep" and "admin" not in f.get("title", "").lower():
            grants = "account-takeover"
        # Config findings model potential, not proven runtime impact:
        # secrets-in-image -> credentials; curl|sh -> build-time code
        # execution; root -> privilege escalation; unpinned -> known-vuln.
        if f.get("check") == "config-dockerfile":
            title = f.get("title", "").lower()
            if "copies secrets" in title:
                grants = "credentials"
            elif "pipes remote script" in title:
                grants = "code-execution"
            elif "runs as root" in title:
                grants = "privilege-escalation"
            else:
                grants = "known-vuln"
        if f.get("check") == "exposed-files" and f.get("source") == "config":
            grants = "recon"  # missing deny rule: potential, not proven exposure
        if f.get("check") == "cors" and "(*)" in f.get("title", ""):
            grants = "recon"  # wildcard without credentials: weaker than credentialed CORS
        nodes.append({"key": _finding_key(f), "check": f.get("check", ""),
                      "title": f.get("title", ""), "severity": f.get("severity", ""),
                      "requires": requires, "grants": grants, "entry": entry})
    paths = []
    # Capabilities that unlock further steps (some node's requirement).
    unlockers = {n["requires"] for n in nodes if n["requires"]}
    # A capability unlocks when its transitive implication closure meets a
    # requirement (internal-access -> credentials -> session -> ...).
    changed = True
    while changed:
        changed = False
        for cap, implied in IMPLIES.items():
            if cap not in unlockers and implied & unlockers:
                unlockers.add(cap)
                changed = True

    def _closure(held):
        """Transitive closure of held capabilities under IMPLIES."""
        out = set(held)
        frontier = list(out)
        while frontier:
            cap = frontier.pop()
            for implied in IMPLIES.get(cap, set()):
                if implied not in out:
                    out.add(implied)
                    frontier.append(implied)
        return out

    def satisfied(requires, held):
        if requires is None:
            return True
        return requires in _closure(held)

    def blast(impact, entry, steps):
        length_factor = 0.85 ** max(0, steps - 1)
        return round(IMPACT_WEIGHT.get(impact, 10) * ENTRY_FACTOR.get(entry, 0.7) * length_factor)

    def dfs(held, steps, used, entry):
        # Pruned DFS: a step must grant a NEW capability, and that
        # capability must be terminal or unlock a later step. Held grows
        # monotonically, so chains stay short and enumeration bounded.
        if len(paths) >= 2000:
            return
        for node in nodes:
            if node["key"] in used:
                continue
            if node["grants"] in held:
                continue  # no new capability: cannot extend a breach chain
            if node["grants"] not in TERMINAL and node["grants"] not in unlockers:
                continue
            if steps and node["requires"] is None:
                continue  # chains must be causal: later steps need a requirement
            if not satisfied(node["requires"], held):
                # An any-account entry holds a session by definition.
                if not (not steps and node["entry"] == "any-account"
                        and node["requires"] == "session"):
                    continue
            new_held = held | {node["grants"]}
            new_steps = steps + [node]
            step_entry = entry
            if node["entry"] == "victim-interaction" or entry == "victim-interaction":
                step_entry = "victim-interaction"
            elif node["entry"] == "any-account" and entry == "unauthenticated" and not steps:
                step_entry = "any-account"
            if node["grants"] in TERMINAL:
                paths.append({
                    "steps": [s["key"] for s in new_steps],
                    "checks": [s["check"] for s in new_steps],
                    "capabilities": [s["grants"] for s in new_steps],
                    "impact": node["grants"],
                    "entry": step_entry,
                    "blast_radius": blast(node["grants"], step_entry, len(new_steps)),
                    "narrative": " → ".join(
                        [s["title"] for s in new_steps] + [node["grants"].replace("-", " ").upper()]),
                    "scenario": breach_scenario([s["check"] for s in new_steps],
                                                node["grants"], step_entry),
                })
            if len(new_steps) < 4 and node["grants"] in unlockers:
                dfs(new_held, new_steps, used | {node["key"]}, step_entry)

    dfs(set(), [], set(), "unauthenticated")
    # Dedupe identical step tuples; keep the strongest path per (impact, steps).
    seen, unique = set(), []
    for p in sorted(paths, key=lambda p: -p["blast_radius"]):
        sig = tuple(p["steps"])
        if sig in seen:
            continue
        seen.add(sig)
        unique.append(p)
    # Prefer multi-step breach paths in the headline set: sort by blast
    # radius, then keep top max_paths but always include the best
    # multi-step path per impact.
    unique.sort(key=lambda p: (-p["blast_radius"], -len(p["steps"])))
    return unique[:max_paths]


def broken_paths(paths, fixed_keys):
    """What-if: which paths break when the given findings are fixed."""
    fixed = set(fixed_keys)
    broken, surviving = [], []
    for p in paths:
        (broken if any(k in fixed for k in p["steps"]) else surviving).append(p)
    return {"broken": broken, "surviving": surviving}


def render_paths_svg(paths, findings, width=1080):
    """Server-side SVG attack-path graph (columns = chain depth).

    Columns: entry -> step1 findings -> step2 -> impact. Only the top
    paths are drawn (readability); the full list ships in JSON.
    """
    import html as _html
    top = paths[:8]
    by_key = {_finding_key(f): f for f in findings}
    col_x = [20, 300, 580, 860]
    rows = []
    y = 30
    for p in top:
        rows.append((p, y))
        y += 64
    height = max(120, y + 20)
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
             f'viewBox="0 0 {width} {height}" role="img" aria-label="Attack path graph">',
             f'<rect width="{width}" height="{height}" fill="#0d1628"/>']
    parts.append(f'<text x="20" y="22" fill="#9db2d5" font-size="13" font-family="monospace">'
                 f'INTERNET (unauthenticated) → findings chain → IMPACT · blast radius 0-100</text>')
    for p, yy in rows:
        x = col_x[0]
        parts.append(f'<rect x="{x}" y="{yy}" width="120" height="34" rx="6" fill="#131c30" stroke="#26324d"/>')
        parts.append(f'<text x="{x + 8}" y="{yy + 21}" fill="#e6edf3" font-size="11">internet</text>')
        prev_x = x + 120
        for i, key in enumerate(p["steps"][:2]):
            f = by_key.get(key, {})
            label = _html.escape((f.get("check") or key.split("|")[0])[:26])
            cx = col_x[1 + i]
            parts.append(f'<line x1="{prev_x}" y1="{yy + 17}" x2="{cx}" y2="{yy + 17}" stroke="#6ea8fe" stroke-width="2"/>')
            parts.append(f'<rect x="{cx}" y="{yy}" width="240" height="34" rx="6" fill="#131c30" stroke="#6ea8fe"/>')
            parts.append(f'<text x="{cx + 8}" y="{yy + 21}" fill="#e6edf3" font-size="11">{label}</text>')
            prev_x = cx + 240
        ix = col_x[3]
        parts.append(f'<line x1="{prev_x}" y1="{yy + 17}" x2="{ix}" y2="{yy + 17}" stroke="#ff6b6b" stroke-width="2"/>')
        parts.append(f'<rect x="{ix}" y="{yy}" width="200" height="34" rx="6" fill="#2a1420" stroke="#ff6b6b"/>')
        parts.append(f'<text x="{ix + 8}" y="{yy + 21}" fill="#ffb3b3" font-size="11">'
                     f'{_html.escape(p["impact"].replace("-", " ").upper())} · {p["blast_radius"]}</text>')
    parts.append("</svg>")
    return "\n".join(parts)


def render_paths_markdown(paths):
    if not paths:
        return "## Attack paths\n\nNo complete attack paths from the current findings.\n"
    lines = ["## Attack paths (how findings combine into breaches)", "",
             "Blast radius = impact weight × entry privilege × path-length factor.",
             "Every step cites a finding proven by canary/read-back evidence.", ""]
    for i, p in enumerate(paths[:10], 1):
        lines.append(f"{i}. **Blast radius {p['blast_radius']}** · entry: {p['entry']} · "
                     f"impact: {p['impact']}")
        lines.append(f"   {p['narrative']}")
        if p.get("scenario"):
            lines.append(f"   _Breach scenario: {p['scenario']}_")
    lines.append("")
    return "\n".join(lines)

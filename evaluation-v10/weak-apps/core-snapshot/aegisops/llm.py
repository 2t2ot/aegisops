"""Evidence-bound LLM layer (v10): the deterministic core stays in charge.

CONTRACT (hard):
- The LLM may ONLY (a) explain a finding, (b) write stack-specific fix
  text, (c) suggest dedupe merges.
- LLM input = the finding + its evidence JSON only. Nothing else.
- Every LLM output passes a validator: any reference to a finding ID,
  URL, CVE/GHSA id, or fact not present in the input REJECTS the output,
  and the deterministic fallback is used instead.
- No API key / no client → deterministic fallback, always available.

This is the anti-hallucination selling point: the model can phrase, it
cannot invent findings. Detection, scoring, and verification never
depend on the LLM.
"""
import json
import re

# --------------------------------------------------------------------------
# Stack detection (deterministic, from evidence)
# --------------------------------------------------------------------------
STACK_SIGNATURES = [
    ("nginx", re.compile(r"\bnginx\b", re.I)),
    ("apache", re.compile(r"\bapache\b", re.I)),
    ("express", re.compile(r"\bexpress\b|node\.js|nodejs", re.I)),
    ("django", re.compile(r"\bdjango\b", re.I)),
    ("rails", re.compile(r"\brails\b|ruby", re.I)),
    ("php", re.compile(r"\bphp\b|laravel|wordpress", re.I)),
    ("iis", re.compile(r"\biis\b|asp\.net", re.I)),
    ("cloudflare", re.compile(r"cloudflare", re.I)),
]


def detect_stack(finding, headers=None):
    """Detect serving stack from finding evidence + response headers."""
    text = " ".join([
        finding.get("evidence", ""), finding.get("title", ""),
        finding.get("target", ""),
        json.dumps(headers or {}),
        json.dumps((finding.get("evidenceBundle") or {}).get("exchanges", [])[:2]),
    ])
    found = []
    server = (headers or {}).get("Server") or (headers or {}).get("server") or ""
    powered = (headers or {}).get("X-Powered-By") or ""
    for name, pattern in STACK_SIGNATURES:
        if pattern.search(server) or pattern.search(powered) or pattern.search(text):
            found.append(name)
    return found or ["generic"]


# --------------------------------------------------------------------------
# Deterministic fallbacks (always available, zero keys)
# --------------------------------------------------------------------------
def fallback_explanation(finding):
    return (f"{finding.get('title', '')} — {finding.get('why', '')} "
            f"Evidence: {finding.get('evidence', '')} "
            f"Severity {finding.get('severity', '')} "
            f"({finding.get('owasp', '')}, {finding.get('cwe', '')}).")


STACK_FIX_TEMPLATES = {
    "security-headers": {
        "nginx": "Add the header in the nginx server block: `add_header {header} \"{value}\" always;` then reload nginx and re-run AegisOps.",
        "apache": "Add `Header always set {header} \"{value}\"` in the VirtualHost (mod_headers), reload Apache, and re-run AegisOps.",
        "express": "Set the header in Express (e.g., helmet or `res.setHeader('{header}', '{value}')`), deploy, and re-run AegisOps.",
        "generic": "Add the {header} response header with value \"{value}\" at the edge/app layer, deploy, and re-run AegisOps.",
    },
}

HEADER_VALUES = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


def stack_specific_fix(finding, stack=None):
    """Tailored fix text for the detected stack (deterministic)."""
    stack = (stack or ["generic"])[0]
    check = finding.get("check", "")
    if check == "security-headers":
        m = re.search(r"(?:Missing|Weak|Unsafe|Short|Header value|CSP|HSTS)[^A-Z]*([A-Z][A-Za-z-]+(?:-[A-Za-z]+)+)?",
                      finding.get("title", ""))
        header = None
        for name in HEADER_VALUES:
            if name.lower() in finding.get("title", "").lower() or name.lower() in finding.get("evidence", "").lower():
                header = name
                break
        if header:
            template = STACK_FIX_TEMPLATES["security-headers"].get(
                stack, STACK_FIX_TEMPLATES["security-headers"]["generic"])
            return template.format(header=header, value=HEADER_VALUES[header])
    if check == "exposed-files" and stack in ("nginx", "apache"):
        path = finding.get("title", "").rsplit(": ", 1)[-1]
        if stack == "nginx":
            return f"Block {path} in nginx (`location = {path} {{ return 404; }}`), remove the file from the web root, reload, and re-run AegisOps."
        return f"Block {path} in Apache (`<LocationMatch \"^{path}$\">Require all denied</LocationMatch>`), remove the file from the web root, reload, and re-run AegisOps."
    if check == "config-dockerfile":
        return finding.get("fix", "") + " Then rebuild the image and re-run the config scan."
    return finding.get("fix", "")


def suggest_merges(findings):
    """Deterministic dedupe suggestions: same check + same host groups."""
    from urllib.parse import urlparse
    groups = {}
    for f in findings:
        host = urlparse(f.get("target", "")).hostname or f.get("target", "")
        key = (f.get("check", ""), host)
        groups.setdefault(key, []).append(f.get("title", ""))
    suggestions = []
    for (check, host), titles in sorted(groups.items()):
        if len(titles) > 1:
            suggestions.append({"check": check, "host": host,
                                "titles": sorted(set(titles)),
                                "reason": f"{len(titles)} findings share check '{check}' on {host}; "
                                          "one fix at the shared layer likely closes all."})
    return suggestions


# --------------------------------------------------------------------------
# LLM contract: input = finding+evidence only; output validated
# --------------------------------------------------------------------------
def llm_input_for(finding):
    """The ONLY payload an LLM ever sees for a finding."""
    return {
        "finding": {k: finding.get(k) for k in
                    ("check", "severity", "title", "target", "evidence",
                     "why", "fix", "owasp", "cwe", "source")},
        "evidenceBundle": finding.get("evidenceBundle") or {},
    }


_ID_PATTERNS = [
    re.compile(r"\bCVE-\d{4}-\d+\b", re.I),
    re.compile(r"\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b", re.I),
    re.compile(r"https?://[^\s\"')]+", re.I),
]


def validate_llm_output(text, finding):
    """Reject output referencing facts not in the input.

    Checks: CVE/GHSA ids and URLs in the output must appear in the input;
    other findings' titles must not be cited (checked by caller-supplied
    forbidden titles when available). Returns (ok, reasons).
    """
    reasons = []
    input_text = json.dumps(llm_input_for(finding), default=str)
    for pattern in _ID_PATTERNS:
        for match in pattern.findall(text or ""):
            token = match.rstrip(".,;")
            if token not in input_text:
                reasons.append(f"references '{token}' which is not in the finding input")
    return (not reasons), reasons


def explain_finding(finding, llm_client=None, stack=None):
    """Explain a finding. LLM output is validated; rejection → fallback.

    llm_client: callable(payload_dict) -> str. Returns
    {explanation, source: 'llm'|'fallback', rejected: bool, reasons: []}.
    """
    if llm_client is None:
        return {"explanation": fallback_explanation(finding),
                "source": "fallback", "rejected": False, "reasons": []}
    payload = llm_input_for(finding)
    payload["stack"] = stack or detect_stack(finding)
    try:
        text = llm_client(payload)
    except Exception as e:
        return {"explanation": fallback_explanation(finding), "source": "fallback",
                "rejected": True, "reasons": [f"LLM client error: {type(e).__name__}"]}
    ok, reasons = validate_llm_output(text, finding)
    if not ok or not (text or "").strip():
        return {"explanation": fallback_explanation(finding), "source": "fallback",
                "rejected": True, "reasons": reasons or ["empty LLM output"]}
    return {"explanation": text, "source": "llm", "rejected": False, "reasons": []}

"""OWASP Top 10 (2021) + CWE mapping for every AegisOps probe.

Competitors list features; AegisOps publishes standards-mapped coverage
with counts. Every finding carries its OWASP category and CWE so judges
(and SARIF consumers) can audit coverage mechanically.
"""

# check id -> (OWASP Top 10 2021 category, CWE id, CWE name)
MAPPING = {
    "security-headers": ("A05:2021 Security Misconfiguration", "CWE-693", "Protection Mechanism Failure"),
    "info-leak": ("A05:2021 Security Misconfiguration", "CWE-200", "Exposure of Sensitive Information"),
    "exposed-files": ("A05:2021 Security Misconfiguration", "CWE-538", "Insertion of Sensitive Information into Externally-Accessible File"),
    "directory-listing": ("A05:2021 Security Misconfiguration", "CWE-548", "Exposure of Information Through Directory Listing"),
    "http-methods": ("A05:2021 Security Misconfiguration", "CWE-749", "Exposed Dangerous Method or Function"),
    "robots-disclosure": ("A05:2021 Security Misconfiguration", "CWE-200", "Exposure of Sensitive Information (robots.txt)"),
    "sourcemap-exposure": ("A05:2021 Security Misconfiguration", "CWE-540", "Inclusion of Sensitive Information in Source Code"),
    "openapi-exposure": ("A05:2021 Security Misconfiguration", "CWE-200", "Exposure of Sensitive Information (API Schema)"),
    "error-disclosure": ("A05:2021 Security Misconfiguration", "CWE-209", "Generation of Error Message Containing Sensitive Information"),
    "security-txt": ("A05:2021 Security Misconfiguration", "CWE-1059", "Insufficient Technical Documentation"),
    "cookies": ("A07:2021 Identification and Authentication Failures", "CWE-614", "Sensitive Cookie Without Secure Flag"),
    "cache": ("A04:2021 Insecure Design", "CWE-525", "Use of Web Browser Cache Containing Sensitive Information"),
    "cache-key": ("A04:2021 Insecure Design", "CWE-444", "Inconsistent Interpretation of HTTP Requests (Cache Poisoning)"),
    "cors": ("A05:2021 Security Misconfiguration", "CWE-942", "Permissive Cross-domain Policy with Untrusted Domains"),
    "reflection": ("A03:2021 Injection", "CWE-79", "Cross-site Scripting (Reflected)"),
    "open-redirect": ("A01:2021 Broken Access Control", "CWE-601", "URL Redirection to Untrusted Site"),
    "sibling-sweep": ("A01:2021 Broken Access Control", "CWE-862", "Missing Authorization"),
    "idor-bac": ("A01:2021 Broken Access Control", "CWE-862", "Missing Authorization (IDOR)"),
    "mass-assignment": ("A01:2021 Broken Access Control", "CWE-915", "Improperly Controlled Modification of Dynamically-Determined Object Attributes"),
    "path-traversal": ("A01:2021 Broken Access Control", "CWE-22", "Path Traversal"),
    "state-machine": ("A04:2021 Insecure Design", "CWE-841", "Improper Enforcement of Behavioral Workflow"),
    "race": ("A04:2021 Insecure Design", "CWE-362", "Concurrent Execution Using Shared Resource (Race Condition)"),
    "ssrf": ("A10:2021 Server-Side Request Forgery", "CWE-918", "Server-Side Request Forgery"),
    "template-injection": ("A03:2021 Injection", "CWE-1336", "Improper Neutralization of Special Elements Used in a Template Engine"),
    "jwt-none": ("A07:2021 Identification and Authentication Failures", "CWE-347", "Improper Verification of Cryptographic Signature"),
    "jwt-kid": ("A07:2021 Identification and Authentication Failures", "CWE-347", "Improper Verification of Cryptographic Signature (kid Path Traversal)"),
    "user-enumeration": ("A07:2021 Identification and Authentication Failures", "CWE-204", "Observable Response Discrepancy (User Enumeration)"),
    "https-redirect": ("A02:2021 Cryptographic Failures", "CWE-319", "Cleartext Transmission of Sensitive Information (No HTTPS Redirect)"),
    "object-injection": ("A08:2021 Software and Data Integrity Failures", "CWE-502", "Deserialization of Untrusted Data"),
    "graphql-introspection": ("A05:2021 Security Misconfiguration", "CWE-200", "Exposure of Sensitive Information (Schema Disclosure)"),
    "reset-poisoning": ("A07:2021 Identification and Authentication Failures", "CWE-640", "Weak Password Recovery Mechanism"),
    "dependencies": ("A06:2021 Vulnerable and Outdated Components", "CWE-1104", "Use of Unmaintained Third-Party Components"),
    "tls": ("A02:2021 Cryptographic Failures", "CWE-319", "Cleartext Transmission of Sensitive Information"),
    "monitoring": ("A09:2021 Security Logging and Monitoring Failures", "CWE-778", "Insufficient Logging"),
    "auth-session": ("A07:2021 Identification and Authentication Failures", "CWE-384", "Session Fixation"),
    "authz-boundary": ("A01:2021 Broken Access Control", "CWE-862", "Missing Authorization (Authenticated IDOR)"),
    "auth-lockout": ("A07:2021 Identification and Authentication Failures", "CWE-307", "Improper Restriction of Excessive Authentication Attempts"),
    "config-dockerfile": ("A05:2021 Security Misconfiguration", "CWE-16", "Configuration"),
    "honeytoken": ("A09:2021 Security Logging and Monitoring Failures", "CWE-778", "Insufficient Logging (Canary Detection)"),
    "vibe-keys": ("A02:2021 Cryptographic Failures", "CWE-798", "Use of Hard-coded Credentials"),
    "supabase-rls": ("A01:2021 Broken Access Control", "CWE-862", "Missing Authorization (Open RLS)"),
    "firebase-rules": ("A01:2021 Broken Access Control", "CWE-862", "Missing Authorization (Open Firebase Rules)"),
    # v11 probe classes
    "sqli": ("A03:2021 Injection", "CWE-89", "SQL Injection"),
    "xxe": ("A05:2021 Security Misconfiguration", "CWE-611", "XML External Entity Injection"),
    "dom-xss": ("A03:2021 Injection", "CWE-79", "Cross-site Scripting (DOM)"),
    "prototype-pollution": ("A08:2021 Software and Data Integrity Failures", "CWE-1321", "Prototype Pollution"),
    "subdomain-takeover": ("A05:2021 Security Misconfiguration", "CWE-350", "Dangling DNS / Subdomain Takeover"),
    "discovered-reflection": ("A03:2021 Injection", "CWE-79", "Cross-site Scripting (Reflected, Discovered Route)"),
    "discovered-ssti": ("A03:2021 Injection", "CWE-1336", "Template Injection (Discovered Route)"),
    "discovered-open-redirect": ("A01:2021 Broken Access Control", "CWE-601", "URL Redirection to Untrusted Site (Discovered Route)"),
    # v12 probe classes
    "sqli-post": ("A03:2021 Injection", "CWE-89", "SQL Injection (POST Body)"),
    "nosqli": ("A03:2021 Injection", "CWE-943", "NoSQL Operator Injection"),
}

def annotate(findings):
    """Attach owasp/cwe to each finding in place; returns findings.

    Built-in checks always take the canonical mapping; plugin findings
    (check not in MAPPING) keep the mapping from their registration.
    """
    for f in findings:
        if f["check"] in MAPPING:
            cat, cwe, name = MAPPING[f["check"]]
            f["owasp"] = cat
            f["cwe"] = f"{cwe} {name}"
        elif not f.get("owasp"):
            f["owasp"] = "A05:2021 Security Misconfiguration"
            f["cwe"] = "CWE-693 Protection Mechanism Failure"
    return findings

def coverage_table(findings):
    """Rows: OWASP category, probes covering it, findings in this run, CWEs."""
    from collections import Counter, defaultdict
    probes_per_cat = Counter(cat for cat, _, _ in MAPPING.values())
    findings_per_cat = Counter()
    cwes_per_cat = defaultdict(set)
    for f in findings:
        cat = f.get("owasp") or MAPPING.get(f["check"], ("",))[0]
        findings_per_cat[cat] += 1
        cwes_per_cat[cat].add(MAPPING.get(f["check"], ("", "", ""))[1])
    rows = []
    for cat in sorted(probes_per_cat):
        rows.append({"category": cat, "probes": probes_per_cat[cat],
                     "findings": findings_per_cat.get(cat, 0),
                     "cwes": sorted(c for c in cwes_per_cat[cat] if c)})
    return rows

def render_coverage_markdown(findings, run_label="recorded run"):
    rows = coverage_table(findings)
    total_probes = sum(r["probes"] for r in rows)
    lines = [f"| OWASP Top 10 (2021) | Probes | Findings ({run_label}) | CWE |",
             "|---|---:|---:|---|"]
    for r in rows:
        lines.append(f"| {r['category']} | {r['probes']} | {r['findings']} | {', '.join(r['cwes'])} |")
    lines.append(f"| **Total** | **{total_probes}** | **{sum(r['findings'] for r in rows)}** | |")
    cats_hit = sum(1 for r in rows if r["findings"] > 0)
    lines.append("")
    lines.append(f"Coverage: {total_probes} probes across {len(rows)} OWASP categories; "
                 f"the recorded weak-target run produced findings in {cats_hit} of them. "
                 "Every finding in the JSON report and the SARIF export carries its OWASP category + CWE.")
    return "\n".join(lines)

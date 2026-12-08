"""Compliance + threat-intel grounding for AegisOps findings (v10).

Every finding maps to: OWASP Top 10 (2021) + CWE (aegisops/owasp.py),
CIS Controls v8 safeguards, SOC 2 Trust Services Criteria, and a MITRE
ATT&CK technique the weakness enables. Language is deliberately honest:
a probe result "supports evidence for" a control — it never certifies
compliance by itself.

CISA KEV: a small offline subset of the Known Exploited Vulnerabilities
catalog, captured 2026-12-07, covering the weakness classes AegisOps
detects. Two match kinds:
- "cve": exact CVE-id match (dependency findings) — strongest claim.
- "class": KEV-listed exemplars of the weakness class — the report may
  say "actively exploited weakness class" only with the exemplar cited.
Refresh from cisa.gov/known-exploited-vulnerabilities-catalog before
operational use; this subset exists so the demo works offline.
"""

KEV_CAPTURED = "2026-12-07"
KEV_SOURCE = "CISA Known Exploited Vulnerabilities Catalog (offline subset)"

# check id -> {"cis": [...], "soc2": [...], "attack": (technique_id, name)|None}
MAPPING = {
    "security-headers": {"cis": ["4.1", "16.1"], "soc2": ["CC6.1", "CC6.6"],
                         "attack": ("T1189", "Drive-by Compromise")},
    "info-leak": {"cis": ["4.1"], "soc2": ["CC6.1"],
                  "attack": ("T1592", "Gather Victim Host Information")},
    "exposed-files": {"cis": ["3.3", "4.1"], "soc2": ["CC6.1", "CC6.7"],
                      "attack": ("T1552.001", "Unsecured Credentials: Credentials In Files")},
    "directory-listing": {"cis": ["4.1", "3.3"], "soc2": ["CC6.1"],
                          "attack": ("T1083", "File and Directory Discovery")},
    "http-methods": {"cis": ["4.1"], "soc2": ["CC6.6"],
                     "attack": ("T1190", "Exploit Public-Facing Application")},
    "robots-disclosure": {"cis": ["3.3"], "soc2": ["CC6.1"],
                          "attack": ("T1595.003", "Active Scanning: Wordlist Scanning")},
    "sourcemap-exposure": {"cis": ["16.1", "3.3"], "soc2": ["CC6.1"],
                           "attack": ("T1592.002", "Gather Victim Host Information: Software")},
    "openapi-exposure": {"cis": ["6.1", "3.3"], "soc2": ["CC6.1", "CC6.6"],
                         "attack": ("T1595.002", "Active Scanning: Vulnerability Scanning")},
    "error-disclosure": {"cis": ["16.1"], "soc2": ["CC6.1"],
                         "attack": ("T1592", "Gather Victim Host Information")},
    "security-txt": {"cis": ["17.1"], "soc2": ["CC7.3"],
                     "attack": None},  # defensive process; no direct technique
    "cookies": {"cis": ["16.1", "3.10"], "soc2": ["CC6.1", "CC6.7"],
                "attack": ("T1539", "Steal Web Session Cookie")},
    "cache": {"cis": ["3.10", "16.1"], "soc2": ["CC6.7"],
              "attack": ("T1539", "Steal Web Session Cookie")},
    "cache-key": {"cis": ["16.1", "4.1"], "soc2": ["CC6.6", "CC6.1"],
                  "attack": ("T1189", "Drive-by Compromise")},
    "cors": {"cis": ["16.1", "6.1"], "soc2": ["CC6.6"],
             "attack": ("T1189", "Drive-by Compromise")},
    "reflection": {"cis": ["16.1"], "soc2": ["CC6.1"],
                   "attack": ("T1059.007", "Command and Scripting Interpreter: JavaScript")},
    "open-redirect": {"cis": ["16.1"], "soc2": ["CC6.1"],
                      "attack": ("T1204.001", "User Execution: Malicious Link")},
    "sibling-sweep": {"cis": ["6.1", "16.1"], "soc2": ["CC6.1"],
                      "attack": ("T1190", "Exploit Public-Facing Application")},
    "idor-bac": {"cis": ["6.1"], "soc2": ["CC6.1"],
                 "attack": ("T1190", "Exploit Public-Facing Application")},
    "mass-assignment": {"cis": ["6.1", "16.1"], "soc2": ["CC6.1"],
                        "attack": ("T1548", "Abuse Elevation Control Mechanism")},
    "path-traversal": {"cis": ["6.1", "16.1"], "soc2": ["CC6.1", "CC6.7"],
                       "attack": ("T1005", "Data from Local System")},
    "state-machine": {"cis": ["16.10", "16.1"], "soc2": ["CC6.1"],
                      "attack": ("T1565.001", "Data Manipulation: Stored Data Manipulation")},
    "race": {"cis": ["16.10"], "soc2": ["CC6.1"],
             "attack": ("T1565.001", "Data Manipulation: Stored Data Manipulation")},
    "ssrf": {"cis": ["13.4", "16.1"], "soc2": ["CC6.6", "CC6.1"],
             "attack": ("T1552.005", "Unsecured Credentials: Cloud Instance Metadata API")},
    "template-injection": {"cis": ["16.1"], "soc2": ["CC6.1"],
                           "attack": ("T1059", "Command and Scripting Interpreter")},
    "jwt-none": {"cis": ["6.1"], "soc2": ["CC6.1"],
                 "attack": ("T1606.001", "Forge Web Credentials: Web Cookies")},
    "jwt-kid": {"cis": ["6.1", "16.1"], "soc2": ["CC6.1"],
                "attack": ("T1606.001", "Forge Web Credentials: Web Cookies")},
    "user-enumeration": {"cis": ["6.1", "5.4"], "soc2": ["CC6.1"],
                         "attack": ("T1087", "Account Discovery")},
    "https-redirect": {"cis": ["3.10", "4.1"], "soc2": ["CC6.7"],
                       "attack": ("T1557", "Adversary-in-the-Middle")},
    "object-injection": {"cis": ["16.1"], "soc2": ["CC6.1", "CC7.1"],
                         "attack": ("T1059", "Command and Scripting Interpreter")},
    "graphql-introspection": {"cis": ["4.1", "6.1"], "soc2": ["CC6.1"],
                              "attack": ("T1595.002", "Active Scanning: Vulnerability Scanning")},
    "reset-poisoning": {"cis": ["6.1", "16.1"], "soc2": ["CC6.1"],
                        "attack": ("T1556", "Modify Authentication Process")},
    "dependencies": {"cis": ["7.1", "2.2"], "soc2": ["CC7.1", "CC8.1"],
                     "attack": ("T1190", "Exploit Public-Facing Application")},
    "tls": {"cis": ["3.10", "4.1"], "soc2": ["CC6.7"],
            "attack": ("T1557", "Adversary-in-the-Middle")},
    "monitoring": {"cis": ["8.2", "8.5"], "soc2": ["CC7.2", "CC7.3"],
                   "attack": ("T1070", "Indicator Removal")},
    "auth-session": {"cis": ["6.1", "5.4"], "soc2": ["CC6.1"],
                     "attack": ("T1563.002", "Remote Service Session Hijacking")},
    "authz-boundary": {"cis": ["6.1", "6.2"], "soc2": ["CC6.1"],
                       "attack": ("T1078", "Valid Accounts")},
    "auth-lockout": {"cis": ["5.4"], "soc2": ["CC6.1", "CC7.2"],
                     "attack": ("T1110", "Brute Force")},
    "config-dockerfile": {"cis": ["4.1", "2.2"], "soc2": ["CC7.1", "CC8.1"],
                          "attack": ("T1190", "Exploit Public-Facing Application")},
    "vibe-keys": {"cis": ["3.3", "16.1"], "soc2": ["CC6.1", "CC6.7"],
                  "attack": ("T1552.001", "Unsecured Credentials: Credentials In Files")},
    "supabase-rls": {"cis": ["6.1", "3.3"], "soc2": ["CC6.1"],
                     "attack": ("T1190", "Exploit Public-Facing Application")},
    "firebase-rules": {"cis": ["6.1", "3.3"], "soc2": ["CC6.1"],
                       "attack": ("T1190", "Exploit Public-Facing Application")},
    "honeytoken": {"cis": ["8.2", "13.1"], "soc2": ["CC7.2", "CC7.3"],
                   "attack": ("T1552.001", "Unsecured Credentials: Credentials In Files")},
    # v11 probe classes
    "sqli": {"cis": ["16.1", "6.1"], "soc2": ["CC6.1", "CC6.7"],
             "attack": ("T1190", "Exploit Public-Facing Application")},
    "xxe": {"cis": ["16.1", "4.1"], "soc2": ["CC6.1", "CC6.6"],
            "attack": ("T1190", "Exploit Public-Facing Application")},
    "dom-xss": {"cis": ["16.1"], "soc2": ["CC6.1"],
                "attack": ("T1059.007", "Command and Scripting Interpreter: JavaScript")},
    "prototype-pollution": {"cis": ["16.1"], "soc2": ["CC6.1", "CC7.1"],
                            "attack": ("T1059.007", "Command and Scripting Interpreter: JavaScript")},
    "subdomain-takeover": {"cis": ["13.4", "3.3"], "soc2": ["CC6.6", "CC6.1"],
                           "attack": ("T1584.001", "Compromise Infrastructure: Domains")},
    "discovered-reflection": {"cis": ["16.1"], "soc2": ["CC6.1"],
                              "attack": ("T1059.007", "Command and Scripting Interpreter: JavaScript")},
    "discovered-ssti": {"cis": ["16.1"], "soc2": ["CC6.1"],
                        "attack": ("T1059", "Command and Scripting Interpreter")},
    "discovered-open-redirect": {"cis": ["16.1", "6.1"], "soc2": ["CC6.1"],
                                 "attack": ("T1204.001", "User Execution: Malicious Link")},
    # v12 probe classes
    "sqli-post": {"cis": ["16.1", "6.1"], "soc2": ["CC6.1", "CC6.7"],
                  "attack": ("T1190", "Exploit Public-Facing Application")},
    "nosqli": {"cis": ["16.1", "6.1"], "soc2": ["CC6.1", "CC6.7"],
               "attack": ("T1190", "Exploit Public-Facing Application")},
}

# Offline KEV subset: weakness-class exemplars + exact-CVE entries.
# class exemplars: check ids whose weakness class has KEV-listed CVEs.
KEV_CLASS_EXEMPLARS = {
    "ssrf": [("CVE-2021-26855", "Microsoft Exchange Server SSRF (ProxyLogon)")],
    "path-traversal": [("CVE-2019-19781", "Citrix ADC path traversal"),
                       ("CVE-2020-1938", "Apache Tomcat AJP (Ghostcat)")],
    "mass-assignment": [("CVE-2022-22965", "Spring Framework data binding (Spring4Shell)")],
    "object-injection": [("CVE-2021-44228", "Apache Log4j2 RCE (Log4Shell)")],
    "template-injection": [("CVE-2018-7600", "Drupal core RCE (Drupalgeddon2)")],
    "reflection": [("CVE-2023-34362", "Progress MOVEit Transfer SQL injection")],
    "jwt-none": [("CVE-2023-20198", "Cisco IOS XE web UI privilege escalation")],
    "authz-boundary": [("CVE-2023-27350", "PaperCut MF/NG authentication bypass")],
    "idor-bac": [("CVE-2023-27350", "PaperCut MF/NG authentication bypass")],
    "dependencies": [("CVE-2021-44228", "Apache Log4j2 RCE (Log4Shell)")],
}
# Exact CVE ids in the offline subset (dependency findings match by id).
KEV_CVES = {"CVE-2021-44228", "CVE-2021-26855", "CVE-2019-19781",
            "CVE-2020-1938", "CVE-2022-22965", "CVE-2018-7600",
            "CVE-2023-34362", "CVE-2023-20198", "CVE-2023-27350",
            "CVE-2024-3400", "CVE-2023-44487", "CVE-2021-34527"}


def kev_status(finding):
    """KEV grounding for one finding.

    Returns {"kev": "cve"|"class"|None, "exemplars": [...], "note": str}.
    "cve" only on exact CVE-id match in the offline subset; "class" when
    the weakness class has KEV-listed exemplars (cited, never inflated
    into a claim about this specific finding's CVE).
    """
    title = finding.get("title", "")
    for cve in KEV_CVES:
        if cve in title:
            return {"kev": "cve", "exemplars": [cve],
                    "note": f"{cve} is listed in the CISA KEV catalog "
                            f"(offline subset captured {KEV_CAPTURED}) — "
                            "known exploited in the wild."}
    exemplars = KEV_CLASS_EXEMPLARS.get(finding.get("check", ""), [])
    if exemplars:
        names = "; ".join(f"{c} ({n})" for c, n in exemplars)
        return {"kev": "class", "exemplars": [c for c, _ in exemplars],
                "note": f"Actively exploited weakness class: KEV-listed "
                        f"exemplars include {names} (offline subset "
                        f"captured {KEV_CAPTURED})."}
    return {"kev": None, "exemplars": [],
            "note": "No KEV match in the offline subset for this finding."}


# ISO/IEC 27001:2022 Annex A controls each check supports evidence for.
ISO_MAPPING = {
    "security-headers": ["A.8.9", "A.8.26"], "info-leak": ["A.8.9"],
    "exposed-files": ["A.5.15", "A.8.3", "A.8.9"], "directory-listing": ["A.8.3", "A.8.9"],
    "http-methods": ["A.8.9", "A.8.26"], "robots-disclosure": ["A.8.3"],
    "sourcemap-exposure": ["A.8.28", "A.8.3"], "openapi-exposure": ["A.8.3", "A.8.26"],
    "error-disclosure": ["A.8.28"], "security-txt": ["A.5.24", "A.6.8"],
    "cookies": ["A.8.5", "A.8.24"], "cache": ["A.8.24", "A.8.26"],
    "cache-key": ["A.8.26", "A.8.9"], "cors": ["A.8.26", "A.5.15"],
    "reflection": ["A.8.28", "A.8.26"], "open-redirect": ["A.8.28"],
    "sibling-sweep": ["A.5.15", "A.8.3"], "idor-bac": ["A.5.15", "A.8.3"],
    "mass-assignment": ["A.5.15", "A.8.2"], "path-traversal": ["A.8.3", "A.8.28"],
    "state-machine": ["A.8.26"], "race": ["A.8.26"], "ssrf": ["A.8.26", "A.8.22"],
    "template-injection": ["A.8.28"], "jwt-none": ["A.8.5", "A.5.17"],
    "jwt-kid": ["A.8.5", "A.5.17", "A.8.24"], "user-enumeration": ["A.8.5"],
    "https-redirect": ["A.8.24", "A.8.26"],
    "object-injection": ["A.8.28"], "graphql-introspection": ["A.8.3"],
    "reset-poisoning": ["A.8.5", "A.5.17"], "dependencies": ["A.8.8", "A.5.21"],
    "tls": ["A.8.24"], "monitoring": ["A.8.15", "A.8.16"],
    "auth-session": ["A.8.5", "A.5.17"], "authz-boundary": ["A.5.15", "A.8.3"],
    "auth-lockout": ["A.8.5"], "config-dockerfile": ["A.8.9", "A.8.28"],
    "honeytoken": ["A.8.16", "A.8.15"], "vibe-keys": ["A.8.24", "A.5.17", "A.8.28"],
    "supabase-rls": ["A.5.15", "A.8.3"], "firebase-rules": ["A.5.15", "A.8.3"],
    "sqli": ["A.8.28", "A.8.3"], "xxe": ["A.8.28", "A.8.26"],
    "dom-xss": ["A.8.28"], "prototype-pollution": ["A.8.28", "A.8.26"],
    "subdomain-takeover": ["A.8.22", "A.5.15"],
    "discovered-reflection": ["A.8.28", "A.8.26"],
    "discovered-ssti": ["A.8.28"], "discovered-open-redirect": ["A.8.28"],
    "sqli-post": ["A.8.28", "A.8.3"], "nosqli": ["A.8.28", "A.8.3"],
}
ISO_NAMES = {
    "A.5.15": "Access control", "A.5.17": "Authentication information",
    "A.5.21": "Managing information security in the ICT supply chain",
    "A.5.24": "Information security incident management planning",
    "A.6.8": "Information security event reporting",
    "A.8.2": "Privileged access rights", "A.8.3": "Information access restriction",
    "A.8.5": "Secure authentication", "A.8.8": "Management of technical vulnerabilities",
    "A.8.9": "Configuration management", "A.8.15": "Logging",
    "A.8.16": "Monitoring activities", "A.8.22": "Segregation of networks",
    "A.8.24": "Use of cryptography", "A.8.26": "Application security requirements",
    "A.8.28": "Secure coding",
}


def annotate_compliance(findings):
    """Attach cis/soc2/iso/attack/kev to each finding in place."""
    for f in findings:
        m = MAPPING.get(f.get("check", ""), {})
        f["cis"] = [f"CIS {c}" for c in m.get("cis", [])]
        f["soc2"] = list(m.get("soc2", []))
        f["iso27001"] = [f"ISO {c} {ISO_NAMES.get(c, '')}".strip()
                         for c in ISO_MAPPING.get(f.get("check", ""), [])]
        attack = m.get("attack")
        f["attack"] = (f"{attack[0]} {attack[1]}" if attack
                       else "— (defensive process; no direct ATT&CK technique)")
        f["kev"] = kev_status(f)
    return findings


def render_compliance_markdown(findings):
    """Per-check compliance table (supports-evidence-for language)."""
    from collections import Counter
    counts = Counter(f.get("check", "") for f in findings)
    kev_counts = Counter()
    for f in findings:
        k = (f.get("kev") or {}).get("kev")
        if k:
            kev_counts[k] += 1
    lines = [
        "## Compliance + threat-intel mapping",
        "",
        "Each probe result *supports evidence for* the controls below; a scan",
        "alone never certifies compliance. KEV grounding uses an offline",
        f"subset of the {KEV_SOURCE}, captured {KEV_CAPTURED}.",
        "",
        "| Check | Findings | CIS Controls v8 | SOC 2 | MITRE ATT&CK | KEV |",
        "|---|---:|---|---|---|---|",
    ]
    for check in sorted(counts):
        m = MAPPING.get(check, {})
        cis = ", ".join(m.get("cis", [])) or "—"
        soc2 = ", ".join(m.get("soc2", [])) or "—"
        attack = m.get("attack")
        attack_s = f"{attack[0]} {attack[1]}" if attack else "—"
        exemplars = KEV_CLASS_EXEMPLARS.get(check, [])
        kev_s = ("class: " + ", ".join(c for c, _ in exemplars)) if exemplars else "—"
        lines.append(f"| {check} | {counts[check]} | {cis} | {soc2} | {attack_s} | {kev_s} |")
    lines += ["",
              f"KEV grounding this run: {kev_counts.get('cve', 0)} exact-CVE matches, "
              f"{kev_counts.get('class', 0)} findings in actively exploited weakness classes.",
              ""]
    return "\n".join(lines)

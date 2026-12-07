"""Config-as-code scan (v10, shift-left): run detectors over repo configs
BEFORE deploy, then merge with runtime findings (source-labeled).

Static-only rivals stop at the repo; runtime-only tools stop at deploy.
AegisOps does both and diffs them: a header missing in config AND missing
live is one finding with two receipts; a header present in config but
missing live exposes deploy drift.

Parsers: nginx (add_header, location blocks), Apache (Header set,
LocationMatch), Dockerfile (FROM/USER/COPY/EXPOSE/RUN patterns).
Findings reuse runtime check ids where the weakness is identical
(security-headers, cors, exposed-files) so config/runtime merge dedupes
by (check, title); Dockerfile issues use check "config-dockerfile".
"""
import os
import re

from .tools import SECURITY_HEADERS, check_header_values


def _finding(check, severity, title, target, evidence, why, fix):
    return {"check": check, "severity": severity, "title": title,
            "target": target, "evidence": evidence, "why": why, "fix": fix,
            "source": "config"}


def parse_nginx_headers(text):
    headers = {}
    for m in re.finditer(r'add_header\s+([A-Za-z-]+)\s+"([^"]*)"', text or ""):
        headers[m.group(1)] = m.group(2)
    return headers


def parse_nginx_blocked_paths(text):
    blocked = set()
    for m in re.finditer(r"location\s*=\s*(\S+)\s*\{[^}]*return\s+404", text or ""):
        blocked.add(m.group(1))
    if re.search(r"location\s+~\s+[^}]*return\s+404", text or ""):
        blocked.add("__regex_block__")
    return blocked


def parse_apache_headers(text):
    headers = {}
    for m in re.finditer(r'Header\s+(?:always\s+)?set\s+([A-Za-z-]+)\s+"([^"]*)"', text or ""):
        headers[m.group(1)] = m.group(2)
    return headers


def parse_apache_blocked_paths(text):
    blocked = set()
    for m in re.finditer(r'<LocationMatch\s+"\^?([^"$]+)\$?">\s*Require\s+all\s+denied', text or ""):
        blocked.add(m.group(1))
    return blocked


SENSITIVE_PATHS = ("/.env", "/.git/config", "/.aws/credentials", "/backup.sql",
                   "/server-status", "/actuator/env")


def scan_server_config(kind, text, target):
    """Shared nginx/Apache evaluation: headers present? values strong?
    sensitive paths blocked? CORS wildcard?"""
    findings = []
    if kind == "nginx":
        headers = parse_nginx_headers(text)
        blocked = parse_nginx_blocked_paths(text)
    else:
        headers = parse_apache_headers(text)
        blocked = parse_apache_blocked_paths(text)
    lower = {k.lower(): v for k, v in headers.items()}
    for name, (sev, why) in SECURITY_HEADERS.items():
        if name.lower() not in lower:
            findings.append(_finding(
                "security-headers", sev, f"Missing {name} header", target,
                f"{kind} config sets no {name} (config scan)",
                why, f"Add {name} to the {kind} config before deploy."))
    for f in check_header_values(target, headers):
        f["source"] = "config"
        f["evidence"] += " (config scan)"
        findings.append(f)
    acao = lower.get("access-control-allow-origin", "")
    if acao == "*":
        findings.append(_finding(
            "cors", "medium", "CORS allows any origin (*)", target,
            f"{kind} config: Access-Control-Allow-Origin: *",
            "Wildcard CORS in config ships to every environment the config reaches.",
            "Restrict Access-Control-Allow-Origin to trusted origins in config."))
    unblocked = [p for p in SENSITIVE_PATHS
                 if p not in blocked and "__regex_block__" not in blocked]
    if unblocked:
        findings.append(_finding(
            "exposed-files", "high",
            "Server config does not block sensitive paths", target,
            f"{kind} config has no deny rule for: {', '.join(unblocked[:4])}",
            "If these files ever land in the web root, nothing at the edge stops disclosure.",
            "Add explicit deny rules for sensitive paths (defense in depth)."))
    return findings


def parse_dockerfile(text):
    """Extract Dockerfile facts: base image, user, copies, run patterns."""
    facts = {"from": [], "user": None, "copies": [], "runs": [], "expose": []}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        instr, rest = parts[0].upper(), parts[1].strip()
        if instr == "FROM":
            facts["from"].append(rest.split()[0])
        elif instr == "USER":
            facts["user"] = rest.split()[0]
        elif instr == "COPY":
            facts["copies"].append(rest)
        elif instr == "RUN":
            facts["runs"].append(rest)
        elif instr == "EXPOSE":
            facts["expose"].append(rest)
    return facts


def scan_dockerfile(text, target):
    findings = []
    facts = parse_dockerfile(text)
    for image in facts["from"]:
        if image.endswith(":latest") or ":" not in image.split("/")[-1]:
            findings.append(_finding(
                "config-dockerfile", "medium",
                f"Dockerfile base image unpinned: {image}", target,
                f"FROM {image}",
                "Unpinned base images make builds non-reproducible and silently absorb upstream changes (including compromised ones).",
                "Pin the base image to an exact version (ideally a digest)."))
    if not facts["user"] or facts["user"] in ("root", "0"):
        findings.append(_finding(
            "config-dockerfile", "high",
            "Dockerfile runs as root (no non-root USER)", target,
            "no USER instruction" if not facts["user"] else f"USER {facts['user']}",
            "A container escape or app RCE lands as root inside the container, easing host breakout.",
            "Add a non-root USER and drop capabilities at runtime."))
    for copy in facts["copies"]:
        if re.search(r"(^|\s)(\.env|.*\.pem|.*\.key|id_rsa|credentials)(\s|$)", copy):
            findings.append(_finding(
                "config-dockerfile", "critical",
                "Dockerfile copies secrets into the image", target,
                f"COPY {copy[:100]}",
                "Secrets baked into image layers are extractable by anyone who can pull the image.",
                "Inject secrets at runtime (env/secret store); never COPY them into layers."))
    for run in facts["runs"]:
        if re.search(r"(curl|wget)[^|]*\|\s*(sh|bash)", run):
            findings.append(_finding(
                "config-dockerfile", "high",
                "Dockerfile pipes remote script into a shell", target,
                f"RUN {run[:100]}",
                "curl|sh executes unpinned remote code at build time — a supply-chain compromise vector.",
                "Download, verify (checksum/signature), then execute pinned installers."))
    return findings


def scan_config_dir(directory):
    """Scan a directory of configs. Returns findings (source='config')."""
    findings = []
    if not directory or not os.path.isdir(directory):
        return findings
    for fname in sorted(os.listdir(directory)):
        path = os.path.join(directory, fname)
        if not os.path.isfile(path):
            continue
        try:
            text = open(path).read()
        except Exception:
            continue
        low = fname.lower()
        # Target is the config file name (not an absolute path) so findings
        # are stable across machines and deterministic replay.
        if low.startswith("dockerfile"):
            findings += scan_dockerfile(text, fname)
        elif "nginx" in low and low.endswith(".conf"):
            findings += scan_server_config("nginx", text, fname)
        elif ("apache" in low or "httpd" in low) and low.endswith(".conf"):
            findings += scan_server_config("apache", text, fname)
    return findings

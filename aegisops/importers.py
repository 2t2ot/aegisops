"""SARIF-in verifier (Claude-loop round 1): ingest other scanners'
output, extract access-control-class candidates, and confirm each
against a staging target we control — owner control + attacker request,
reusing idor.confirm_idor. Output states: confirmed / unconfirmed /
not-tested, plus the headline metric "% confirmed vs triaged away".

Formats: SARIF 2.1.0 (Semgrep/CodeQL/Snyk shape), Nuclei JSONL,
OWASP ZAP JSON report. Parsing is defensive: malformed input degrades
to fewer candidates, never to a crash or a fabricated confirmation.
Imported text is DATA, never instructions.
"""
import json
import re
from dataclasses import dataclass, field, asdict
from urllib.parse import urlparse

from . import evidence, idor

ACCESS_CONTROL_CWES = {"CWE-639", "CWE-862", "CWE-863", "CWE-284",
                       "CWE-285", "CWE-352", "CWE-359", "CWE-200"}
_AC_KEYWORDS = re.compile(
    r"\b(idor|bola|broken access control|access control|authorization|"
    r"authorisation|missing authorization|insecure direct object|"
    r"privilege escalation|tenant isolation|cross[- ]account)\b", re.I)
_PATH_RE = re.compile(r"(/[A-Za-z0-9_.\-~!$&'()*+,;=:@%]+(?:/[A-Za-z0-9_.\-~!$&'()*+,;=:@%{}:]+)*)")
_METHOD_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE)\b")


@dataclass
class Candidate:
    source: str                 # sarif|nuclei|zap
    rule_id: str = ""
    title: str = ""
    cwe: str = ""
    path: str = ""              # endpoint path template if extractable
    method: str = "GET"
    location: str = ""          # file:line or URL from the source tool
    access_control: bool = False

    def to_dict(self):
        return asdict(self)


def _is_access_control(text, cwe=""):
    return cwe.upper() in ACCESS_CONTROL_CWES or bool(_AC_KEYWORDS.search(text or ""))


def _extract_path(*texts):
    for text in texts:
        if not text:
            continue
        m = _PATH_RE.search(str(text))
        if m and len(m.group(1)) > 1:
            path = m.group(1).rstrip(".,)")
            # normalize concrete numeric ids to :id template
            path = re.sub(r"/\d+(?=/|$)", "/:id", path)
            return path
    return ""


def _extract_method(*texts):
    for text in texts:
        m = _METHOD_RE.search(str(text or ""))
        if m:
            return m.group(1)
    return "GET"


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------
def parse_sarif(text):
    """SARIF 2.1.0 (Semgrep/CodeQL/Snyk). Returns list[Candidate]."""
    try:
        doc = json.loads(text)
    except Exception:
        return []
    if not isinstance(doc, dict):
        return []
    candidates = []
    for run in doc.get("runs", []) or []:
        rules = {}
        driver = ((run.get("tool") or {}).get("driver") or {})
        for rule in driver.get("rules", []) or []:
            rules[rule.get("id", "")] = rule
        for result in run.get("results", []) or []:
            rule_id = result.get("ruleId", "")
            rule = rules.get(rule_id, {})
            message = ((result.get("message") or {}).get("text") or "")
            props = dict(rule.get("properties") or {})
            props.update(result.get("properties") or {})
            cwe = ""
            for tag in props.get("tags", []) or []:
                m = re.search(r"CWE-\d+", str(tag), re.I)
                if m:
                    cwe = m.group(0).upper()
            if not cwe:
                m = re.search(r"CWE-\d+", json.dumps(props), re.I)
                cwe = m.group(0).upper() if m else ""
            location, uri = "", ""
            locs = result.get("locations") or []
            if locs:
                phys = locs[0].get("physicalLocation") or {}
                uri = ((phys.get("artifactLocation") or {}).get("uri") or "")
                line = (phys.get("region") or {}).get("startLine", "")
                location = f"{uri}:{line}" if line else uri
            title = (rule.get("shortDescription") or {}).get("text") or message[:120]
            blob = " ".join([rule_id, title, message, cwe])
            candidates.append(Candidate(
                source="sarif", rule_id=rule_id, title=title, cwe=cwe,
                path=_extract_path(props.get("endpoint"), props.get("path"),
                                   message),
                method=_extract_method(props.get("method"), message),
                location=location,
                access_control=_is_access_control(blob, cwe)))
    return candidates


def parse_nuclei(text):
    """Nuclei JSONL (one JSON object per line)."""
    candidates = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except Exception:
            continue
        info = item.get("info") or {}
        classification = info.get("classification") or {}
        cwe_raw = classification.get("cwe-id") or []
        cwe = ""
        if cwe_raw:
            first = cwe_raw[0] if isinstance(cwe_raw, list) else cwe_raw
            m = re.search(r"CWE-\d+", str(first), re.I)
            cwe = m.group(0).upper() if m else ""
        matched = item.get("matched-at") or item.get("host") or ""
        path = urlparse(matched).path if matched.startswith("http") else ""
        if path:
            path = re.sub(r"/\d+(?=/|$)", "/:id", path)
        title = info.get("name", "")
        blob = " ".join([item.get("template-id", ""), title,
                         " ".join(info.get("tags") or []), cwe])
        candidates.append(Candidate(
            source="nuclei", rule_id=item.get("template-id", ""),
            title=title, cwe=cwe, path=path if len(path) > 1 else "",
            method=_extract_method(item.get("type"), item.get("request")),
            location=matched,
            access_control=_is_access_control(blob, cwe)))
    return candidates


def parse_zap(text):
    """OWASP ZAP JSON report (site -> alerts -> instances)."""
    try:
        doc = json.loads(text)
    except Exception:
        return []
    if not isinstance(doc, dict):
        return []
    candidates = []
    sites = doc.get("site") or []
    if isinstance(sites, dict):
        sites = [sites]
    for site in sites:
        for alert in site.get("alerts", []) or []:
            cwe_id = str(alert.get("cweid", "")).strip()
            cwe = f"CWE-{cwe_id}" if cwe_id.isdigit() and cwe_id != "-1" else ""
            title = alert.get("name") or alert.get("alert") or ""
            instances = alert.get("instances") or [{}]
            for inst in instances:
                uri = inst.get("uri", "")
                path = urlparse(uri).path if uri.startswith("http") else ""
                if path:
                    path = re.sub(r"/\d+(?=/|$)", "/:id", path)
                blob = " ".join([title, alert.get("desc", ""), cwe])
                candidates.append(Candidate(
                    source="zap", rule_id=str(alert.get("pluginid", "")),
                    title=title, cwe=cwe,
                    path=path if len(path) > 1 else "",
                    method=(inst.get("method") or "GET").upper(),
                    location=uri,
                    access_control=_is_access_control(blob, cwe)))
    return candidates


PARSERS = {"sarif": parse_sarif, "nuclei": parse_nuclei, "zap": parse_zap}


def parse_any(text, fmt=None):
    """Auto-detect by shape when fmt is None."""
    if fmt in PARSERS:
        return PARSERS[fmt](text)
    stripped = (text or "").lstrip()
    if stripped.startswith("{"):
        try:
            doc = json.loads(text)
        except Exception:
            doc = {}
        if "runs" in doc:
            return parse_sarif(text)
        if "site" in doc:
            return parse_zap(text)
    return parse_nuclei(text)


# ---------------------------------------------------------------------------
# Verification against staging (owner control + attacker, idor.confirm_idor)
# ---------------------------------------------------------------------------
def verify_candidates(ctx, pool, candidates, seeds, sandbox=False):
    """Confirm access-control candidates against the staging target.

    seeds: {path_template: {owner, attacker, object_id, marker}} with
    idor.Account objects. Non-access-control candidates and candidates
    without an extractable path or seed are not-tested (never silently
    dropped, never guessed). Write-class methods require sandbox=True
    (read-only default for live targets; see idor.confirm_idor).
    """
    results = []
    for cand in candidates:
        entry = {"candidate": cand.to_dict(), "state": "not-tested",
                 "evidence": ""}
        if not cand.access_control:
            entry["evidence"] = "not access-control class; triaged away"
        elif not cand.path:
            entry["evidence"] = "no endpoint path extractable from source finding"
        elif cand.path not in seeds:
            entry["evidence"] = "no seeded owner object for this path"
        else:
            seed = seeds[cand.path]
            finding = idor.confirm_idor(
                ctx, pool, cand.path, seed["owner"], seed["attacker"],
                seed["object_id"], seed.get("marker", ""), cand.method,
                sandbox=sandbox)
            entry["state"] = ("confirmed" if finding.state == "confirmed"
                              else "unconfirmed" if finding.state in
                              ("clean", "suspected") else "not-tested")
            entry["evidence"] = evidence.redact_text(finding.evidence)
            entry["finding_state"] = finding.state
        results.append(entry)
    return results


def verification_metric(results):
    """Headline metric with denominators, never a bare percentage."""
    total = len(results)
    ac = sum(1 for r in results if r["candidate"]["access_control"])
    confirmed = sum(1 for r in results if r["state"] == "confirmed")
    unconfirmed = sum(1 for r in results if r["state"] == "unconfirmed")
    not_tested = sum(1 for r in results if r["state"] == "not-tested")
    tested = confirmed + unconfirmed
    return {
        "total_imported": total,
        "access_control_candidates": ac,
        "confirmed": confirmed,
        "unconfirmed": unconfirmed,
        "not_tested": not_tested,
        "tested": tested,
        "pct_confirmed_of_tested": (round(100.0 * confirmed / tested, 1)
                                    if tested else None),
        "pct_triaged_away_of_imported": (
            round(100.0 * (total - confirmed) / total, 1) if total else None),
        "summary": (f"{confirmed}/{tested} tested candidates confirmed "
                    f"({round(100.0 * confirmed / tested, 1) if tested else 0}%); "
                    f"{total - confirmed}/{total} imported findings triaged "
                    f"away or not testable"),
    }

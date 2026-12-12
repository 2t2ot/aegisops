"""AegisOps SARIF 2.1.0 export (stdlib only).

Maps AegisOps findings to SARIF so results drop into GitHub code scanning
and any SARIF-aware triage tooling — the same export surface static repo
scanners offer, but fed by live runtime probing + re-probe verification.
"""
import hashlib

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "AegisOps"
TOOL_VERSION = "9.0.0"
TOOL_URI = "https://github.com/2t2ot/aegisops"

# SARIF result level + GitHub security-severity score per AegisOps severity.
LEVEL = {"critical": "error", "high": "error", "medium": "warning",
         "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5",
                     "low": "3.0", "info": "0.0"}


def _fingerprint(finding):
    raw = f"{finding.get('check','')}|{finding.get('title','')}|{finding.get('target','')}"
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def render_sarif(result):
    """Build a SARIF 2.1.0 log dict from an AegisAgent result dict."""
    findings = result.get("findings", [])

    rules_by_id = {}
    for f in findings:
        check = f.get("check", "unknown")
        rule_id = f"aegisops/{check}"
        if rule_id in rules_by_id:
            continue
        rules_by_id[rule_id] = {
            "id": rule_id,
            "name": check.replace("-", "_"),
            "shortDescription": {"text": f"AegisOps check: {check}"},
            "fullDescription": {"text": f.get("why", "")},
            "help": {"text": f.get("fix", "")},
            "defaultConfiguration": {"level": LEVEL.get(f.get("severity"), "warning")},
            "properties": {
                "tags": ["security", "aegisops", check,
                         f.get("owasp", "").split(" ")[0].lower(),
                         f.get("cwe", "").split(" ")[0].lower()],
                "security-severity": SECURITY_SEVERITY.get(f.get("severity"), "5.5"),
                "precision": "high",
                "owasp": f.get("owasp", ""),
                "cwe": f.get("cwe", ""),
            },
        }
    rules = [rules_by_id[k] for k in sorted(rules_by_id)]

    results = []
    for f in findings:
        rule_id = f"aegisops/{f.get('check', 'unknown')}"
        results.append({
            "ruleId": rule_id,
            "level": LEVEL.get(f.get("severity"), "warning"),
            "kind": "fail",
            "message": {"text": f"{f.get('title', '')} — {f.get('evidence', '')}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.get("target", "")},
                },
                "logicalLocations": [{
                    "name": f.get("check", ""),
                    "kind": "module",
                }],
            }],
            "partialFingerprints": {"aegisops/v1": _fingerprint(f)},
            "properties": {
                "severity": f.get("severity", ""),
                "priority": f.get("priority"),
                "why": f.get("why", ""),
                "fix": f.get("fix", ""),
                "owasp": f.get("owasp", ""),
                "cwe": f.get("cwe", ""),
            },
        })

    run = {
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "version": TOOL_VERSION,
                "informationUri": TOOL_URI,
                "rules": rules,
            }
        },
        "invocations": [{"executionSuccessful": True}],
        "results": results,
        "properties": {
            "postureScore": result.get("score"),
            "findingCount": len(findings),
        },
    }
    verify = result.get("verify")
    if verify:
        run["properties"]["verify"] = {
            "resolved": len(verify.get("resolved", [])),
            "stillOpen": len(verify.get("still_open", [])),
            "newlyIntroduced": len(verify.get("new", [])),
        }
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}


def validate_sarif(doc):
    """Structural SARIF validation. Returns a list of error strings ([] = valid).

    Checks the invariants consumers rely on: version/schema, run + driver
    presence, rule/result cross-references, level enum, and a location on
    every result. This is a structural check, not a full JSON-Schema pass.
    """
    errors = []
    if not isinstance(doc, dict):
        return ["document is not an object"]
    if doc.get("version") != SARIF_VERSION:
        errors.append(f"version must be {SARIF_VERSION}")
    if doc.get("$schema") != SARIF_SCHEMA:
        errors.append("$schema missing or unexpected")
    runs = doc.get("runs")
    if not runs:
        return errors + ["runs missing or empty"]
    for ri, run in enumerate(runs):
        driver = (run.get("tool") or {}).get("driver") or {}
        if not driver.get("name"):
            errors.append(f"runs[{ri}]: tool.driver.name missing")
        rules = driver.get("rules") or []
        rule_ids = set()
        for rule in rules:
            rid = rule.get("id")
            if not rid:
                errors.append(f"runs[{ri}]: rule without id")
            elif rid in rule_ids:
                errors.append(f"runs[{ri}]: duplicate rule id {rid}")
            rule_ids.add(rid)
            if not (rule.get("shortDescription") or {}).get("text"):
                errors.append(f"runs[{ri}]: rule {rid} missing shortDescription")
        for res_i, res in enumerate(run.get("results") or []):
            rid = res.get("ruleId")
            if rid not in rule_ids:
                errors.append(f"runs[{ri}].results[{res_i}]: ruleId {rid} not in rules")
            if res.get("level") not in ("error", "warning", "note", "none"):
                errors.append(f"runs[{ri}].results[{res_i}]: invalid level {res.get('level')}")
            if not (res.get("message") or {}).get("text"):
                errors.append(f"runs[{ri}].results[{res_i}]: message.text missing")
            locs = res.get("locations") or []
            if not locs:
                errors.append(f"runs[{ri}].results[{res_i}]: no locations")
            else:
                uri = ((locs[0].get("physicalLocation") or {})
                       .get("artifactLocation") or {}).get("uri")
                if not uri:
                    errors.append(f"runs[{ri}].results[{res_i}]: location uri missing")
    return errors


def render_static_sarif(report):
    """SARIF for the static-only tier. Candidates are results;
    suppressed items are ALSO results carrying a SARIF `suppressions`
    entry (demote, never delete) so code-scanning consumers can audit
    every dismissal with its reason code + positive evidence."""
    rule = {
        "id": "aegisops/idor-static-candidate",
        "name": "idor_static_candidate",
        "shortDescription": {"text": "Authed object endpoint with no "
                                     "ownership check found statically "
                                     "(not confirmed)"},
        "fullDescription": {"text": "Static candidate only; confirmation "
                                    "requires a booted staging target "
                                    "with owner/attacker accounts."},
        "help": {"text": "Add an ownership check scoping the fetch to "
                         "the authenticated principal, or document the "
                         "route as public-by-design."},
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": ["security", "aegisops", "idor"],
                       "security-severity": "5.5", "precision": "medium"},
    }
    results = []
    for item in report.get("candidates", []) + report.get("suppressed", []):
        res = {
            "ruleId": rule["id"],
            "level": "warning" if item.get("state") != "suppressed" else "note",
            "kind": "fail",
            "message": {"text": "%s %s — %s" % (
                item.get("method", ""), item.get("path", ""),
                item.get("reason", ""))},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": item.get("file", "")},
                "region": {"startLine": max(1, item.get("line", 1))}}}],
            "partialFingerprints": {"aegisops/v1": hashlib.sha256(
                ("%s|%s|%s" % (item.get("method"), item.get("path"),
                               item.get("file"))).encode()).hexdigest()[:32]},
            "properties": {"state": item.get("state", ""),
                           "reason": item.get("reason", ""),
                           "evidence": item.get("evidence", "")},
        }
        if item.get("state") == "suppressed":
            res["suppressions"] = [{
                "kind": "external",
                "status": "accepted",
                "justification": "%s — %s" % (item.get("reason", ""),
                                              item.get("evidence", "")),
            }]
        results.append(res)
    run = {"tool": {"driver": {"name": TOOL_NAME, "version": TOOL_VERSION,
                               "informationUri": TOOL_URI, "rules": [rule]}},
           "invocations": [{"executionSuccessful": True}],
           "results": results,
           "properties": {"tier": report.get("tier", "static-only"),
                          "counts": report.get("counts", {})}}
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}

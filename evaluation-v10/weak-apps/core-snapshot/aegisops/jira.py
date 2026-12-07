"""Jira integration (v10): REST-ready issue payloads per finding.

Generates Atlassian Jira Cloud REST v3 issue-create payloads (ADF
description) from findings, validates them locally against the required
schema shape, and writes dry-run artifacts. Real posting needs the
operator's Jira credentials (documented in INTEGRATIONS.md) — payload
generation and validation are fully proven offline.
"""
import json
import os

SEVERITY_TO_PRIORITY = {"critical": "Highest", "high": "High",
                        "medium": "Medium", "low": "Low", "info": "Lowest"}


def _adf(text):
    return {"type": "doc", "version": 1, "content": [
        {"type": "paragraph", "content": [{"type": "text", "text": text}]}]}


def jira_payload(finding, project="SEC", issue_type="Bug"):
    """One Jira REST v3 create-issue payload for a finding."""
    bundle = finding.get("evidenceBundle") or {}
    reproduce = (bundle.get("reproduce") or bundle.get("curl") or [""])[0]
    description = (
        f"Target: {finding.get('target', '')}\n"
        f"Severity: {finding.get('severity', '')} · Check: {finding.get('check', '')}\n"
        f"OWASP/CWE: {finding.get('owasp', '')} · {finding.get('cwe', '')}\n\n"
        f"Evidence: {finding.get('evidence', '')}\n\n"
        f"Why it matters: {finding.get('why', '')}\n\n"
        f"Fix: {finding.get('fix', '')}\n\n"
        f"Reproduce: {reproduce}\n\n"
        "Filed by AegisOps; re-run the agent to verify closure.")
    return {"fields": {
        "project": {"key": project},
        "summary": f"[AegisOps] {finding.get('title', '')}"[:240],
        "description": _adf(description),
        "issuetype": {"name": issue_type},
        "priority": {"name": SEVERITY_TO_PRIORITY.get(finding.get("severity", ""), "Medium")},
        "labels": ["aegisops", f"sev-{finding.get('severity', 'info')}",
                   f"check-{finding.get('check', 'unknown')}"],
    }}


def validate_jira_payload(payload):
    """Local schema validation. Returns list of errors (empty = valid)."""
    errors = []
    fields = (payload or {}).get("fields")
    if not isinstance(fields, dict):
        return ["payload.fields missing"]
    project = fields.get("project") or {}
    if not project.get("key") or not isinstance(project["key"], str):
        errors.append("fields.project.key must be a non-empty string")
    summary = fields.get("summary") or ""
    if not summary or len(summary) > 255:
        errors.append("fields.summary must be 1..255 chars")
    desc = fields.get("description") or {}
    if desc.get("type") != "doc" or desc.get("version") != 1 or not desc.get("content"):
        errors.append("fields.description must be ADF doc v1 with content")
    issuetype = fields.get("issuetype") or {}
    if not issuetype.get("name"):
        errors.append("fields.issuetype.name required")
    priority = fields.get("priority") or {}
    if priority.get("name") not in ("Highest", "High", "Medium", "Low", "Lowest"):
        errors.append("fields.priority.name must be a Jira priority")
    labels = fields.get("labels")
    if not isinstance(labels, list) or not all(isinstance(l, str) and " " not in l for l in labels):
        errors.append("fields.labels must be a list of space-free strings")
    return errors


def write_jira_payloads(findings, outdir, project="SEC"):
    """Write validated dry-run payloads. Returns written paths."""
    os.makedirs(outdir, exist_ok=True)
    written = []
    for i, f in enumerate(findings, 1):
        payload = jira_payload(f, project=project)
        errors = validate_jira_payload(payload)
        if errors:
            raise ValueError(f"invalid Jira payload for {f.get('title', '')}: {errors}")
        slug = "".join(c if c.isalnum() else "-" for c in f.get("title", "").lower())[:50].strip("-")
        path = os.path.join(outdir, f"{i:03d}-{slug}.json")
        with open(path, "w") as fh:
            json.dump(payload, fh, indent=2)
        written.append(path)
    return written

"""Evidence bundles (v10): bug-bounty-grade receipts per finding.

Every finding ships the raw HTTP exchange(s) that proved it, a
reproducible curl command, and a sha256 hash-chained manifest entry —
tampering with any bundle breaks the chain and is detectable offline.
"""
import hashlib
import json
import os
import shlex

CHAIN_SEED = "aegisops-evidence-v1"


def finding_key(finding):
    return (f"{finding.get('check','')}|{finding.get('title','')}"
            f"|{finding.get('target','')}")


def curl_command(record):
    """Reproducible curl for one recorded exchange."""
    parts = ["curl", "-i"]
    if record.get("method") and record["method"] != "GET":
        parts += ["-X", record["method"]]
    parts.append(shlex.quote(record.get("url", "")))
    for k, v in (record.get("request_headers") or {}).items():
        if k.lower() == "user-agent":
            continue
        parts += ["-H", shlex.quote(f"{k}: {v}")]
    body = record.get("request_body") or ""
    if body:
        parts += ["--data", shlex.quote(body)]
    return " ".join(parts)


def raw_http(record):
    """Raw request/response text for one recorded exchange."""
    lines = [f"{record.get('method','GET')} {record.get('url','')} HTTP/1.1"]
    for k, v in (record.get("request_headers") or {}).items():
        lines.append(f"{k}: {v}")
    lines.append("")
    if record.get("request_body"):
        lines.append(record["request_body"])
        lines.append("")
    lines.append(f"HTTP/1.1 {record.get('status', 0)}")
    for k, v in (record.get("response_headers") or {}).items():
        lines.append(f"{k}: {v}")
    lines.append("")
    lines.append(record.get("response_body") or "")
    if record.get("response_body_truncated"):
        lines.append("\n[response body truncated at capture cap]")
    return "\n".join(lines)


def bundle_for_finding(finding, records):
    """Build the evidence bundle for one finding from probe recordings.

    Prefers exchanges whose URL matches the finding target; falls back to
    all exchanges from the probe that produced the finding.
    """
    target = finding.get("target", "")
    matched = [r for r in records
               if r.get("url") == target or (target and r.get("url", "").startswith(target.split("?")[0]))]
    chosen = matched or list(records)
    bundle = {
        "finding": finding_key(finding),
        "check": finding.get("check", ""),
        "title": finding.get("title", ""),
        "severity": finding.get("severity", ""),
        "target": target,
        "evidence": finding.get("evidence", ""),
        "exchanges": chosen,
        "curl": [curl_command(r) for r in chosen],
        "reproduce": [curl_command(r) for r in chosen],
    }
    bundle["sha256"] = hashlib.sha256(
        json.dumps(bundle, sort_keys=True).encode()).hexdigest()
    return bundle


def bundle_for_config_finding(finding, file_text, config_dir=""):
    """Evidence bundle for a config-as-code finding.

    The "exchange" is the config scan itself: request = the scan command,
    response = the config file content that proved the finding. The
    reproduce command re-runs the config scan offline.
    """
    fname = finding.get("target", "")
    reproduce = (f"python3 -m aegisops.agent --config-dir {config_dir or '<config-dir>'} "
                 f"# re-scans {fname}; finding: {finding.get('title', '')}")
    record = {
        "method": "SCAN", "url": fname,
        "request_headers": {}, "request_body": reproduce,
        "status": 200, "response_headers": {"Content-Type": "text/plain"},
        "response_body": (file_text or "")[:16000],
        "response_body_truncated": len(file_text or "") > 16000,
    }
    bundle = {
        "finding": finding_key(finding),
        "check": finding.get("check", ""),
        "title": finding.get("title", ""),
        "severity": finding.get("severity", ""),
        "target": fname,
        "evidence": finding.get("evidence", ""),
        "exchanges": [record],
        "curl": [reproduce],
        "reproduce": [reproduce],
    }
    bundle["sha256"] = hashlib.sha256(
        json.dumps(bundle, sort_keys=True).encode()).hexdigest()
    return bundle


def bundle_completeness(findings):
    """Evidence completeness: % of findings with a non-empty bundle
    (≥1 exchange with raw request+response AND ≥1 reproduce command)."""
    complete, missing = 0, []
    for f in findings:
        b = f.get("evidenceBundle") or {}
        exchanges = b.get("exchanges") or []
        reproduce = b.get("reproduce") or b.get("curl") or []
        ok = bool(exchanges) and bool(reproduce) and all(
            (r.get("url") or r.get("method")) for r in exchanges)
        if ok:
            complete += 1
        else:
            missing.append(finding_key(f))
    total = len(findings)
    return {"complete": complete, "total": total,
            "percent": round(100.0 * complete / total, 1) if total else 100.0,
            "missing": missing}


def build_manifest(bundles):
    """Hash-chained manifest over bundles (order-stable by finding key)."""
    ordered = sorted(bundles, key=lambda b: b["finding"])
    chain = hashlib.sha256(CHAIN_SEED.encode()).hexdigest()
    entries = []
    for b in ordered:
        chain = hashlib.sha256(
            f"{chain}|{b['finding']}|{b['sha256']}".encode()).hexdigest()
        entries.append({"finding": b["finding"], "bundle_sha256": b["sha256"],
                        "chain": chain})
    return {"seed": CHAIN_SEED, "entries": entries, "head": chain,
            "count": len(entries)}


def verify_manifest(manifest, bundles):
    """Recompute the chain. Returns (ok, errors)."""
    errors = []
    by_key = {b["finding"]: b for b in bundles}
    chain = hashlib.sha256((manifest.get("seed") or CHAIN_SEED).encode()).hexdigest()
    for entry in manifest.get("entries", []):
        bundle = by_key.get(entry["finding"])
        if bundle is None:
            errors.append(f"missing bundle: {entry['finding']}")
            continue
        recomputed = hashlib.sha256(json.dumps(
            {k: v for k, v in bundle.items() if k != "sha256"},
            sort_keys=True).encode()).hexdigest()
        if recomputed != entry["bundle_sha256"]:
            errors.append(f"bundle hash mismatch: {entry['finding']}")
        chain = hashlib.sha256(
            f"{chain}|{entry['finding']}|{entry['bundle_sha256']}".encode()).hexdigest()
        if chain != entry["chain"]:
            errors.append(f"chain mismatch at: {entry['finding']}")
    if chain != manifest.get("head"):
        errors.append("chain head mismatch")
    return (not errors), errors


def write_evidence_dir(findings, outdir):
    """Write per-finding .http receipts + manifest.json. Returns manifest."""
    os.makedirs(outdir, exist_ok=True)
    bundles = []
    for f in findings:
        bundle = f.get("evidenceBundle")
        if bundle:
            bundles.append(bundle)
    manifest = build_manifest(bundles)
    for bundle in bundles:
        slug = "".join(c if c.isalnum() else "-" for c in bundle["finding"].lower())[:70].strip("-")
        path = os.path.join(outdir, f"{slug}.http")
        with open(path, "w") as fh:
            fh.write(f"# AegisOps evidence bundle\n# Finding: {bundle['title']}\n"
                     f"# Severity: {bundle['severity']} · Check: {bundle['check']}\n"
                     f"# Bundle sha256: {bundle['sha256']}\n\n")
            for rec in bundle["exchanges"]:
                fh.write(raw_http(rec))
                fh.write("\n\n--- reproducible curl ---\n")
                fh.write(curl_command(rec) + "\n\n")
    with open(os.path.join(outdir, "manifest.json"), "w") as fh:
        json.dump({"manifest": manifest, "bundles": bundles}, fh, indent=2)
    with open(os.path.join(outdir, "README.md"), "w") as fh:
        fh.write("# AegisOps evidence bundles\n\n"
                 "Each `.http` file is the raw exchange that proved one finding, "
                 "with a reproducible curl command. `manifest.json` hash-chains "
                 "every bundle (sha256): edit any bundle and verification fails. "
                 "Verify offline with `aegisops.evidence.verify_manifest`.\n\n"
                 f"Chain head: `{manifest['head']}` · bundles: {manifest['count']}\n")
    return manifest

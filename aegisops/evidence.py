"""Evidence bundles (v10): bug-bounty-grade receipts per finding.

Every finding ships the raw HTTP exchange(s) that proved it, a
reproducible curl command, and a sha256 hash-chained manifest entry —
tampering with any bundle breaks the chain and is detectable offline.

v14 redaction: bundles are redacted BEFORE hashing/storage/export.
Authorization/Cookie/Set-Cookie/X-Api-Key (and kin) headers, Bearer /
Basic credentials, JWT-shaped strings, AWS access-key shapes, URL
userinfo passwords, and api_key=/password=/token= style assignments
are replaced with ``<redacted:sha256:xxxxxxxx>`` markers — enough to
correlate the same secret across exchanges while debugging, never
enough to replay it. Redaction is idempotent, so re-redacting an
already-redacted bundle changes nothing.
"""
import hashlib
import json
import os
import re
import shlex

CHAIN_SEED = "aegisops-evidence-v1"

SENSITIVE_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "api-key", "x-auth-token", "x-amz-security-token",
    "x-session-token", "x-csrf-token",
}

_SECRET_PATTERNS = [
    # JWT-shaped strings (three base64url segments, header starts eyJ)
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "jwt"),
    # AWS access key ids
    (re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"), "aws-key"),
    # Bearer / Basic credentials (scheme preserved, secret replaced)
    (re.compile(r"(?i)\b(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{8,})"), "scheme"),
    # key=value / key: value assignments for obvious secret names
    # (quoted JSON values included: "password": "value")
    (re.compile(r"(?i)\b(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|"
                r"password|passwd|secret|token|session[_-]?id|client[_-]?secret)"
                r"(\"?\s*[:=]\s*\"?)([^\s&;\"',}]+)"), "kv"),
    # URL userinfo password: scheme://user:pass@host
    (re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)"), "userinfo"),
]


def _marker(secret):
    digest = hashlib.sha256(str(secret).encode()).hexdigest()[:8]
    return f"<redacted:sha256:{digest}>"


def redact_text(text):
    """Replace secret-shaped substrings with sha256 correlation markers."""
    if not text:
        return text
    out = str(text)
    for pattern, kind in _SECRET_PATTERNS:
        if kind == "scheme":
            out = pattern.sub(lambda m: f"{m.group(1)} {_marker(m.group(2))}", out)
        elif kind == "kv":
            out = pattern.sub(
                lambda m: (m.group(0) if m.group(3).startswith("<redacted")
                           else f"{m.group(1)}{m.group(2)}{_marker(m.group(3))}"),
                out)
        elif kind == "userinfo":
            out = pattern.sub(lambda m: f"{m.group(1)}{_marker(m.group(2))}{m.group(3)}", out)
        else:
            out = pattern.sub(lambda m: _marker(m.group(0)), out)
    return out


def redact_headers(headers):
    """Redact sensitive header values; keep names and benign values."""
    out = {}
    for k, v in (headers or {}).items():
        if k.lower() in SENSITIVE_HEADERS:
            value = str(v)
            if "<redacted:sha256:" in value:
                out[k] = value  # already redacted: idempotent
                continue
            scheme = value.split(" ", 1)[0] if " " in value else ""
            if scheme.lower() in ("bearer", "basic"):
                out[k] = f"{scheme} {_marker(value.split(' ', 1)[1])}"
            else:
                out[k] = _marker(value)
        else:
            out[k] = redact_text(v)
    return out


def redact_record(record):
    """Deep-redact one recorded exchange (returns a new dict)."""
    rec = dict(record)
    rec["request_headers"] = redact_headers(record.get("request_headers"))
    rec["response_headers"] = redact_headers(record.get("response_headers"))
    for field in ("url", "request_body", "response_body"):
        if rec.get(field):
            rec[field] = redact_text(rec[field])
    return rec


def finding_key(finding):
    return (f"{finding.get('check','')}|{finding.get('title','')}"
            f"|{redact_text(finding.get('target',''))}")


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
    # v14: redact before hashing so no secret reaches storage/export.
    chosen = [redact_record(r) for r in (matched or list(records))]
    bundle = {
        "finding": finding_key(finding),
        "check": finding.get("check", ""),
        "title": finding.get("title", ""),
        "severity": finding.get("severity", ""),
        "target": redact_text(target),
        "evidence": redact_text(finding.get("evidence", "")),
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
    record = redact_record({
        "method": "SCAN", "url": fname,
        "request_headers": {}, "request_body": reproduce,
        "status": 200, "response_headers": {"Content-Type": "text/plain"},
        "response_body": (file_text or "")[:16000],
        "response_body_truncated": len(file_text or "") > 16000,
    })
    bundle = {
        "finding": finding_key(finding),
        "check": finding.get("check", ""),
        "title": finding.get("title", ""),
        "severity": finding.get("severity", ""),
        "target": fname,
        "evidence": redact_text(finding.get("evidence", "")),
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


def _redacted_bundle(bundle):
    """Defense-in-depth: redact a bundle (idempotent) and re-hash."""
    out = dict(bundle)
    out["evidence"] = redact_text(out.get("evidence", ""))
    out["target"] = redact_text(out.get("target", ""))
    out["exchanges"] = [redact_record(r) for r in out.get("exchanges") or []]
    out["curl"] = [curl_command(r) for r in out["exchanges"]]
    out["reproduce"] = list(out["curl"])
    out["sha256"] = hashlib.sha256(json.dumps(
        {k: v for k, v in out.items() if k != "sha256"},
        sort_keys=True).encode()).hexdigest()
    return out


def write_evidence_dir(findings, outdir):
    """Write per-finding .http receipts + manifest.json. Returns manifest."""
    os.makedirs(outdir, exist_ok=True)
    bundles = []
    for f in findings:
        bundle = f.get("evidenceBundle")
        if bundle:
            bundles.append(_redacted_bundle(bundle))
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


# ---------------------------------------------------------------------------
# Proof bundle (Claude-loop round 1): victim/attacker/control exchanges,
# before/after, and the fix diff — redacted BEFORE hashing, always.
# ---------------------------------------------------------------------------
def _exchange(role, record):
    rec = redact_record(record or {})
    return {"role": role, "method": rec.get("method", "GET"),
            "url": redact_text(rec.get("url", "")),
            "status": rec.get("status", 0),
            "request_headers": rec.get("request_headers") or {},
            "request_body": redact_text(rec.get("request_body") or ""),
            "response_headers": rec.get("response_headers") or {},
            "response_body": redact_text(rec.get("response_body") or "")}


def build_proof_bundle(title, control=None, attack=None, victim=None,
                       before=None, after=None, diff=""):
    """Assemble a redacted, hashed proof bundle.

    control: owner request/response record (normal path works).
    attack:  attacker request/response record (cross-account attempt).
    victim:  victim-side record if distinct from control.
    before/after: records or text summaries around the fix.
    diff:    the fix diff text.
    Every field passes redaction before the bundle hash is computed, so
    no token/cookie/PII-shaped secret can reach storage or a PR comment.
    """
    bundle = {
        "kind": "aegisops-proof-bundle-v1",
        "title": redact_text(title),
        "control": _exchange("control", control) if control else None,
        "attack": _exchange("attack", attack) if attack else None,
        "victim": _exchange("victim", victim) if victim else None,
        "before": (_exchange("before", before) if isinstance(before, dict)
                   else redact_text(before or "")),
        "after": (_exchange("after", after) if isinstance(after, dict)
                  else redact_text(after or "")),
        "diff": redact_text(diff or ""),
    }
    bundle["sha256"] = hashlib.sha256(
        json.dumps(bundle, sort_keys=True).encode()).hexdigest()
    return bundle


def proof_bundle_markdown(bundle):
    """PR-comment rendering. Bundle is already redacted; redact again
    defensively (idempotent) so a hand-built bundle cannot leak."""
    lines = [f"### AegisOps proof bundle — {redact_text(bundle.get('title',''))}",
             f"Bundle sha256: `{bundle.get('sha256','')}`", ""]
    for role in ("control", "attack", "victim", "before", "after"):
        item = bundle.get(role)
        if not item:
            continue
        if isinstance(item, dict):
            lines.append(f"- **{role}**: {item.get('method','GET')} "
                         f"{redact_text(item.get('url',''))} -> "
                         f"{item.get('status',0)}")
        else:
            lines.append(f"- **{role}**: {redact_text(str(item))}")
    if bundle.get("diff"):
        lines += ["", "```diff", redact_text(bundle["diff"]).rstrip(), "```"]
    return "\n".join(lines) + "\n"

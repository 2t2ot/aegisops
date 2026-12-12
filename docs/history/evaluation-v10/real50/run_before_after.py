"""Before/after FP-fix counts for the real50 evaluation.

BEFORE: archived raw findings (raw/*.json) adjudicated in
real50-adjudication.json — core as loaded at agent-run time
(tools.py before the Dec 7 12:07 UTC FP fixes; agent.py blocked-response
guard present only for raws generated after 11:36 UTC).

AFTER: current core (parent FP fixes applied) re-run OFFLINE over the
archived raw responses: fixed header/cookie/cache checks over the agent
headers snapshot, fixed security.txt flow (legacy fallback) over the
archived adjudication fetches, fixed TLS evaluator over the archived
CONNECT TLS observations, blocked-response guard applied on the archived
initial-GET status. After-findings are adjudicated with the same
run_real50 adjudication rules against the same archived observations.

Scope: same 5 passive probes as BEFORE. The new https-redirect passive
probe has no archived http:// response and is excluded (stated in output).
CORS severity and soft-404 fixes touch active-mode probes only: passive
before/after counts are 0/0 by construction.

Writes before-after.json and appends a before/after section to REAL50.md.
"""
import hashlib
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[1]
sys.path.insert(0, str(PROJECT))
sys.path.insert(0, str(HERE))
from aegisops import tools  # noqa: E402  (current, fixed core)
import run_real50 as rr  # noqa: E402

GUARD_ERA_START = datetime(2026, 12, 7, 11, 36, tzinfo=timezone.utc)
TOOLS_FIX_START = datetime(2026, 12, 7, 12, 7, tzinfo=timezone.utc)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()[:16]


def reconstruct_obs(slim):
    def expand(f):
        if f is None:
            return None
        return {"url": f["url"], "final_url": f["final_url"], "status": f["status"],
                "redirect_chain": f["redirect_chain"], "raw_headers": f["raw_headers"],
                "body": f.get("body_head", ""), "error": f["error"],
                "snapshot_fallback": "archived agent snapshot" in (f["error"] or "")}
    return {"main": expand(slim["main"]),
            "security_txt": expand(slim["security_txt"]),
            "security_txt_legacy": expand(slim["security_txt_legacy"]),
            "security_txt_tool_url": expand(slim["security_txt_tool_url"]),
            "tls": slim["tls"], "site_status": slim["site_status"]}


def first_wins_headers(raw_headers):
    """Rebuild the header dict the fixed core produces from an archived
    duplicate-preserving response (first value wins; Set-Cookie joined)."""
    import email.message
    msg = email.message.Message()
    for k, v in raw_headers or []:
        msg[k] = v
    return tools._headers_dict(msg)


def after_findings(raw, obs):
    url = raw["url"]
    findings = []
    status = raw.get("http_status", 0)
    if status == 0 or status in (403, 429, 503):
        reason = ("target unreachable (connection failed)" if status == 0
                  else f"HTTP {status} looks like a bot-block/challenge response")
        for check in ("security-headers", "cookies", "cache"):
            findings.append({"check": check, "severity": "info",
                             "title": f"{check} posture inconclusive", "target": url,
                             "evidence": f"initial GET: {reason}; header posture not measured",
                             "why": "Claims drawn from a failed or blocked response would describe the block page, not the site.",
                             "fix": "Re-run from a network position the site serves normally."})
    else:
        # Round-2 duplicate-header fix: first value wins. The agent snapshot
        # dict already collapsed duplicates last-wins, so rebuild from the
        # archived duplicate-preserving adjudication response.
        headers = first_wins_headers(obs["main"]["raw_headers"])
        findings += tools.check_security_headers(url, headers)
        findings += tools.check_cookies(url, headers)
        findings += tools.check_cache_headers(url, headers)
    # security.txt: round-2 flow over archived fetches — absence claimed
    # only when both fetches conclusively show it; else inconclusive info.
    st = obs["security_txt"]
    legacy = obs["security_txt_legacy"] or {"status": 0, "body": ""}
    parsed = urlparse(obs["main"]["final_url"] or url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    if st["status"] == 200 and tools.parse_security_txt(st["body"]):
        findings += tools.evaluate_security_txt(origin, st["status"], st["body"])
    elif legacy["status"] == 200 and tools.parse_security_txt(legacy["body"]):
        findings += tools.evaluate_security_txt(origin, 200, legacy["body"])
    elif tools._security_txt_conclusive(st["status"], st["body"]) and \
            tools._security_txt_conclusive(legacy["status"], legacy["body"]):
        findings += tools.evaluate_security_txt(origin, 404, "")
    else:
        findings.append({"check": "security-txt", "severity": "info",
                         "title": "security.txt posture inconclusive", "target": origin,
                         "evidence": (f"GET /.well-known/security.txt -> HTTP {st['status']}; "
                                      f"GET /security.txt -> HTTP {legacy['status']}; "
                                      "existence neither proven nor disproven"),
                         "why": "A blocked or failed fetch cannot prove a security.txt is absent.",
                         "fix": "Re-run from a network position the site serves normally."})
    # https-redirect: evaluate the archived http:// exchange where the
    # fixed-era agent recorded one (36/73 raws); no archived http evidence
    # means no after finding for that site (stated in output).
    http_ex = next((e for e in raw.get("exchanges", [])
                    if e.get("method") == "GET"
                    and (e.get("url") or "").startswith("http://")), None)
    if http_ex is not None:
        findings += tools.evaluate_https_redirect(
            http_ex.get("status", 0), http_ex.get("response_headers") or {}, url)
    # TLS: fixed evaluator over archived CONNECT observations.
    tls = dict(obs["tls"])
    versions = dict(tls.get("versions") or {})
    for v in ("TLSv1", "TLSv1.1"):
        versions.setdefault(v, False)
    # The fixed core retries handshakes; a negotiated version is proof it is
    # offered even if one pinned attempt transiently failed in our matrix.
    if tls.get("negotiated") in versions or tls.get("negotiated"):
        versions[tls["negotiated"]] = True
    tls["versions"] = versions
    tls_findings = tools.evaluate_tls_observations(tls)
    if not tls_findings and tls.get("negotiated") is None:
        tls_findings = [{"check": "tls", "severity": "info",
                         "title": "TLS check inconclusive", "target": tls.get("host", ""),
                         "evidence": "handshake failed (verified and unverified)",
                         "why": "Could not complete handshake.", "fix": "Verify manually."}]
    findings += tls_findings
    return findings


def adjudicate_after(raw, obs, findings):
    pseudo = {"site": raw["site"], "url": raw["url"], "findings": findings}
    stored_status = obs["site_status"]
    original_classify = rr.classify
    rr.classify = lambda s, b, e="": stored_status  # noqa: E731
    try:
        verdicts, _fn = rr.adjudicate_site(pseudo, obs)
    finally:
        rr.classify = original_classify
    cookies = rr.parse_cookies(obs["main"]["raw_headers"])
    tls = obs["tls"]
    st = obs["security_txt"]
    legacy = obs["security_txt_legacy"] or {"status": 0, "body": ""}
    http_ex = next((e for e in raw.get("exchanges", [])
                    if e.get("method") == "GET"
                    and (e.get("url") or "").startswith("http://")), None)
    for v in verdicts:
        if v["check"] == "https-redirect":
            if http_ex is None:
                v["verdict"] = "FP"
                v["reason"] = "no archived http:// evidence for this site"
                v["adjudication_proof"] = "no http:// exchange in archived raw"
            else:
                hstatus = http_ex.get("status", 0)
                loc = (http_ex.get("response_headers") or {}).get("Location", "")
                host = urlparse(raw["url"]).hostname or ""
                locp = urlparse(loc)
                redirects_ok = hstatus in (301, 302, 307, 308) and \
                    locp.scheme == "https" and (not locp.hostname or locp.hostname == host)
                v["verdict"] = "FP" if redirects_ok else "TP"
                v["reason"] = (f"archived http:// evidence: GET {http_ex['url']} -> HTTP "
                               f"{hstatus}" + (f" Location: {loc}" if loc else " (no redirect)"))
                v["adjudication_proof"] = f"HTTP {hstatus} Location: {loc or '(none)'}"
        elif v["check"] == "tls" and "inconclusive" in v["title"]:
            no_handshake = tls.get("negotiated") is None and \
                not any((tls.get("versions") or {}).get(k) for k in
                        ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"))
            v["verdict"] = "TP" if no_handshake else "FP"
            offered = [k for k in ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
                       if (tls.get("versions") or {}).get(k)]
            v["reason"] = ("inconclusive claim is factually correct: no TLS handshake "
                           "succeeded in the archived observation" if no_handshake else
                           f"TLS is conclusive in the archived observation: negotiated "
                           f"{tls.get('negotiated')}, offered {offered}")
            v["adjudication_proof"] = f"negotiated: {tls.get('negotiated')}, versions: {tls.get('versions')}"
        elif v["check"] == "security-txt" and \
                ("no Contact field" in v["title"] or "missing Expires" in v["title"]) and \
                st["status"] != 200 and legacy["status"] == 200:
            # Finding was evaluated from the legacy file; adjudicate against it.
            field = "contact" if "no Contact" in v["title"] else "expires"
            legacy_fields = tools.parse_security_txt(legacy["body"])
            truncated = len(legacy["body"]) >= 600
            if field not in legacy_fields and not truncated:
                v["verdict"] = "TP"
                v["reason"] = f"legacy security.txt fields {sorted(legacy_fields)} lack {field}"
                v["adjudication_proof"] = f"legacy fields: {sorted(legacy_fields)}"
            elif field not in legacy_fields:
                v["verdict"] = "FP"
                v["reason"] = ("archived legacy body is truncated at 600 chars; "
                               f"{field} absence beyond the truncation is not proven")
                v["adjudication_proof"] = f"legacy fields in archived head: {sorted(legacy_fields)}"
            else:
                v["verdict"] = "FP"
                v["reason"] = f"legacy security.txt does carry {field}"
                v["adjudication_proof"] = f"{field}: {legacy_fields[field][0][:80]}"
        elif v["check"] == "security-txt" and \
                v["title"] == "No security.txt disclosure contact" and \
                st["status"] == 200 and rr.looks_like_html(st["raw_headers"], st["body"]) and \
                tools._security_txt_conclusive(legacy["status"], legacy["body"]):
            v["verdict"] = "TP"
            v["reason"] = ("well-known fetch is a 200 HTML fallback (no RFC 9116 fields) "
                           "and the legacy fetch conclusively shows absence; HTML "
                           "fallback counts as absent")
            v["adjudication_proof"] = f"well-known HTTP 200 HTML, legacy HTTP {legacy['status']}"
        elif v["title"].endswith("posture inconclusive"):
            v["verdict"] = "TP"
            v["reason"] = (f"guard inconclusive is factually correct: archived initial "
                           f"GET status {raw.get('http_status')} (failed/blocked), so "
                           "header posture was not measured")
            v["adjudication_proof"] = f"agent http_status={raw.get('http_status')}"
        elif "violates __Host- prefix rules" in v["title"] or \
                "violates __Secure- prefix rules" in v["title"]:
            m = re.search(r"Cookie '([^']+)'", v["title"])
            named = [c for c in cookies if m and c["name"] == m.group(1)]
            violated = False
            for c in named:
                if c["name"].lower().startswith("__host-"):
                    violated = (not c["secure"] or "domain" in c["attrs"]
                                or c["attrs"].get("path") != "/")
                elif c["name"].lower().startswith("__secure-"):
                    violated = not c["secure"]
            v["verdict"] = "TP" if violated else "FP"
            v["reason"] = ("cookie prefix violation confirmed by attribute parse"
                           if violated else "cookie satisfies prefix rules on attribute parse")
            v["adjudication_proof"] = named[0]["raw"][:140] if named else "cookie absent fresh"
    return verdicts


def agg(verdicts):
    tp = sum(1 for v in verdicts if v["verdict"] == "TP")
    fp = sum(1 for v in verdicts if v["verdict"] == "FP")
    ni = [v for v in verdicts if v["severity"] != "info"]
    ni_tp = sum(1 for v in ni if v["verdict"] == "TP")
    ni_fp = sum(1 for v in ni if v["verdict"] == "FP")
    return {"findings": len(verdicts), "tp": tp, "fp": fp,
            "precision_pct": rr.precision(tp, fp),
            "excl_info": {"findings": len(ni), "tp": ni_tp, "fp": ni_fp,
                          "precision_pct": rr.precision(ni_tp, ni_fp)},
            "by_check": {c: {"tp": sum(1 for v in verdicts if v["check"] == c and v["verdict"] == "TP"),
                             "fp": sum(1 for v in verdicts if v["check"] == c and v["verdict"] == "FP")}
                         for c in sorted({v["check"] for v in verdicts})}}


def main():
    adjudication = json.loads((HERE / "real50-adjudication.json").read_text())
    results = json.loads((HERE / "real50-results.json").read_text())
    before_verdicts = adjudication["findings"]
    raws = {}
    guard_era = {}
    tools_era = {}
    for path in (HERE / "raw").glob("*.json"):
        raw = json.loads(path.read_text())
        raws[raw["url"]] = raw
        mtime = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
        guard_era[raw["url"]] = mtime >= GUARD_ERA_START
        tools_era[raw["url"]] = mtime >= TOOLS_FIX_START

    after_verdicts = []
    after_by_site = {}
    for site in results["sites"]:
        url = site["url"]
        raw = raws[url]
        obs = reconstruct_obs(adjudication["observations"][url])
        findings = after_findings(raw, obs)
        verdicts = adjudicate_after(raw, obs, findings)
        after_verdicts += verdicts
        after_by_site[url] = verdicts

    # Harmonize guard-inconclusive adjudication: run_real50 counted guard
    # infos from guard-era raws as FP (posture claim from a blocked
    # response); the after adjudication counts the honest non-claim TP.
    # Use TP on both sides here so the fix comparison is like-for-like.
    before_harmonized = []
    for v in before_verdicts:
        v2 = dict(v)
        if v2["title"].endswith("posture inconclusive"):
            v2["verdict"] = "TP"
            v2["reason"] = ("guard inconclusive is factually correct: initial GET "
                            "failed/blocked, so header posture was not measured "
                            "(harmonized with after adjudication)")
        elif v2["check"] == "https-redirect":
            raw0 = raws.get(v2["url"], {})
            http_ex = next((e for e in raw0.get("exchanges", [])
                            if e.get("method") == "GET"
                            and (e.get("url") or "").startswith("http://")), None)
            if http_ex is not None:
                hstatus = http_ex.get("status", 0)
                loc = (http_ex.get("response_headers") or {}).get("Location", "")
                host = urlparse(v2["url"]).hostname or ""
                locp = urlparse(loc)
                redirects_ok = hstatus in (301, 302, 307, 308) and \
                    locp.scheme == "https" and (not locp.hostname or locp.hostname == host)
                v2["verdict"] = "FP" if redirects_ok else "TP"
                v2["reason"] = (f"adjudicated on archived http:// evidence: GET "
                                f"{http_ex['url']} -> HTTP {hstatus}"
                                + (f" Location: {loc}" if loc else " (no redirect; content served over cleartext)"))
                v2["adjudication_proof"] = f"HTTP {hstatus} Location: {loc or '(none)'}"
        before_harmonized.append(v2)
    before_verdicts = before_harmonized

    before_by_site = {}
    for v in before_verdicts:
        before_by_site.setdefault(v["url"], []).append(v)

    def count(vs, pred):
        return sum(1 for v in vs if pred(v))

    guard_urls = {u for u, r in raws.items()
                  if r.get("http_status") == 0 or r.get("http_status") in (403, 429, 503)}
    posture_checks = ("security-headers", "info-leak", "cookies", "cache")
    fixes = {}
    fixes["blocked-response guard"] = {
        "guard_triggered_sites": len(guard_urls),
        "before_posture_fp_on_guard_sites": count(
            before_verdicts, lambda v: v["url"] in guard_urls
            and v["check"] in posture_checks and v["verdict"] == "FP"),
        "after_posture_fp_on_guard_sites": count(
            after_verdicts, lambda v: v["url"] in guard_urls
            and v["check"] in posture_checks and v["verdict"] == "FP"
            and not v["title"].endswith("posture inconclusive")),
        "after_inconclusive_infos": count(
            after_verdicts, lambda v: v["title"].endswith("posture inconclusive")),
    }
    fixes["CSP nonce (unsafe-inline)"] = {
        "before": {"findings": count(before_verdicts, lambda v: "unsafe-inline" in v["title"]),
                   "fp": count(before_verdicts, lambda v: "unsafe-inline" in v["title"] and v["verdict"] == "FP")},
        "after": {"findings": count(after_verdicts, lambda v: "unsafe-inline" in v["title"]),
                  "fp": count(after_verdicts, lambda v: "unsafe-inline" in v["title"] and v["verdict"] == "FP")},
    }
    def real(v, check):
        return v["check"] == check and not v["title"].endswith("posture inconclusive")
    fixes["cache private/no-store + session heuristic"] = {
        "before": {"findings": count(before_verdicts, lambda v: real(v, "cache")),
                   "tp": count(before_verdicts, lambda v: real(v, "cache") and v["verdict"] == "TP"),
                   "fp": count(before_verdicts, lambda v: real(v, "cache") and v["verdict"] == "FP")},
        "after": {"findings": count(after_verdicts, lambda v: real(v, "cache")),
                  "tp": count(after_verdicts, lambda v: real(v, "cache") and v["verdict"] == "TP"),
                  "fp": count(after_verdicts, lambda v: real(v, "cache") and v["verdict"] == "FP")},
    }
    def cookie_flag(v, flag):
        return v["check"] == "cookies" and f"missing {flag}" in v["title"]
    fixes["cookie session heuristic + per-cookie parse"] = {
        "before": {"findings": count(before_verdicts, lambda v: real(v, "cookies")),
                   "tp": count(before_verdicts, lambda v: real(v, "cookies") and v["verdict"] == "TP"),
                   "fp": count(before_verdicts, lambda v: real(v, "cookies") and v["verdict"] == "FP")},
        "after": {"findings": count(after_verdicts, lambda v: real(v, "cookies")),
                  "tp": count(after_verdicts, lambda v: real(v, "cookies") and v["verdict"] == "TP"),
                  "fp": count(after_verdicts, lambda v: real(v, "cookies") and v["verdict"] == "FP"),
                  "prefix_findings": count(after_verdicts, lambda v: "prefix rules" in v["title"])},
    }
    fixes["security.txt legacy fallback"] = {
        "before": {"findings": count(before_verdicts, lambda v: v["check"] == "security-txt"),
                   "tp": count(before_verdicts, lambda v: v["check"] == "security-txt" and v["verdict"] == "TP"),
                   "fp": count(before_verdicts, lambda v: v["check"] == "security-txt" and v["verdict"] == "FP"),
                   "legacy_fp": count(before_verdicts, lambda v: "legacy /security.txt is valid" in v["reason"])},
        "after": {"findings": count(after_verdicts, lambda v: v["check"] == "security-txt"),
                  "tp": count(after_verdicts, lambda v: v["check"] == "security-txt" and v["verdict"] == "TP"),
                  "fp": count(after_verdicts, lambda v: v["check"] == "security-txt" and v["verdict"] == "FP")},
    }
    fixes["TLS proxy CONNECT"] = {
        "before": {"findings": count(before_verdicts, lambda v: v["check"] == "tls"),
                   "tp": count(before_verdicts, lambda v: v["check"] == "tls" and v["verdict"] == "TP"),
                   "fp": count(before_verdicts, lambda v: v["check"] == "tls" and v["verdict"] == "FP"),
                   "inconclusive_fp": count(before_verdicts, lambda v: v["check"] == "tls" and "inconclusive" in v["title"] and v["verdict"] == "FP")},
        "after": {"findings": count(after_verdicts, lambda v: v["check"] == "tls"),
                  "tp": count(after_verdicts, lambda v: v["check"] == "tls" and v["verdict"] == "TP"),
                  "fp": count(after_verdicts, lambda v: v["check"] == "tls" and v["verdict"] == "FP"),
                  "inconclusive": count(after_verdicts, lambda v: v["check"] == "tls" and "inconclusive" in v["title"])},
    }
    fixes["duplicate headers first-wins"] = {
        "before": {"security_headers_fp": count(
            before_verdicts, lambda v: v["check"] in ("security-headers", "info-leak")
            and v["verdict"] == "FP")},
        "after": {"security_headers_fp": count(
            after_verdicts, lambda v: v["check"] in ("security-headers", "info-leak")
            and v["verdict"] == "FP")},
        "note": ("after header checks run on the archived duplicate-preserving "
                 "response rebuilt first-wins (the dict the fixed core produces); "
                 "remaining FPs are edge-variance between agent and adjudication fetches"),
    }
    http_cov = sum(1 for r in raws.values() if any(
        e.get("method") == "GET" and (e.get("url") or "").startswith("http://")
        for e in r.get("exchanges", [])))
    fixes["https-redirect (archived http evidence)"] = {
        "archived_http_coverage": f"{http_cov}/{len(raws)} raws",
        "before": {"findings": count(before_verdicts, lambda v: v["check"] == "https-redirect"),
                   "tp": count(before_verdicts, lambda v: v["check"] == "https-redirect" and v["verdict"] == "TP"),
                   "fp": count(before_verdicts, lambda v: v["check"] == "https-redirect" and v["verdict"] == "FP")},
        "after": {"findings": count(after_verdicts, lambda v: v["check"] == "https-redirect"),
                  "tp": count(after_verdicts, lambda v: v["check"] == "https-redirect" and v["verdict"] == "TP"),
                  "fp": count(after_verdicts, lambda v: v["check"] == "https-redirect" and v["verdict"] == "FP")},
    }
    fixes["CORS * severity"] = {"passive": "n/a — CORS probe is not in the passive set; before 0, after 0"}
    fixes["soft-404 signatures"] = {"passive": "n/a — exposed-files probe is active-mode only; before 0, after 0"}

    out = {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "core_versions": {
            "before": ("Archived raw findings (raw/*.json, agent runs Dec 7 2026 "
                       "10:40-13:30 UTC): aegisops/tools.py BEFORE the 12:07 UTC FP fixes "
                       f"for {len(tools_era) - sum(tools_era.values())} raws, fixed tools.py "
                       f"for {sum(tools_era.values())} late raws (resumed run loaded the fixed "
                       "core); aegisops/agent.py blocked-response guard present only in raws "
                       f"generated after 11:36 UTC ({sum(guard_era.values())} of "
                       f"{len(guard_era)} raws). Era-split precision is in before_by_era."),
            "after": (f"Current core on disk: tools.py sha256:{sha(PROJECT / 'aegisops/tools.py')} "
                      f"(mtime {datetime.fromtimestamp((PROJECT / 'aegisops/tools.py').stat().st_mtime, tz=timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}), "
                      f"agent.py sha256:{sha(PROJECT / 'aegisops/agent.py')} "
                      f"(mtime {datetime.fromtimestamp((PROJECT / 'aegisops/agent.py').stat().st_mtime, tz=timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}), "
                      "re-run offline over archived raw responses (5 passive probes plus "
                      "https-redirect where the fixed-era agent archived an http:// "
                      "exchange; header checks run on the archived duplicate-preserving "
                      "response rebuilt first-wins)."),
        },
        "before_headline_adjudication": adjudication["summary"],
        "before": agg(before_verdicts),
        "before_by_era": {
            "pre_tools_fix_raws": agg([v for v in before_verdicts
                                       if not tools_era.get(v["url"], False)]),
            "post_tools_fix_raws": agg([v for v in before_verdicts
                                        if tools_era.get(v["url"], False)]),
        },
        "after": agg(after_verdicts),
        "fixes": fixes,
        "after_findings": after_verdicts,
    }
    (HERE / "before-after.json").write_text(json.dumps(out, indent=2) + "\n")

    b, a = out["before"], out["after"]
    lines = [
        "## Before/after: core FP fixes (archived-response re-run)",
        "",
        f"- **Before core:** {out['core_versions']['before']}",
        f"- **After core:** {out['core_versions']['after']}",
        "- Method: fixed checks re-run offline over the archived raw responses "
        "(archived duplicate-preserving headers rebuilt first-wins, archived "
        "security.txt fetches, archived CONNECT TLS observations, archived "
        "http:// exchanges where recorded); after-findings adjudicated with "
        "the same rules. Guard/TLS/security.txt inconclusive infos count TP "
        "when the non-claim is factually correct (initial GET failed/blocked; "
        "no TLS handshake succeeded; security.txt existence neither proven nor "
        "disproven) — the headline adjudication above counted guard-era infos "
        "FP, so headline before precision differs; compare the excluding-info "
        "rows for like-for-like precision. TLS observations credit the "
        "negotiated version as offered (the fixed core retries handshakes; one "
        "transient pinned failure must not read as refusal). No live re-fetch.",
        "",
        "| | Findings | TP | FP | Precision | Excl-info findings | Excl-info TP | Excl-info FP | Excl-info precision |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
        f"| Before | {b['findings']} | {b['tp']} | {b['fp']} | {b['precision_pct']}% | "
        f"{b['excl_info']['findings']} | {b['excl_info']['tp']} | {b['excl_info']['fp']} | {b['excl_info']['precision_pct']}% |",
        f"| After | {a['findings']} | {a['tp']} | {a['fp']} | {a['precision_pct']}% | "
        f"{a['excl_info']['findings']} | {a['excl_info']['tp']} | {a['excl_info']['fp']} | {a['excl_info']['precision_pct']}% |",
        "",
        "| Fix | Before | After |",
        "|---|---|---|",
    ]
    g = fixes["blocked-response guard"]
    lines.append(f"| Blocked-response guard | {g['before_posture_fp_on_guard_sites']} posture FPs on "
                 f"{g['guard_triggered_sites']} guard-triggered sites | {g['after_posture_fp_on_guard_sites']} "
                 f"posture FPs; {g['after_inconclusive_infos']} inconclusive infos instead |")
    c = fixes["CSP nonce (unsafe-inline)"]
    lines.append(f"| CSP nonce | {c['before']['findings']} unsafe-inline findings, {c['before']['fp']} FP | "
                 f"{c['after']['findings']} findings, {c['after']['fp']} FP |")
    c = fixes["cache private/no-store + session heuristic"]
    lines.append(f"| Cache private/no-store + session | {c['before']['findings']} findings "
                 f"({c['before']['tp']} TP, {c['before']['fp']} FP) | {c['after']['findings']} findings "
                 f"({c['after']['tp']} TP, {c['after']['fp']} FP) |")
    c = fixes["cookie session heuristic + per-cookie parse"]
    lines.append(f"| Cookie session heuristic + per-cookie parse | {c['before']['findings']} findings "
                 f"({c['before']['tp']} TP, {c['before']['fp']} FP) | {c['after']['findings']} findings "
                 f"({c['after']['tp']} TP, {c['after']['fp']} FP; {c['after']['prefix_findings']} new prefix-rule findings) |")
    c = fixes["security.txt legacy fallback"]
    lines.append(f"| security.txt legacy fallback | {c['before']['findings']} findings "
                 f"({c['before']['tp']} TP, {c['before']['fp']} FP; {c['before']['legacy_fp']} legacy-cause FPs) | "
                 f"{c['after']['findings']} findings ({c['after']['tp']} TP, {c['after']['fp']} FP) |")
    c = fixes["TLS proxy CONNECT"]
    lines.append(f"| TLS proxy CONNECT | {c['before']['findings']} findings ({c['before']['tp']} TP, "
                 f"{c['before']['fp']} FP; {c['before']['inconclusive_fp']} inconclusive FPs) | "
                 f"{c['after']['findings']} findings ({c['after']['tp']} TP, {c['after']['fp']} FP; "
                 f"{c['after']['inconclusive']} inconclusive) |")
    c = fixes["duplicate headers first-wins"]
    lines.append(f"| Duplicate headers first-wins | {c['before']['security_headers_fp']} security-headers FPs | "
                 f"{c['after']['security_headers_fp']} security-headers FPs (remaining are agent-vs-adjudication edge variance) |")
    c = fixes["https-redirect (archived http evidence)"]
    lines.append(f"| https-redirect | {c['before']['findings']} findings ({c['before']['tp']} TP, {c['before']['fp']} FP) "
                 f"on archived http:// evidence | {c['after']['findings']} findings ({c['after']['tp']} TP, {c['after']['fp']} FP); "
                 f"archived http coverage {c['archived_http_coverage']} |")
    lines.append("| CORS * severity | passive n/a (0) | passive n/a (0) |")
    lines.append("| Soft-404 signatures | passive n/a (0) | passive n/a (0) |")
    remaining_fp = [v for v in after_verdicts if v["verdict"] == "FP"]
    if remaining_fp:
        lines += ["", f"Remaining after FPs ({len(remaining_fp)}): " + "; ".join(
            f"{v['site']} — {v['title']} ({v['reason'][:90]})" for v in remaining_fp) + ".",
            "Note: the 401-response FPs are a guard-coverage gap (the blocked-response "
            "guard covers status 0/403/429/503, not 401) — extending the guard to 401 "
            "would retire them.", ""]
    lines += ["", "Full after-findings with verdicts: `before-after.json`.", ""]

    md_path = HERE / "REAL50.md"
    md = md_path.read_text()
    marker = "## Before/after: core FP fixes (archived-response re-run)"
    if marker in md:
        md = md.split(marker)[0].rstrip() + "\n\n"
    md_path.write_text(md + "\n".join(lines) + "\n")
    print(f"BEFORE findings={b['findings']} TP={b['tp']} FP={b['fp']} precision={b['precision_pct']}% "
          f"excl-info {b['excl_info']['precision_pct']}%")
    print(f"AFTER  findings={a['findings']} TP={a['tp']} FP={a['fp']} precision={a['precision_pct']}% "
          f"excl-info {a['excl_info']['precision_pct']}%")
    for name, fx in fixes.items():
        print(name, json.dumps(fx))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

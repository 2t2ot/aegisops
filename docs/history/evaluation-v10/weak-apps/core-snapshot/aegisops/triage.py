"""Agentic triage Q&A (v10): ask questions over findings, evidence-bound.

Same contract as the LLM layer: answers come from finding+evidence
fields only; optional LLM phrasing passes the anti-hallucination
validator (any CVE/GHSA/URL not in the findings input rejects the
answer and the deterministic template is used). Offline fallback:
template answers — "why is this Critical?", "fastest fix?", "write
the dev ticket" all work with zero keys.
"""
import json
import re

from .llm import validate_llm_output, stack_specific_fix, detect_stack
from .jira import jira_payload

SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _find(findings, query):
    q = (query or "").lower()
    best, best_score = None, 0
    for f in findings:
        score = 0
        for token in re.findall(r"[a-z0-9\-/\.]{3,}", q):
            if token in f.get("title", "").lower() or token in f.get("check", ""):
                score += 1
        if score > best_score:
            best, best_score = f, score
    return best


def _why_answer(f):
    bundle = f.get("evidenceBundle") or {}
    reproduce = (bundle.get("reproduce") or [""])[0]
    return (f"**{f.get('title', '')}** is {f.get('severity', '').upper()} because: "
            f"{f.get('why', '')} Evidence: {f.get('evidence', '')} "
            f"({f.get('owasp', '')}, {f.get('cwe', '')}). "
            f"Reproduce: {reproduce}")


def _fastest_fix_answer(findings):
    ranked = sorted(findings, key=lambda f: -f.get("priority", 0))
    top = ranked[:3]
    lines = ["Fastest high-impact fixes (priority order):"]
    for i, f in enumerate(top, 1):
        fix = stack_specific_fix(f, detect_stack(f))
        lines.append(f"{i}. [{f.get('severity', '').upper()}] {f.get('title', '')} — {fix}")
    return "\n".join(lines)


def write_ticket(finding, system="github"):
    """Dev-ready ticket text (GitHub markdown or Jira payload)."""
    if system == "jira":
        return json.dumps(jira_payload(finding), indent=2)
    bundle = finding.get("evidenceBundle") or {}
    reproduce = "\n".join(bundle.get("reproduce") or [])
    return (f"## {finding.get('title', '')}\n\n"
            f"**Severity:** {finding.get('severity', '')} · **Check:** {finding.get('check', '')} · "
            f"**Target:** {finding.get('target', '')}\n"
            f"**OWASP/CWE:** {finding.get('owasp', '')} · {finding.get('cwe', '')}\n\n"
            f"### Evidence\n{finding.get('evidence', '')}\n\n"
            f"### Why it matters\n{finding.get('why', '')}\n\n"
            f"### Fix\n{stack_specific_fix(finding, detect_stack(finding))}\n\n"
            f"### Reproduce\n```\n{reproduce}\n```\n\n"
            f"### Retest\nRe-run AegisOps against the target; this finding must resolve "
            f"and survive sibling-mutation retest.\n")


def answer_question(question, findings, llm_client=None):
    """Answer a triage question over findings. Returns {answer, source, ...}."""
    q = (question or "").lower()
    if "ticket" in q or "issue" in q:
        f = _find(findings, question) or (findings[0] if findings else None)
        if not f:
            return {"answer": "No findings to write a ticket for.", "source": "fallback"}
        system = "jira" if "jira" in q else "github"
        return {"answer": write_ticket(f, system=system), "source": "fallback",
                "finding": f.get("title", "")}
    if "fastest" in q or "fix first" in q or "priority" in q:
        answer = _fastest_fix_answer(findings)
        f = sorted(findings, key=lambda x: -x.get("priority", 0))[0] if findings else None
    elif "why" in q or "critical" in q or "severity" in q:
        f = _find(findings, question)
        if f is None and findings:
            f = max(findings, key=lambda x: SEV_RANK.get(x.get("severity", ""), 0))
        answer = _why_answer(f) if f else "No findings in this run."
    else:
        counts = {}
        for x in findings:
            counts[x.get("severity", "")] = counts.get(x.get("severity", ""), 0) + 1
        answer = (f"This run has {len(findings)} findings "
                  f"({', '.join(f'{k}: {v}' for k, v in sorted(counts.items()))}). "
                  "Ask 'why is X critical?', 'fastest fix?', or 'write the dev ticket for X'.")
        f = findings[0] if findings else None
    if llm_client is not None and f is not None:
        try:
            text = llm_client({"question": question,
                               "findings": [{k: x.get(k) for k in
                                             ("check", "severity", "title", "target",
                                              "evidence", "why", "fix")} for x in findings]})
            ok, reasons = validate_llm_output(text, f)
            if ok and (text or "").strip():
                return {"answer": text, "source": "llm", "rejected": False}
            return {"answer": answer, "source": "fallback", "rejected": True,
                    "reasons": reasons}
        except Exception as e:
            return {"answer": answer, "source": "fallback", "rejected": True,
                    "reasons": [f"LLM client error: {type(e).__name__}"]}
    return {"answer": answer, "source": "fallback", "rejected": False}

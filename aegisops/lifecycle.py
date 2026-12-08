"""Finding confidence + lifecycle (v14, Phase 3 core).

Confidence is DETERMINISTIC and evidence-derived — never LLM-derived.
Rubric (points; see compute_confidence):

  +3  differential confirmation present (a control/baseline leg that
      behaves differently from the exploit leg, e.g. finding carries
      ``differential``/``control`` evidence or >=2 bundle exchanges
      with contrasting status for the same target)
  +2  reproducibility: confirmed in >=2 runs/probes (seen_count >= 2
      in the lifecycle store, or finding['reproduced'] is truthy)
  +2  >=2 independent signals (distinct evidence sources: runtime
      bundle exchanges on distinct URLs, config twin evidence,
      explicit finding['signals'])
  +1  exactly 1 independent signal
  +1  complete evidence bundle (>=1 exchange + reproduce command)
  -3  known false-positive pattern match (also caps at Low)

  High >= 5, Medium >= 3, Low otherwise.

verification_state lifecycle:
  Unconfirmed -> Confirmed (differential + reproduced, or manual)
  Unconfirmed -> Inconclusive (FP-pattern / blocked-response evidence)
  any open state -> Resolved (absent from a later complete run, or
  manual) -> Reopened (reappears after Resolved: a regression)
  any open state -> AcceptedRisk (manual; stays while still seen)

Fingerprints are stable across runs: sha256 over detector id +
normalized target + normalized evidence anchor, with volatile parts
(timestamps, session/token query params, UUIDs, long hex, ordering)
stripped, so the same finding dedupes across runs while a different
detector or target yields a different fingerprint.
"""
import hashlib
import json
import os
import re
import threading
import time
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

CONFIRMED = "Confirmed"
UNCONFIRMED = "Unconfirmed"
INCONCLUSIVE = "Inconclusive"
ACCEPTED_RISK = "AcceptedRisk"
RESOLVED = "Resolved"
REOPENED = "Reopened"
VERIFICATION_STATES = (CONFIRMED, UNCONFIRMED, INCONCLUSIVE,
                       ACCEPTED_RISK, RESOLVED, REOPENED)
OPEN_STATES = (CONFIRMED, UNCONFIRMED, INCONCLUSIVE, REOPENED)

# Evidence/title shapes that describe the measurement, not the target:
# bot-block pages, unreachable targets, errored probes.
FP_PATTERNS = [
    re.compile(r"posture inconclusive", re.I),
    re.compile(r"bot-block|challenge response", re.I),
    re.compile(r"target unreachable", re.I),
    re.compile(r"probe raised an exception|probe '.*' errored", re.I),
    re.compile(r"header posture not measured", re.I),
]

_VOLATILE_QUERY = {"session", "sessionid", "sid", "token", "access_token",
                   "ts", "timestamp", "nonce", "rand", "cachebust", "_",
                   "csrf", "csrf_token", "auth", "key", "api_key", "sig",
                   "signature", "expires"}
_UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                   r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_LONG_HEX = re.compile(r"\b[0-9a-fA-F]{16,}\b")
_ISO_TS = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?(\.\d+)?"
                     r"(Z|[+-]\d{2}:?\d{2})?\b")
_EPOCH = re.compile(r"\b1[0-9]{9}(\.\d+)?\b")
_WS = re.compile(r"\s+")


def normalize_target(target):
    """Canonical target for fingerprinting (volatile parts stripped)."""
    raw = str(target or "").strip()
    parsed = urlparse(raw)
    if not parsed.scheme or not parsed.hostname:
        return _WS.sub(" ", raw.lower()).rstrip("/")
    scheme = parsed.scheme.lower()
    host = parsed.hostname.lower()
    port = parsed.port
    if (scheme, port) in (("http", 80), ("https", 443)):
        port = None
    netloc = host + (f":{port}" if port else "")
    path = parsed.path.rstrip("/") or "/"
    query = urlencode(sorted(
        (k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        if k.lower() not in _VOLATILE_QUERY))
    return urlunparse((scheme, netloc, path, "", query, ""))


def normalize_anchor(text):
    """Evidence anchor with volatile noise stripped, order-stable."""
    out = str(text or "")
    out = _UUID.sub("<uuid>", out)
    out = _ISO_TS.sub("<ts>", out)
    out = _EPOCH.sub("<epoch>", out)
    out = _LONG_HEX.sub("<hex>", out)
    out = _WS.sub(" ", out).strip().lower()
    return out[:240]


def finding_fingerprint(finding):
    """Stable fingerprint: detector + normalized target + anchor."""
    detector = str(finding.get("check", "")).strip().lower()
    target = normalize_target(finding.get("target", ""))
    anchor = normalize_anchor(
        f"{finding.get('title', '')} {finding.get('evidence', '')}")
    raw = f"{detector}|{target}|{anchor}"
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def _bundle_exchanges(finding):
    bundle = finding.get("evidenceBundle") or {}
    return bundle.get("exchanges") or []


def _independent_signals(finding):
    signals = set()
    for sig in finding.get("signals") or []:
        signals.add(f"explicit:{sig}")
    urls = {normalize_target(r.get("url", "")) for r in _bundle_exchanges(finding)
            if r.get("url")}
    for url in urls:
        signals.add(f"exchange:{url}")
    if finding.get("config_evidence"):
        signals.add("config-twin")
    if finding.get("source") == "runtime+config":
        signals.add("config-twin")
    return signals


def _has_differential(finding):
    if finding.get("differential") or finding.get("control"):
        return True
    evidence = str(finding.get("evidence", "")).lower()
    if "control" in evidence and ("blocked" in evidence or "refused" in evidence
                                  or "baseline" in evidence):
        return True
    # Two exchanges on the same target with contrasting status classes
    # (e.g. exploit leg 200 vs control leg 403) count as differential.
    by_target = {}
    for rec in _bundle_exchanges(finding):
        by_target.setdefault(normalize_target(rec.get("url", "")), set()).add(
            int(rec.get("status") or 0) // 100)
    return any(len(classes) >= 2 and 2 in classes for classes in by_target.values())


def _fp_pattern_match(finding):
    haystack = f"{finding.get('title', '')} {finding.get('evidence', '')}"
    return any(p.search(haystack) for p in FP_PATTERNS)


def _bundle_complete(finding):
    bundle = finding.get("evidenceBundle") or {}
    return bool(bundle.get("exchanges")) and bool(
        bundle.get("reproduce") or bundle.get("curl"))


def compute_confidence(finding, seen_count=1):
    """Deterministic confidence. Returns (level, score, reasons)."""
    reasons = []
    score = 0
    differential = _has_differential(finding)
    reproduced = bool(finding.get("reproduced")) or seen_count >= 2
    signals = _independent_signals(finding)
    if differential:
        score += 3
        reasons.append("differential confirmation (+3)")
    if reproduced:
        score += 2
        reasons.append("reproduced in >=2 runs/probes (+2)")
    if len(signals) >= 2:
        score += 2
        reasons.append(f"{len(signals)} independent signals (+2)")
    elif len(signals) == 1:
        score += 1
        reasons.append("1 independent signal (+1)")
    if _bundle_complete(finding):
        score += 1
        reasons.append("complete evidence bundle (+1)")
    fp = _fp_pattern_match(finding)
    if fp:
        score -= 3
        reasons.append("known false-positive pattern (-3, capped Low)")
    if fp:
        level = "Low"
    elif score >= 5:
        level = "High"
    elif score >= 3:
        level = "Medium"
    else:
        level = "Low"
    return level, score, reasons


def initial_state(finding, seen_count=1):
    """verification_state for a newly-seen finding."""
    if _fp_pattern_match(finding):
        return INCONCLUSIVE
    if _has_differential(finding) and (bool(finding.get("reproduced"))
                                        or seen_count >= 2):
        return CONFIRMED
    return UNCONFIRMED


def annotate_finding(finding, seen_count=1):
    """Attach fingerprint/confidence/state to a finding dict (in place)."""
    level, score, reasons = compute_confidence(finding, seen_count)
    finding["fingerprint"] = finding_fingerprint(finding)
    finding["confidence"] = level
    finding["confidence_score"] = score
    finding["confidence_reasons"] = reasons
    finding.setdefault("verification_state", initial_state(finding, seen_count))
    return finding


def annotate_findings(findings, seen_counts=None):
    seen_counts = seen_counts or {}
    for f in findings:
        fp = finding_fingerprint(f)
        annotate_finding(f, seen_counts.get(fp, 1))
    return findings


class FindingLifecycleStore:
    """File-backed per-scope finding lifecycle (JSON, atomic replace).

    One store file per tenant/scope. reconcile_run() folds a run's
    findings into the store: new fingerprints open, known ones update
    last_seen/seen_count, Resolved ones that reappear become Reopened
    (regression), and — for complete runs — open findings absent from
    the run become Resolved.
    """

    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()
        self._data = self._load()

    def _load(self):
        if self.path and os.path.isfile(self.path):
            try:
                return json.load(open(self.path))
            except Exception:
                pass
        return {"findings": {}}

    def _save(self):
        if not self.path:
            return
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(self._data, fh, indent=2)
        os.replace(tmp, self.path)

    def get(self, fingerprint):
        return self._data["findings"].get(fingerprint)

    def all(self):
        return dict(self._data["findings"])

    def _transition(self, record, new_state, run_id, now, reason):
        old = record["verification_state"]
        if old == new_state:
            return
        record["verification_state"] = new_state
        record["history"].append({"time": now, "from": old, "to": new_state,
                                  "run_id": run_id, "reason": reason})

    def reconcile_run(self, findings, run_id="", now=None,
                      mark_missing_resolved=True):
        """Fold one run's findings into the store; annotate in place.

        Returns {"new": [...fps], "reopened": [...], "resolved": [...],
        "still_open": [...]}.
        """
        now = time.time() if now is None else now
        summary = {"new": [], "reopened": [], "resolved": [], "still_open": []}
        seen_now = set()
        with self._lock:
            for f in findings:
                fp = finding_fingerprint(f)
                seen_now.add(fp)
                record = self._data["findings"].get(fp)
                if record is None:
                    annotate_finding(f, seen_count=1)
                    record = {
                        "fingerprint": fp, "check": f.get("check", ""),
                        "title": f.get("title", ""),
                        "target": normalize_target(f.get("target", "")),
                        "severity": f.get("severity", ""),
                        "first_seen": now, "last_seen": now, "seen_count": 1,
                        "verification_state": f["verification_state"],
                        "confidence": f["confidence"],
                        "history": [{"time": now, "from": None,
                                     "to": f["verification_state"],
                                     "run_id": run_id, "reason": "first seen"}],
                    }
                    self._data["findings"][fp] = record
                    summary["new"].append(fp)
                else:
                    record["seen_count"] += 1
                    record["last_seen"] = now
                    record["severity"] = f.get("severity", record["severity"])
                    annotate_finding(f, seen_count=record["seen_count"])
                    record["confidence"] = f["confidence"]
                    if record["verification_state"] == RESOLVED:
                        self._transition(record, REOPENED, run_id, now,
                                         "reappeared after Resolved (regression)")
                        summary["reopened"].append(fp)
                    elif record["verification_state"] == ACCEPTED_RISK:
                        pass  # accepted risk stays accepted while still seen
                    elif (record["verification_state"] in (UNCONFIRMED, INCONCLUSIVE)
                          and f["verification_state"] == CONFIRMED):
                        self._transition(record, CONFIRMED, run_id, now,
                                         "differential + reproduced")
                    elif (record["verification_state"] == UNCONFIRMED
                          and f["verification_state"] == INCONCLUSIVE):
                        self._transition(record, INCONCLUSIVE, run_id, now,
                                         "false-positive pattern evidence")
                    summary["still_open"].append(fp)
                f["fingerprint"] = fp
                f["verification_state"] = record["verification_state"]
                f["first_seen"] = record["first_seen"]
                f["last_seen"] = record["last_seen"]
                f["seen_count"] = record["seen_count"]
            if mark_missing_resolved:
                for fp, record in self._data["findings"].items():
                    if fp not in seen_now and record["verification_state"] in OPEN_STATES:
                        self._transition(record, RESOLVED, run_id, now,
                                         "absent from complete run")
                        summary["resolved"].append(fp)
            self._save()
        return summary

    def set_state(self, fingerprint, new_state, reason="manual", now=None):
        """Manual transition (confirm / accept risk / resolve)."""
        if new_state not in VERIFICATION_STATES:
            raise ValueError(f"unknown verification_state: {new_state!r}")
        now = time.time() if now is None else now
        with self._lock:
            record = self._data["findings"].get(fingerprint)
            if record is None:
                return None
            self._transition(record, new_state, "", now, reason)
            self._save()
            return record

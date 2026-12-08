"""AegisOps SaaS server (stdlib): tenant-scoped posture monitoring.

v10 turns the dashboard into a multi-tenant service core:
- Workspaces per tenant: findings, run history, and schedules are
  isolated by tenant; cross-tenant reads return 404.
- API keys: generated once, stored only as sha256 hashes, compared in
  constant time. Auth via the X-Api-Key header.
- Posture history per tenant (score trend = the time-machine data).
- Scheduled runs: per-tenant schedules executed by a scheduler thread
  (demo-scale; the hosted roadmap moves this to a queue + workers).

Storage is JSON files under AEGISOPS_DATA_DIR (default ./aegisops-data)
so the demo runs anywhere with zero dependencies. SAAS-ROADMAP.md maps
this core onto the hosted architecture (Postgres + queue + workers).
"""
import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from .agent import AegisAgent

DATA_DIR = os.environ.get("AEGISOPS_DATA_DIR", os.path.join(os.getcwd(), "aegisops-data"))
_LOCK = threading.Lock()

# --- v14 reliability (Worker C): structured logging, scheduler error
# accounting, per-tenant concurrency, idempotency, cancellation. ------
logger = logging.getLogger("aegisops.server")
_SERVER_STARTED = time.time()
_SCHEDULER_STATE = {"errors": 0, "last_error": None, "last_error_time": None,
                    "last_run_time": None, "runs": 0}
_SCHEDULER_LOCK = threading.Lock()
MAX_CONCURRENT_PER_TENANT = int(
    os.environ.get("AEGISOPS_MAX_CONCURRENT_PER_TENANT", "2"))


def _log(level, component, message, **fields):
    """Structured (JSON) log line: ts, level, component, error, ..."""
    record = {"ts": time.time(), "level": level, "component": component,
              "message": message}
    record.update(fields)
    getattr(logger, level, logger.info)(json.dumps(record, default=str))
    return record


def _record_scheduler_error(error, schedule_id=None, tenant_id=None):
    with _SCHEDULER_LOCK:
        _SCHEDULER_STATE["errors"] += 1
        _SCHEDULER_STATE["last_error"] = f"{type(error).__name__}: {error}"
        _SCHEDULER_STATE["last_error_time"] = time.time()
    _log("error", "scheduler", "scheduled run failed",
         error=f"{type(error).__name__}: {error}",
         schedule_id=schedule_id, tenant_id=tenant_id)


def scheduler_health():
    with _SCHEDULER_LOCK:
        return dict(_SCHEDULER_STATE)


class TenantRunLimiter:
    """Per-tenant concurrent-run cap. Excess runs are refused with
    HTTP 429 (documented choice: fail fast with a clear message
    rather than queue silently; callers may retry)."""

    def __init__(self, max_per_tenant=2):
        self.max_per_tenant = max(1, int(max_per_tenant))
        self._active = {}
        self._lock = threading.Lock()

    def acquire(self, tenant_id):
        with self._lock:
            if self._active.get(tenant_id, 0) >= self.max_per_tenant:
                return False
            self._active[tenant_id] = self._active.get(tenant_id, 0) + 1
            return True

    def release(self, tenant_id):
        with self._lock:
            self._active[tenant_id] = max(0, self._active.get(tenant_id, 0) - 1)

    def active(self, tenant_id=None):
        with self._lock:
            if tenant_id is None:
                return sum(self._active.values())
            return self._active.get(tenant_id, 0)


RUN_LIMITER = TenantRunLimiter(MAX_CONCURRENT_PER_TENANT)

# Idempotency-Key -> completed /api/run response, per tenant. In-memory
# (process-lifetime) by design for the local server; the hosted
# roadmap moves this to Postgres with the rest of the store.
_IDEMPOTENCY: dict = {}
_IDEMPOTENCY_LOCK = threading.Lock()

# run_id -> {"tenant_id", "cancel": threading.Event} for active runs.
_ACTIVE_RUNS: dict = {}
_ACTIVE_LOCK = threading.Lock()


def _register_active_run(run_id, tenant_id):
    event = threading.Event()
    with _ACTIVE_LOCK:
        _ACTIVE_RUNS[run_id] = {"tenant_id": tenant_id, "cancel": event}
    return event


def _unregister_active_run(run_id):
    with _ACTIVE_LOCK:
        _ACTIVE_RUNS.pop(run_id, None)


def cancel_run(run_id, tenant_id=None):
    """Request cancellation of an active run. Returns True if found."""
    with _ACTIVE_LOCK:
        entry = _ACTIVE_RUNS.get(run_id)
        if entry is None:
            return False
        if tenant_id is not None and entry["tenant_id"] != tenant_id:
            return False
        entry["cancel"].set()
        return True


def health_status():
    return {"status": "ok", "uptime_seconds": round(time.time() - _SERVER_STARTED, 3),
            "scheduler": scheduler_health(),
            "active_runs": RUN_LIMITER.active(),
            "max_concurrent_per_tenant": RUN_LIMITER.max_per_tenant}


def _hash_key(api_key):
    return hashlib.sha256(api_key.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Roles, API-key scopes, agency membership (v14, PR-2)
#
# Roles: owner/admin/analyst/developer/auditor. Scopes: read/scan/admin.
# Endpoint enforcement lives in the H handler; the store resolves every
# API key to an AuthContext carrying the caller's tenant, role, scopes,
# and agency.
#
# Backward-compatible defaults (documented choice): a legacy tenant
# record (single key_hash, no keys list, no agency_id) migrates to a
# primary key with role "owner" and scopes read+scan+admin *within its
# own tenant*, and agency_id=None. Own-tenant admin is NOT agency
# admin: with no agency membership the legacy key gets no agency
# rollup access, so migration closes the cross-tenant leak without
# breaking single-tenant workflows. Agency access requires explicit
# membership (assign_tenant_agency) plus an owner/admin role with the
# admin scope.
# ---------------------------------------------------------------------------
ROLES = ("owner", "admin", "analyst", "developer", "auditor")
SCOPES = ("read", "scan", "admin")
ROLE_DEFAULT_SCOPES = {
    "owner": ("read", "scan", "admin"),
    "admin": ("read", "scan", "admin"),
    "analyst": ("read", "scan"),
    "developer": ("read", "scan"),
    "auditor": ("read",),
}
AGENCY_ADMIN_ROLES = ("owner", "admin")


class AuthContext:
    """Resolved API-key identity: tenant + role + scopes + agency."""

    __slots__ = ("tenant_id", "role", "scopes", "agency_id", "key_id")

    def __init__(self, tenant_id, role, scopes, agency_id=None, key_id=None):
        self.tenant_id = tenant_id
        self.role = role
        self.scopes = frozenset(scopes or ())
        self.agency_id = agency_id
        self.key_id = key_id

    def has_scope(self, scope):
        return scope in self.scopes

    @property
    def is_agency_admin(self):
        return (self.agency_id is not None
                and self.role in AGENCY_ADMIN_ROLES
                and "admin" in self.scopes)

    def to_dict(self):
        return {"tenant_id": self.tenant_id, "role": self.role,
                "scopes": sorted(self.scopes), "agency_id": self.agency_id,
                "key_id": self.key_id}


def _validated_role_scopes(role, scopes):
    if role not in ROLES:
        raise ValueError(f"unknown role {role!r} (expected one of {ROLES})")
    if scopes is None:
        return ROLE_DEFAULT_SCOPES[role]
    scopes = tuple(scopes)
    bad = [s for s in scopes if s not in SCOPES]
    if bad:
        raise ValueError(f"unknown scope(s) {bad} (expected subset of {SCOPES})")
    return scopes


class TenantStore:
    """JSON-file tenant store: tenants, runs, schedules. Thread-safe."""

    def __init__(self, data_dir=None):
        self.data_dir = data_dir or DATA_DIR
        os.makedirs(os.path.join(self.data_dir, "runs"), exist_ok=True)
        self._path = os.path.join(self.data_dir, "tenants.json")
        self._data = self._migrate(self._load())

    def _load(self):
        if os.path.isfile(self._path):
            try:
                return json.load(open(self._path))
            except Exception:
                pass
        return {"tenants": {}, "schedules": {}}

    @staticmethod
    def _migrate(data):
        """Backward-compatible migration for pre-v14 JSON stores.

        Old records (single key_hash, no keys/agency_id) load fine:
        the legacy key becomes an own-tenant owner key (read+scan+
        admin within its tenant) and agency_id defaults to None —
        no agency access until explicitly assigned. The migrated
        shape is persisted on the next _save().
        """
        if not isinstance(data, dict):
            data = {}
        data.setdefault("tenants", {})
        data.setdefault("schedules", {})
        data.setdefault("agencies", {})
        for tenant_id, tenant in data["tenants"].items():
            if not isinstance(tenant, dict):
                continue
            tenant.setdefault("agency_id", None)
            keys = tenant.get("keys")
            if not keys:
                if tenant.get("key_hash"):
                    tenant["keys"] = [{
                        "key_id": "k_primary", "key_hash": tenant["key_hash"],
                        "role": "owner",
                        "scopes": list(ROLE_DEFAULT_SCOPES["owner"]),
                        "created": tenant.get("created", 0),
                        "label": "legacy primary key", "legacy": True}]
                else:
                    tenant["keys"] = []
            else:
                for key in keys:
                    role = key.get("role") if key.get("role") in ROLES else "owner"
                    key["role"] = role
                    if not key.get("scopes"):
                        key["scopes"] = list(ROLE_DEFAULT_SCOPES[role])
            data["schedules"].setdefault(tenant_id, [])
        return data

    def _save(self):
        tmp = self._path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(self._data, fh, indent=2)
        os.replace(tmp, self._path)

    def create_tenant(self, name, branding=None, agency_id=None,
                      role="owner", scopes=None):
        scopes = _validated_role_scopes(role, scopes)
        with _LOCK:
            if agency_id is not None and agency_id not in self._data["agencies"]:
                raise ValueError(f"unknown agency {agency_id!r}")
            tenant_id = "t_" + secrets.token_hex(6)
            api_key = "ak_" + secrets.token_hex(16)
            key_hash = _hash_key(api_key)
            self._data["tenants"][tenant_id] = {
                "name": name, "key_hash": key_hash,
                "created": time.time(), "agency_id": agency_id,
                "keys": [{"key_id": "k_primary", "key_hash": key_hash,
                          "role": role, "scopes": list(scopes),
                          "created": time.time(), "label": "primary key"}],
                "branding": branding or {"name": name, "logo_text": "🛡",
                                         "color": "#2f6fed"}}
            self._data["schedules"][tenant_id] = []
            self._save()
            return tenant_id, api_key

    def add_api_key(self, tenant_id, role="analyst", scopes=None, label=None):
        """Mint an additional scoped key for a tenant.

        Returns (key_id, api_key) — the plaintext key is shown once;
        only its hash is stored. None when the tenant does not exist.
        """
        scopes = _validated_role_scopes(role, scopes)
        with _LOCK:
            tenant = self._data["tenants"].get(tenant_id)
            if not tenant:
                return None
            key_id = "k_" + secrets.token_hex(4)
            api_key = "ak_" + secrets.token_hex(16)
            tenant.setdefault("keys", []).append({
                "key_id": key_id, "key_hash": _hash_key(api_key),
                "role": role, "scopes": list(scopes),
                "created": time.time(), "label": label or ""})
            self._save()
            return key_id, api_key

    def authenticate(self, api_key):
        """Resolve an API key to an AuthContext (or None).

        Every stored key hash is compared in constant time; the scan
        does not stop at the first match, so response timing does not
        reveal which tenant/key matched.
        """
        if not api_key:
            return None
        digest = _hash_key(api_key)
        found = None
        for tenant_id, tenant in self._data["tenants"].items():
            for key in tenant.get("keys") or []:
                if hmac.compare_digest(key.get("key_hash", ""), digest):
                    found = AuthContext(
                        tenant_id=tenant_id,
                        role=key.get("role", "owner"),
                        scopes=key.get("scopes") or (),
                        agency_id=tenant.get("agency_id"),
                        key_id=key.get("key_id"))
        return found

    def tenant_for_key(self, api_key):
        auth = self.authenticate(api_key)
        return auth.tenant_id if auth else None

    def create_agency(self, name):
        with _LOCK:
            agency_id = "ag_" + secrets.token_hex(6)
            self._data["agencies"][agency_id] = {
                "name": name, "created": time.time()}
            self._save()
            return agency_id

    def assign_tenant_agency(self, tenant_id, agency_id):
        """Set (or clear, with None) a tenant's agency membership."""
        with _LOCK:
            tenant = self._data["tenants"].get(tenant_id)
            if not tenant:
                return False
            if agency_id is not None and agency_id not in self._data["agencies"]:
                return False
            tenant["agency_id"] = agency_id
            self._save()
            return True

    def agency_members(self, agency_id):
        return [tid for tid, t in self._data["tenants"].items()
                if t.get("agency_id") == agency_id]

    def tenant_info(self, tenant_id):
        t = self._data["tenants"].get(tenant_id)
        if not t:
            return None
        return {"tenant_id": tenant_id, "name": t["name"], "created": t["created"],
                "agency_id": t.get("agency_id"),
                "branding": t.get("branding") or {"name": t["name"], "logo_text": "🛡",
                                                  "color": "#2f6fed"}}

    def update_branding(self, tenant_id, branding):
        with _LOCK:
            t = self._data["tenants"].get(tenant_id)
            if not t:
                return None
            merged = dict(t.get("branding") or {})
            merged.update({k: v for k, v in (branding or {}).items()
                           if k in ("name", "logo_text", "color")})
            t["branding"] = merged
            self._save()
            return merged

    def agency_rollup(self, auth=None):
        """Agency view, scoped to the caller's agency (v14, PR-2).

        Requires an agency-admin AuthContext (owner/admin role, admin
        scope, and agency membership). Only tenants whose agency_id
        equals the caller's agency are included; the agency is read
        from the caller's tenant record, not trusted from the caller.
        Raises PermissionError otherwise — there is no unscoped path.
        """
        if auth is None:
            raise PermissionError(
                "agency rollup requires an agency-admin identity")
        if isinstance(auth, dict):
            auth = AuthContext(auth.get("tenant_id"), auth.get("role", ""),
                               auth.get("scopes") or (),
                               auth.get("agency_id"), auth.get("key_id"))
        caller = self._data["tenants"].get(auth.tenant_id) or {}
        agency_id = caller.get("agency_id")
        if (agency_id is None or auth.role not in AGENCY_ADMIN_ROLES
                or "admin" not in auth.scopes):
            raise PermissionError(
                "agency rollup requires agency-admin (owner/admin role, "
                "admin scope, agency membership)")
        clients = []
        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        for tenant_id in self.agency_members(agency_id):
            runs = self.list_runs(tenant_id)
            info = self.tenant_info(tenant_id)
            worst = []
            latest_score = None
            if runs:
                latest = self.get_run(tenant_id, runs[-1]["run_id"])
                latest_score = runs[-1]["score"]
                if latest:
                    worst = [f["title"] for f in sorted(
                        latest["result"]["findings"],
                        key=lambda f: -sev_rank.get(f.get("severity", ""), 0))[:3]]
            clients.append({"tenant_id": tenant_id, "name": info["name"],
                            "branding": info["branding"], "runs": len(runs),
                            "latest_score": latest_score, "worst_findings": worst,
                            "alerts": len(self.list_alerts(tenant_id))})
        scores = [c["latest_score"] for c in clients if c["latest_score"] is not None]
        return {"agency_id": agency_id, "clients": clients,
                "agency_score": round(0.5 * min(scores) + 0.5 * (sum(scores) / len(scores))) if scores else None,
                "formula": "round(0.5 * worst client + 0.5 * mean client score)"}

    def save_run(self, tenant_id, result, targets, run_id=None):
        with _LOCK:
            run_id = run_id or ("run_" + secrets.token_hex(6))
            # v14 (Worker C): fold findings into the tenant's lifecycle
            # store (fingerprints, first/last seen, Resolved/Reopened)
            # before persisting, so stored runs carry lifecycle fields.
            try:
                from .lifecycle import FindingLifecycleStore
                lifecycle_path = os.path.join(
                    self.data_dir, "runs", tenant_id, "finding-lifecycle.json")
                summary_lifecycle = FindingLifecycleStore(
                    lifecycle_path).reconcile_run(
                        result["findings"], run_id=run_id,
                        mark_missing_resolved=not result.get("cancelled"))
                result["lifecycle"] = summary_lifecycle
            except Exception as e:  # lifecycle must never lose a run
                _log("error", "lifecycle", "lifecycle reconcile failed",
                     error=f"{type(e).__name__}: {e}", tenant_id=tenant_id,
                     run_id=run_id)
            run_dir = os.path.join(self.data_dir, "runs", tenant_id)
            os.makedirs(run_dir, exist_ok=True)
            counts = {}
            for f in result["findings"]:
                counts[f["severity"]] = counts.get(f["severity"], 0) + 1
            summary = {"run_id": run_id, "time": time.time(),
                       "targets": list(targets), "score": result["score"],
                       "finding_count": len(result["findings"]), "counts": counts}
            with open(os.path.join(run_dir, run_id + ".json"), "w") as fh:
                json.dump({"summary": summary, "result": result}, fh)
            index_path = os.path.join(run_dir, "index.json")
            index = []
            if os.path.isfile(index_path):
                try:
                    index = json.load(open(index_path))
                except Exception:
                    index = []
            index.append(summary)
            with open(index_path, "w") as fh:
                json.dump(index, fh, indent=2)
            return summary

    def list_runs(self, tenant_id):
        index_path = os.path.join(self.data_dir, "runs", tenant_id, "index.json")
        if os.path.isfile(index_path):
            try:
                return json.load(open(index_path))
            except Exception:
                return []
        return []

    def get_run(self, tenant_id, run_id):
        # Path-traversal guard: run_id/tenant_id are caller-controlled;
        # confine the resolved path to the tenant's run directory.
        run_dir = os.path.realpath(os.path.join(self.data_dir, "runs", tenant_id))
        path = os.path.realpath(os.path.join(run_dir, run_id + ".json"))
        if os.path.commonpath([path, run_dir]) != run_dir:
            return None
        if not os.path.isfile(path):
            return None
        try:
            return json.load(open(path))
        except Exception:
            return None

    def history(self, tenant_id):
        return [{"time": r["time"], "targets": r["targets"], "score": r["score"],
                 "finding_count": r["finding_count"]} for r in self.list_runs(tenant_id)]

    def add_schedule(self, tenant_id, url, interval_seconds, passive=True,
                     webhook_url=None, email=None):
        with _LOCK:
            schedule = {"schedule_id": "sch_" + secrets.token_hex(4), "url": url,
                        "interval_seconds": int(interval_seconds),
                        "passive": bool(passive), "last_run": 0,
                        "webhook_url": webhook_url, "email": email}
            self._data["schedules"].setdefault(tenant_id, []).append(schedule)
            self._save()
            return schedule

    def save_alert(self, tenant_id, alert):
        with _LOCK:
            run_dir = os.path.join(self.data_dir, "runs", tenant_id)
            os.makedirs(run_dir, exist_ok=True)
            path = os.path.join(run_dir, "alerts.json")
            alerts = []
            if os.path.isfile(path):
                try:
                    alerts = json.load(open(path))
                except Exception:
                    alerts = []
            alerts.append(alert)
            with open(path, "w") as fh:
                json.dump(alerts, fh, indent=2)
            return alert

    def list_alerts(self, tenant_id):
        path = os.path.join(self.data_dir, "runs", tenant_id, "alerts.json")
        if os.path.isfile(path):
            try:
                return json.load(open(path))
            except Exception:
                return []
        return []

    def list_schedules(self, tenant_id):
        return list(self._data["schedules"].get(tenant_id, []))

    def delete_schedule(self, tenant_id, schedule_id):
        with _LOCK:
            before = self._data["schedules"].get(tenant_id, [])
            after = [s for s in before if s["schedule_id"] != schedule_id]
            self._data["schedules"][tenant_id] = after
            self._save()
            return len(after) < len(before)

    def due_schedules(self, now=None):
        now = now or time.time()
        due = []
        for tenant_id, schedules in self._data["schedules"].items():
            for s in schedules:
                if now - s.get("last_run", 0) >= s["interval_seconds"]:
                    due.append((tenant_id, s))
        return due

    def mark_schedule_run(self, tenant_id, schedule_id, when=None):
        with _LOCK:
            for s in self._data["schedules"].get(tenant_id, []):
                if s["schedule_id"] == schedule_id:
                    s["last_run"] = when or time.time()
            self._save()


STORE = TenantStore()


def _tenant_authorization(store, tenant_id):
    """Stored AuthorizationContext for a tenant (or None). Stored
    contexts are written only after ownership verification succeeded
    (see _resolve_deep_context), so their ownership flag is trusted."""
    from .authz import AuthorizationContext
    tenant = store._data.get("tenants", {}).get(tenant_id) or {}
    return AuthorizationContext.from_dict(tenant.get("authorization"))


def _store_tenant_authorization(store, tenant_id, ctx):
    with _LOCK:
        tenant = store._data.get("tenants", {}).get(tenant_id)
        if tenant is not None:
            tenant["authorization"] = ctx.to_dict()
            store._save()


def _resolve_deep_context(store, tenant_id, target, caller_authorization=None,
                          stored_authorization=None, ownership_token=None):
    """Resolve a deep-mode AuthorizationContext for (tenant, target).

    Returns (ctx, "") or (None, refusal_reason). Ownership is satisfied
    only by a live token verification (which also stores the resulting
    context on the tenant) or by a stored context recorded after an
    earlier verification. A caller-supplied authorization dict may
    declare scope, but its ownership flag is never trusted on its own.
    """
    from .authz import AuthorizationContext, check_scope, context_from_ownership
    from .safety import verify_ownership
    if ownership_token:
        ok, method = verify_ownership(target, ownership_token)
        if not ok:
            return None, (f"ownership not verified for {target} (DNS TXT or "
                          f"/.well-known/aegisops-verification.txt token "
                          f"required); deep mode refused")
        ctx = context_from_ownership(target, method, tenant_id=tenant_id)
        _store_tenant_authorization(store, tenant_id, ctx)
        return ctx, ""
    stored = (AuthorizationContext.from_dict(stored_authorization)
              if isinstance(stored_authorization, dict)
              else stored_authorization) or _tenant_authorization(store, tenant_id)
    if isinstance(caller_authorization, dict):
        # Caller-declared scope; ownership must come from storage.
        ctx = AuthorizationContext.from_dict(caller_authorization)
        if ctx is not None:
            ctx.ownership_verified = bool(stored and stored.ownership_verified)
            ctx.ownership_method = stored.ownership_method if ctx.ownership_verified else ""
    else:
        # An AuthorizationContext object is built server-side (trusted);
        # a stored dict was written after verification (trusted).
        ctx = caller_authorization or stored
    if ctx is None:
        return None, ("deep mode requires a valid authorization context "
                      "(stored tenant authorization or verified ownership "
                      "token); none supplied")
    ok, reason = check_scope(ctx, target, "deep")
    if not ok:
        return None, f"authorization refused: {reason}"
    if not ctx.ownership_verified:
        return None, (f"ownership not verified for {target}; deep mode refused "
                      f"(verify ownership with an ownership token first)")
    return ctx, ""


_PASSIVE_CHECKS = {"security-headers", "cookies", "cache", "security-txt",
                   "tls", "https-redirect", "info-leak"}


def _original_run_was_deep(result):
    if result.get("scanMode") == "deep" or result.get("passive") is False:
        return True
    return any(f.get("check") not in _PASSIVE_CHECKS
               for f in result.get("findings", []))


def retest_run(store, tenant_id, run_id, target, mode=None,
               authorization_context=None, ownership_token=None):
    """Auto-retest: verify a stored run's findings against a post-fix target.

    Returns {verification, score_before, score_after, comment} and stores
    the verification comment artifact in the tenant workspace.

    v14 (PR-1): retesting a deep run is itself active probing and goes
    through the same authorization gate — it requires a still-valid
    (unexpired, unrevoked, in-scope) context with satisfied ownership.
    Without one the retest is refused ({"error": ..., "refused": True})
    rather than silently downgraded to a passive retest that would
    falsely report active findings as resolved. Retesting a passive
    run stays passive.
    """
    from .prloop import verification_comment
    from .safety import ScopeError
    run = store.get_run(tenant_id, run_id)
    if run is None:
        return None
    result = run["result"]
    requested = mode or ("deep" if _original_run_was_deep(result) else "safe")
    if requested not in ("safe", "deep"):
        return {"error": f"unknown scan mode {requested!r} (expected 'safe' or 'deep')",
                "run_id": run_id, "target": target, "refused": True}
    ctx = None
    if requested == "deep":
        ctx, refusal = _resolve_deep_context(
            store, tenant_id, target,
            caller_authorization=authorization_context,
            ownership_token=ownership_token)
        if ctx is None:
            return {"error": refusal, "run_id": run_id, "target": target,
                    "refused": True}
    try:
        agent = AegisAgent([target], log=lambda *_: None, seed=42,
                           mode=requested, authorization_context=ctx,
                           ownership_token=ownership_token)
        agent.findings = list(result["findings"])
        agent.targets = [target]
        verification = agent.verify_against([target])
        after = AegisAgent([target], log=lambda *_: None, seed=42,
                           mode=requested, authorization_context=ctx,
                           ownership_token=ownership_token).run()
    except ScopeError as e:
        return {"error": str(e), "run_id": run_id, "target": target,
                "refused": True}
    comment = verification_comment(result["score"], after["score"], verification)
    record = {"run_id": run_id, "target": target, "time": time.time(),
              "score_before": result["score"], "score_after": after["score"],
              "resolved": verification["resolved"],
              "still_open": verification["still_open"],
              "new": verification["new"], "comment": comment}
    run_dir = os.path.join(store.data_dir, "runs", tenant_id)
    os.makedirs(run_dir, exist_ok=True)
    path = os.path.join(run_dir, "verifications.json")
    records = []
    if os.path.isfile(path):
        try:
            records = json.load(open(path))
        except Exception:
            records = []
    records.append(record)
    with open(path, "w") as fh:
        json.dump(records, fh, indent=2)
    return record


def _tenant_history_results(store, tenant_id):
    results = []
    for summary in store.list_runs(tenant_id):
        run = store.get_run(tenant_id, summary["run_id"])
        if run:
            results.append(run["result"])
    return results


def run_scheduled_once(store=None):
    """Execute all due schedules once; fire regression alerts.

    Returns executed summaries (with alert info when an alert fired).
    """
    store = store or STORE
    executed = []
    for tenant_id, schedule in store.due_schedules():
        # v14 (Worker C): one failing schedule must not take down the
        # rest — log structurally, count it, and continue.
        try:
            entry = _execute_schedule(store, tenant_id, schedule)
        except Exception as e:
            _record_scheduler_error(e, schedule_id=schedule.get("schedule_id"),
                                    tenant_id=tenant_id)
            executed.append({"tenant_id": tenant_id,
                             "schedule_id": schedule.get("schedule_id"),
                             "error": f"{type(e).__name__}: {e}"})
            continue
        if entry is not None:
            executed.append(entry)
    with _SCHEDULER_LOCK:
        _SCHEDULER_STATE["last_run_time"] = time.time()
        _SCHEDULER_STATE["runs"] += 1
    return executed


def _execute_schedule(store, tenant_id, schedule):
    from .alerts import detect_regressions, build_alert, slack_payload, email_artifact, send_webhook
    from .safety import ScopeError
    if True:
        history = _tenant_history_results(store, tenant_id)
        # v14 (PR-1): schedules default to passive/safe. A deep schedule
        # runs only with a valid, unexpired, unrevoked context (carried
        # by the schedule or stored on the tenant) whose scope covers
        # the target and whose ownership is satisfied; otherwise the
        # active scan is refused and recorded, never run unauthenticated.
        mode = schedule.get("mode") or ("safe" if schedule.get("passive", True) else "deep")
        if mode not in ("safe", "deep"):
            store.mark_schedule_run(tenant_id, schedule["schedule_id"])
            return {"tenant_id": tenant_id,
                    "schedule_id": schedule["schedule_id"],
                    "refused": f"unknown scan mode {mode!r} (expected 'safe' or 'deep')"}
        if mode == "deep":
            ctx, refusal = _resolve_deep_context(
                store, tenant_id, schedule["url"],
                stored_authorization=schedule.get("authorization"))
            if ctx is None:
                store.mark_schedule_run(tenant_id, schedule["schedule_id"])
                return {"tenant_id": tenant_id,
                        "schedule_id": schedule["schedule_id"],
                        "refused": refusal}
            try:
                result = AegisAgent([schedule["url"]], log=lambda *_: None,
                                    mode="deep", authorization_context=ctx).run()
            except ScopeError as e:
                store.mark_schedule_run(tenant_id, schedule["schedule_id"])
                return {"tenant_id": tenant_id,
                        "schedule_id": schedule["schedule_id"],
                        "refused": str(e)}
        else:
            result = AegisAgent([schedule["url"]], log=lambda *_: None,
                                passive=True).run()
        summary = store.save_run(tenant_id, result, [schedule["url"]])
        store.mark_schedule_run(tenant_id, schedule["schedule_id"])
        detected = detect_regressions(result["findings"], history)
        entry = {"tenant_id": tenant_id, **summary}
        if detected["regressions"] or detected["new_critical_high"]:
            info = store.tenant_info(tenant_id) or {}
            alert = build_alert(info.get("name", tenant_id), schedule["url"],
                                result["score"], detected)
            alert["email_artifact"] = email_artifact(
                alert, schedule.get("email") or "security@example.com")
            if schedule.get("webhook_url"):
                ok, status = send_webhook(schedule["webhook_url"], slack_payload(alert))
                alert["webhook"] = {"url": schedule["webhook_url"], "ok": ok, "status": status}
            store.save_alert(tenant_id, alert)
            entry["alert"] = {"regressions": alert["regressions"],
                              "new_critical_high": alert["new_critical_high"]}
        return entry


def _scheduler_loop(stop_event, interval=1.0):
    # v14: never take the server down, but never swallow silently
    # either — structured log + error counter surfaced via /healthz.
    while not stop_event.wait(interval):
        try:
            run_scheduled_once()
        except Exception as e:
            _record_scheduler_error(e)


PAGE = """<!doctype html><html><head><meta charset=utf-8><title>AegisOps — Live Web Posture Agent</title>
<style>body{font-family:system-ui;background:#0b1220;color:#e6edf3;margin:2rem;max-width:1100px}
.card{background:#131c30;border:1px solid #26324d;border-radius:12px;padding:1rem;margin:1rem 0}
.sev-critical{color:#ff6b6b}.sev-high{color:#ffa94d}.sev-medium{color:#ffd43b}.sev-low{color:#8ce99a}
input{padding:.5rem;border-radius:8px;border:1px solid #26324d;background:#0b1220;color:#e6edf3}
button{padding:.5rem 1rem;border-radius:8px;border:0;background:#2f6fed;color:#fff;cursor:pointer}
pre{white-space:pre-wrap;font-size:.85em;color:#9db2d5}small{color:#9db2d5}
table{width:100%;border-collapse:collapse}td,th{border-bottom:1px solid #26324d;padding:.4rem;text-align:left}
.plans{display:flex;gap:1rem}.plan{flex:1;background:#0d1628;border:1px solid #26324d;border-radius:12px;padding:1rem}
.price{font-size:1.8rem;font-weight:800}</style></head><body>
<h1>🛡 AegisOps — Live Web Posture Agent</h1>
<p>Tenant-scoped posture monitoring: probe → prioritize → fix → verify → drift-watch.</p>
<div class=card><h2>Workspace</h2>
<input id=tenantName placeholder="Workspace name"> <button onclick=createTenant()>Create workspace</button>
<p><small>API key (shown once — stored hashed server-side):</small></p>
<input id=apiKey style="width:60%" placeholder="ak_…"> <button onclick=loadHistory()>Load history</button>
<div id=tenantOut></div></div>
<div class=card><h2>Run agent</h2>
<input id=u value="http://127.0.0.1:8765" style="width:55%">
<select id=mode><option value="safe">Safe Mode (passive only)</option><option value="deep">Deep Mode (full probes)</option></select>
<button onclick=run()>Run agent</button>
<p><small>Safe Mode is the default for new targets: headers/TLS/public files only, zero attack-shaped requests.
Deep Mode runs the full probe suite and requires domain-ownership verification (DNS TXT or
/.well-known/aegisops-verification.txt) for non-loopback targets. Outbound destinations pass the
SSRF network policy (public only by default); loopback lab targets require the server operator
to set AEGISOPS_ALLOW_LOOPBACK_LAB=1.</small></p>
<input id=ownToken style="width:60%" placeholder="ownership token (Deep Mode, non-loopback)">
<div id=out></div></div>
<div class=card><h2>Posture history (time machine)</h2><div id=history><small>Load a workspace to see its score trend.</small></div></div>
<div class=card><h2>Plans / SaaS</h2>
<p><small>Tenant isolation, API keys, history, and scheduled runs are implemented in this local server.
Hosted launch (queue + workers + billing) is mapped in SAAS-ROADMAP.md.</small></p>
<div class=plans>
<div class=plan><h3>Starter</h3><div class=price>$29<span style="font-size:.9rem">/mo</span></div><p>1 site · weekly drift runs · SARIF + patch exports</p></div>
<div class=plan><h3>Growth</h3><div class=price>$79<span style="font-size:.9rem">/mo</span></div><p>5 sites · daily drift · attack-path graph · evidence bundles</p></div>
<div class=plan><h3>Agency</h3><div class=price>$199<span style="font-size:.9rem">/mo</span></div><p>25 sites · hourly drift · estate rollups · compliance reports</p></div>
</div></div>
<script>
// v14 XSS hardening: server/target-derived strings (errors, finding
// titles, targets, trace messages) are rendered ONLY via textContent
// and DOM construction — never through HTML-parsing sinks — so a
// hostile target cannot inject markup into the operator's dashboard.
function key(){return document.getElementById('apiKey').value.trim();}
function el(tag, text, cls){
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}
function showMessage(id, tag, text){
  const host = document.getElementById(id);
  host.replaceChildren(el(tag, text));
}
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
function severityClass(sev){
  return 'sev-' + (SEVERITIES.indexOf(sev) >= 0 ? sev : 'info');
}
async function createTenant(){
  const r = await fetch('/api/tenants', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({name: document.getElementById('tenantName').value || 'My workspace'})});
  const d = await r.json();
  document.getElementById('apiKey').value = d.api_key;
  const p = el('p');
  p.append('Workspace ', el('b', d.tenant_id),
    ' created. Key saved into the field above — copy it now, it is shown once.');
  document.getElementById('tenantOut').replaceChildren(p);
  loadHistory();
}
async function run(){
  showMessage('out', 'p', 'Agent working…');
  const r = await fetch('/api/run', {method:'POST',
    headers:{'Content-Type':'application/json','X-Api-Key':key()},
    body: JSON.stringify({url: document.getElementById('u').value,
      mode: document.getElementById('mode').value,
      ownership_token: document.getElementById('ownToken').value || null})});
  const d = await r.json();
  if (d.error){ showMessage('out', 'p', d.error); return; }
  const out = document.getElementById('out');
  const nodes = [el('h3', 'Posture score: ' + d.score + '/100 · run ' + d.run_id)];
  nodes.push(el('pre', d.trace.map(t => '[' + t.phase + '] ' + t.message).join('\n')));
  d.findings.forEach(f => {
    const p = el('p');
    p.append(el('b', String(f.severity).toUpperCase(), severityClass(f.severity)),
      ' ' + f.title, el('br'), el('small', f.target + ' — ' + f.fix));
    nodes.push(p);
  });
  out.replaceChildren.apply(out, nodes);
  loadHistory();
}
async function loadHistory(){
  const r = await fetch('/api/history', {headers:{'X-Api-Key':key()}});
  const d = await r.json();
  if (d.error){ showMessage('history', 'small', d.error); return; }
  if (!d.history.length){ showMessage('history', 'small', 'No runs yet.'); return; }
  const table = el('table');
  const head = el('tr');
  ['Time', 'Target', 'Score', 'Findings'].forEach(h => head.appendChild(el('th', h)));
  table.appendChild(head);
  d.history.forEach(h => {
    const row = el('tr');
    [new Date(h.time * 1000).toLocaleTimeString(), h.targets.join(', '),
     h.score + '/100', h.finding_count].forEach(v => row.appendChild(el('td', v)));
    table.appendChild(row);
  });
  document.getElementById('history').replaceChildren(table);
}
</script></body></html>"""


class H(BaseHTTPRequestHandler):
    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def _tenant(self):
        return STORE.tenant_for_key(self.headers.get("X-Api-Key", ""))

    def _auth(self):
        """Resolved AuthContext for the request's API key (or None)."""
        return STORE.authenticate(self.headers.get("X-Api-Key", ""))

    def _require(self, auth, scope):
        """Scope gate (v14): True when allowed, else writes 403."""
        if auth is not None and auth.has_scope(scope):
            return True
        self._json(403, {"error": f"insufficient permissions: "
                                  f"'{scope}' scope required"})
        return False

    def _require_agency_admin(self, auth):
        if auth is not None and auth.is_agency_admin:
            return True
        self._json(403, {"error": "insufficient permissions: agency-admin "
                                  "(owner/admin role, admin scope, agency "
                                  "membership) required"})
        return False

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path in ("/healthz", "/api/health"):
            # v14: unauthenticated liveness + scheduler error accounting
            # (no tenant data). /api/health kept as an alias.
            self._json(200, health_status())
            return
        if path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(PAGE.encode())
            return
        auth = self._auth()
        if auth is None:
            self._json(401, {"error": "valid X-Api-Key required"})
            return
        tenant_id = auth.tenant_id
        # v14 scope gates: every tenant read below requires the read
        # scope; the agency rollup requires agency-admin (checked in
        # its branch). Unknown paths stay 404.
        if path in ("/api/tenants/me", "/api/runs", "/api/history",
                    "/api/schedules", "/api/alerts", "/api/findings") \
                or path.startswith("/api/runs/"):
            if not self._require(auth, "read"):
                return
        if path == "/api/tenants/me":
            info = STORE.tenant_info(tenant_id)
            info["role"] = auth.role
            info["scopes"] = sorted(auth.scopes)
            self._json(200, info)
        elif path == "/api/runs":
            self._json(200, {"runs": STORE.list_runs(tenant_id)})
        elif path.startswith("/api/runs/"):
            run = STORE.get_run(tenant_id, path.rsplit("/", 1)[-1])
            if run is None:
                self._json(404, {"error": "run not found in this workspace"})
            else:
                self._json(200, run)
        elif path == "/api/history":
            self._json(200, {"history": STORE.history(tenant_id)})
        elif path == "/api/schedules":
            self._json(200, {"schedules": STORE.list_schedules(tenant_id)})
        elif path == "/api/alerts":
            self._json(200, {"alerts": STORE.list_alerts(tenant_id)})
        elif path == "/api/findings":
            qs = parse_qs(parsed.query)
            runs = STORE.list_runs(tenant_id)
            run_id = (qs.get("run_id") or [runs[-1]["run_id"] if runs else ""])[0]
            run = STORE.get_run(tenant_id, run_id) if run_id else None
            if run is None:
                self._json(404, {"error": "no run found"})
            else:
                self._json(200, {"run_id": run_id, "score": run["result"]["score"],
                                 "findings": run["result"]["findings"]})
        elif path == "/api/agency/rollup":
            # v14: agency-admin only, scoped to the caller's agency.
            if not self._require_agency_admin(auth):
                return
            try:
                self._json(200, STORE.agency_rollup(auth))
            except PermissionError as e:
                self._json(403, {"error": str(e)})
        else:
            self._json(404, {"error": "not found"})

    def _run_scan(self, tenant_id, data, url, run_id, cancel_event, idem_key):
        # v14 (PR-1): default is safe; deep requires a context built
        # from the tenant's stored authorization or a live ownership
        # verification (token), through the same gate as every
        # other entry path. Unknown modes are rejected.
        mode = data.get("mode") or ("deep" if data.get("passive") is False else "safe")
        if mode not in ("safe", "deep"):
            self._json(400, {"error": f"unknown scan mode {mode!r} (expected 'safe' or 'deep')"})
            return
        ctx = None
        if mode == "deep":
            ctx, refusal = _resolve_deep_context(
                STORE, tenant_id, url,
                caller_authorization=data.get("authorization"),
                ownership_token=data.get("ownership_token"))
            if ctx is None:
                self._json(403, {"error": refusal})
                return
        from .safety import ScopeError
        try:
            result = AegisAgent([url], log=lambda *_: None, mode=mode,
                                authorization_context=ctx,
                                ownership_token=data.get("ownership_token"),
                                seed=42, should_cancel=cancel_event.is_set).run()
        except ScopeError as e:
            self._json(403, {"error": str(e)})
            return
        except ValueError as e:
            self._json(400, {"error": str(e)})
            return
        summary = STORE.save_run(tenant_id, result, [url], run_id=run_id)
        response = {"run_id": summary["run_id"], "score": result["score"],
                    "findings": result["findings"], "trace": result["trace"],
                    "actions": result["actions"],
                    "cancelled": bool(result.get("cancelled"))}
        if idem_key:
            with _IDEMPOTENCY_LOCK:
                _IDEMPOTENCY[(tenant_id, idem_key)] = response
        self._json(200, response)

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/tenants":
            name = (self._body().get("name") or "workspace")[:80]
            tenant_id, api_key = STORE.create_tenant(name)
            self._json(201, {"tenant_id": tenant_id, "api_key": api_key,
                             "note": "API key shown once; stored hashed server-side."})
            return
        auth = self._auth()
        if auth is None:
            self._json(401, {"error": "valid X-Api-Key required"})
            return
        tenant_id = auth.tenant_id
        if path.startswith("/api/runs/") and path.endswith("/cancel"):
            if not self._require(auth, "scan"):
                return
            run_id = path.split("/")[-2]
            if cancel_run(run_id, tenant_id):
                _log("info", "runs", "run cancellation requested",
                     run_id=run_id, tenant_id=tenant_id)
                self._json(200, {"run_id": run_id, "cancelled": True})
            else:
                self._json(404, {"error": "no active run with that id in this workspace"})
            return
        if path in ("/api/run", "/api/scan"):
            if not self._require(auth, "scan"):
                return
            data = self._body()
            url = data.get("url", "")
            if not url.startswith("http"):
                self._json(400, {"error": "url required"})
                return
            # v14 (Worker C) idempotency: a duplicate Idempotency-Key
            # (header or body) returns the original run's response
            # instead of starting a second scan.
            idem_key = (self.headers.get("Idempotency-Key")
                        or data.get("idempotency_key") or "")
            if idem_key:
                with _IDEMPOTENCY_LOCK:
                    cached = _IDEMPOTENCY.get((tenant_id, idem_key))
                if cached is not None:
                    replay = dict(cached)
                    replay["idempotent_replay"] = True
                    self._json(200, replay)
                    return
            # v14 per-tenant concurrency: excess -> 429 (fail fast).
            if not RUN_LIMITER.acquire(tenant_id):
                self._json(429, {"error": (
                    f"per-tenant concurrency limit "
                    f"({RUN_LIMITER.max_per_tenant} concurrent runs) reached; "
                    f"retry when a run finishes")})
                return
            run_id = "run_" + secrets.token_hex(6)
            cancel_event = _register_active_run(run_id, tenant_id)
            try:
                self._run_scan(tenant_id, data, url, run_id, cancel_event,
                               idem_key)
            finally:
                _unregister_active_run(run_id)
                RUN_LIMITER.release(tenant_id)
            return
        elif path == "/api/fix":
            if not self._require(auth, "read"):
                return
            from .prloop import build_fix_patch, build_pr_body, pr_branch_name
            data = self._body()
            run = STORE.get_run(tenant_id, data.get("run_id", ""))
            if run is None:
                self._json(404, {"error": "run not found"})
                return
            result = run["result"]
            self._json(200, {"branch": pr_branch_name(result),
                             "patch": build_fix_patch(result),
                             "pr_body": build_pr_body(result),
                             "actions": result["actions"]})
        elif path == "/api/retest":
            if not self._require(auth, "scan"):
                return
            data = self._body()
            record = retest_run(STORE, tenant_id, data.get("run_id", ""),
                                data.get("target", ""))
            if record is None:
                self._json(404, {"error": "run not found"})
            else:
                self._json(200, record)
        elif path == "/api/webhooks/deploy":
            if not self._require(auth, "scan"):
                return
            # Auto-retest on deploy: GitHub push / CI event → retest the
            # tenant's latest run for the target → verification comment.
            data = self._body()
            target = data.get("target") or ""
            runs = [r for r in STORE.list_runs(tenant_id) if target in r["targets"]]
            if not target or not runs:
                self._json(400, {"error": "target with a prior run required"})
                return
            record = retest_run(STORE, tenant_id, runs[-1]["run_id"], target)
            self._json(200, {"event": "deploy-retest", **record})
        elif path == "/api/branding":
            if not self._require(auth, "admin"):
                return
            branding = STORE.update_branding(tenant_id, self._body())
            self._json(200, {"branding": branding})
        elif path == "/api/keys":
            # Mint a scoped key for the caller's tenant (admin scope).
            if not self._require(auth, "admin"):
                return
            data = self._body()
            try:
                minted = STORE.add_api_key(tenant_id,
                                           role=data.get("role", "analyst"),
                                           scopes=data.get("scopes"),
                                           label=data.get("label"))
            except ValueError as e:
                self._json(400, {"error": str(e)})
                return
            key_id, api_key = minted
            self._json(201, {"key_id": key_id, "api_key": api_key,
                             "role": data.get("role", "analyst"),
                             "note": "API key shown once; stored hashed server-side."})
        elif path == "/api/agencies":
            # Create an agency and join it as the founding tenant.
            if not self._require(auth, "admin"):
                return
            data = self._body()
            agency_id = STORE.create_agency((data.get("name") or "agency")[:80])
            STORE.assign_tenant_agency(tenant_id, agency_id)
            self._json(201, {"agency_id": agency_id})
        elif path == "/api/agency/members":
            # Agency-admin adds a tenant to the caller's agency.
            if not self._require_agency_admin(auth):
                return
            data = self._body()
            member_id = data.get("tenant_id", "")
            if STORE.tenant_info(member_id) is None:
                self._json(404, {"error": "tenant not found"})
                return
            STORE.assign_tenant_agency(member_id, auth.agency_id)
            self._json(200, {"agency_id": auth.agency_id,
                             "tenant_id": member_id})
        elif path == "/api/schedules":
            if not self._require(auth, "scan"):
                return
            data = self._body()
            schedule = STORE.add_schedule(tenant_id, data.get("url", ""),
                                          data.get("interval_seconds", 86400),
                                          # v14: schedules default to passive;
                                          # active requires explicit passive=false
                                          # AND a valid authorization context at
                                          # run time (scheduler gate).
                                          data.get("passive") is not False,
                                          webhook_url=data.get("webhook_url"),
                                          email=data.get("email"))
            self._json(201, schedule)
        else:
            self._json(404, {"error": "not found"})

    def do_DELETE(self):
        path = urlparse(self.path).path
        auth = self._auth()
        if auth is None:
            self._json(401, {"error": "valid X-Api-Key required"})
            return
        tenant_id = auth.tenant_id
        if path.startswith("/api/schedules/"):
            if not self._require(auth, "scan"):
                return
            ok = STORE.delete_schedule(tenant_id, path.rsplit("/", 1)[-1])
            self._json(200 if ok else 404, {"deleted": ok})
        else:
            self._json(404, {"error": "not found"})

    def log_message(self, *a):
        pass


def serve(port=8790, with_scheduler=True):
    server = ThreadingHTTPServer(("127.0.0.1", port), H)
    stop = threading.Event()
    if with_scheduler:
        threading.Thread(target=_scheduler_loop, args=(stop,), daemon=True).start()
    return server, stop


if __name__ == "__main__":
    print("AegisOps SaaS server: http://127.0.0.1:8790")
    server, _stop = serve()
    server.serve_forever()

"""Centralized authorization & scope engine (v14, PR-1).

One gate for every entry path (CLI, HTTP API, scheduler, retest,
webhooks, MCP): active probing requires an AuthorizationContext whose
scope covers the target AND satisfied ownership verification. Passive
("safe") probing never requires a context.

An AuthorizationContext is a trusted, server/operator-side object: it
is built from a tenant's stored authorization or from a completed
ownership verification (context_from_ownership), never directly from
untrusted request fields without those checks. `ownership_verified`
records that ownership was proven (DNS TXT or /.well-known token via
safety.verify_ownership) at context-build time; the agent gate also
accepts a live token verification at run time.
"""
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

VALID_MODES = ("safe", "deep")
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
DEFAULT_PORTS = (80, 443)


class AuthorizationError(Exception):
    """Authorization refused. Agent gate re-raises as safety.ScopeError
    for backward compatibility with existing refusal handling."""


def _utcnow():
    return datetime.now(timezone.utc)


def _as_utc(dt):
    if dt is None:
        return None
    if isinstance(dt, str):
        text = dt.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _host_of(url_or_host):
    text = (url_or_host or "").strip()
    if "://" in text:
        return (urlparse(text).hostname or "").lower()
    return text.split("/")[0].split(":")[0].lower()


def effective_port(url):
    parsed = urlparse(url)
    try:
        if parsed.port:
            return parsed.port
    except ValueError:
        return None
    return 443 if parsed.scheme == "https" else 80


def is_loopback_target(url):
    return _host_of(url) in LOOPBACK_HOSTS


@dataclass
class AuthorizationContext:
    tenant_id: str = ""
    authorized_domains: list = field(default_factory=list)
    allowed_subdomains: object = False  # bool, or list of domains/hosts
    allowed_ports: list = field(default_factory=list)
    scan_mode: str = "safe"
    authorization_method: str = ""
    expires_at: object = None  # datetime (UTC) or ISO string; None = no expiry
    per_target_rate_limit: object = None
    max_duration_s: object = None
    allowed_probe_categories: list = field(default_factory=list)
    operator: str = ""
    revoked: bool = False
    # Ownership proof recorded when the context was built (e.g. after
    # safety.verify_ownership succeeded). The run-time gate accepts
    # this, or a live token verification, as "ownership satisfied".
    ownership_verified: bool = False
    ownership_method: str = ""
    # Authorized-lab network flags (v14 integration): consumed by
    # netpolicy.NetPolicy.from_context. Loopback/private destinations
    # stay blocked unless the context explicitly carries the flag;
    # context_for_targets sets allow_loopback_lab only when a target
    # host is loopback (the context itself is the authorization act).
    allow_loopback_lab: bool = False
    allow_private_lab: bool = False

    def __post_init__(self):
        self.authorized_domains = [_host_of(d) if "://" in str(d) else str(d).strip().lower()
                                   for d in (self.authorized_domains or [])]
        self.allowed_ports = [int(p) for p in (self.allowed_ports or [])]
        self.expires_at = _as_utc(self.expires_at)

    def is_expired(self, now=None):
        if self.expires_at is None:
            return False
        return (now or _utcnow()) >= self.expires_at

    def to_dict(self):
        data = asdict(self)
        data["expires_at"] = self.expires_at.isoformat() if self.expires_at else None
        return data

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            return None
        allowed = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in allowed})


def _domain_allowed(ctx, host):
    """(ok, reason): exact match, '*.example.com' pattern, or subdomain
    of an authorized domain when allowed_subdomains permits it."""
    if not host:
        return False, "target URL has no host"
    subs = ctx.allowed_subdomains
    for domain in ctx.authorized_domains:
        if domain.startswith("*."):
            base = domain[2:]
            if host == base or host.endswith("." + base):
                return True, ""
            continue
        if host == domain:
            return True, ""
        if host.endswith("." + domain):
            if subs is True:
                return True, ""
            if isinstance(subs, (list, tuple, set)) and (
                    domain in subs or host in subs or "*." + domain in subs):
                return True, ""
            return False, (f"subdomain {host} of authorized domain {domain} "
                           f"is not permitted (allowed_subdomains does not allow it)")
    return False, (f"domain {host} is not in authorized domains "
                   f"{ctx.authorized_domains or '[]'}")


def check_scope(ctx, target_url, requested_mode, now=None):
    """Validate (ctx, target, mode). Returns (allowed, reason).

    Rules: mode must be safe/deep; deep requires ctx.scan_mode == deep;
    ctx must exist, be unrevoked and unexpired; host must match an
    authorized domain (subdomains only when permitted); effective port
    must be in allowed_ports (default 80/443 when empty).
    """
    if requested_mode not in VALID_MODES:
        return False, (f"unknown scan mode {requested_mode!r} "
                       f"(expected 'safe' or 'deep')")
    if ctx is None:
        return False, "no AuthorizationContext supplied"
    if ctx.revoked:
        return False, "authorization has been revoked"
    if ctx.is_expired(now):
        return False, f"authorization expired at {ctx.expires_at.isoformat()}"
    if ctx.scan_mode not in VALID_MODES:
        return False, f"authorization scan_mode {ctx.scan_mode!r} is not valid"
    if requested_mode == "deep" and ctx.scan_mode != "deep":
        return False, ("deep mode requires an authorization with "
                       "scan_mode='deep'")
    host = _host_of(target_url)
    ok, reason = _domain_allowed(ctx, host)
    if not ok:
        return False, reason
    port = effective_port(target_url)
    ports = ctx.allowed_ports or list(DEFAULT_PORTS)
    if port is None or port not in ports:
        return False, (f"port {port} for {host} is not in allowed ports {ports}")
    return True, ""


def context_for_targets(targets, method, tenant_id="", operator="",
                        ttl_seconds=86400, ownership_verified=True):
    """Build a deep context covering exactly the given targets.

    Used after ownership verification succeeded for those targets
    (method = 'dns-txt' | 'well-known'), so the CLI
    --require-ownership flow keeps working through the same gate.
    """
    domains, ports = [], []
    for target in targets:
        host = _host_of(target)
        if host and host not in domains:
            domains.append(host)
        port = effective_port(target)
        if port and port not in ports:
            ports.append(port)
    return AuthorizationContext(
        tenant_id=tenant_id,
        authorized_domains=domains,
        allowed_subdomains=False,
        allowed_ports=ports,
        scan_mode="deep",
        authorization_method=method,
        expires_at=_utcnow() + timedelta(seconds=ttl_seconds) if ttl_seconds else None,
        operator=operator,
        ownership_verified=ownership_verified,
        ownership_method=method if ownership_verified else "",
        # Explicit local-lab authorization: a context built for a
        # loopback target authorizes loopback destinations at the
        # network layer (metadata/private stay blocked regardless).
        allow_loopback_lab=any(d in LOOPBACK_HOSTS for d in domains),
    )


def context_from_ownership(target, method, tenant_id="", operator="",
                           ttl_seconds=86400):
    """Context from a completed ownership verification of one target."""
    return context_for_targets([target], method, tenant_id=tenant_id,
                               operator=operator, ttl_seconds=ttl_seconds,
                               ownership_verified=True)


def context_for_replay(targets):
    """Context for offline replay of a recorded run.

    Replay installs the recording as the transport (zero network), so
    no real probing occurs; the recorded run was gated when recorded.
    Scope still applies: the context covers exactly the recorded
    targets. New recordings also store the original context snapshot,
    which the replay factory prefers over this fallback.
    """
    return context_for_targets(
        targets, "replay: recorded run (offline, zero network)",
        tenant_id="replay", operator="replay", ttl_seconds=None,
        ownership_verified=True)


def coerce_context(value):
    """Accept an AuthorizationContext, a dict, or None."""
    if value is None or isinstance(value, AuthorizationContext):
        return value
    if isinstance(value, dict):
        return AuthorizationContext.from_dict(value)
    return None

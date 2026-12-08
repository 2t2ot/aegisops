"""SSRF / network destination policy (v14, PR-2).

Every outbound HTTP request the probe transport makes is validated
against a NetPolicy BEFORE any socket opens, and every redirect hop is
revalidated before it is followed. The policy answers one question:
"may this process connect to the destination this URL names?"

Layers, in order:
1. Strict URL canonicalization. Scheme allowlist (http/https only),
   credentials-in-URL rejected (the classic ``http://expected@evil``
   confusion), backslashes / whitespace / control characters rejected,
   host lowercased, trailing dot stripped, IDNA/punycode normalized.
   The canonical URL rebuilt here is the URL the transport actually
   requests, so the validator and the HTTP stack can never disagree
   about where a request goes (parser-differential defense).
2. Obfuscated IP literals are decoded the way resolvers decode them
   (inet_aton forms: integer ``2130706433``, hex ``0x7f000001``,
   octal ``0177.0.0.1``, short forms ``127.1``) and then judged as the
   IP they denote. Ambiguous forms (leading-zero parts containing
   8/9) are rejected outright.
3. Destination classification (IPv4 + IPv6, including IPv4-mapped /
   6to4 / Teredo embedded addresses): cloud metadata endpoints,
   loopback, private, link-local, CGNAT (100.64/10), multicast,
   reserved, unspecified, and anything not globally routable are
   blocked. The default policy allows public destinations only.
4. DNS rebinding defense: the hostname is resolved once, EVERY
   A/AAAA result must pass the destination check (a single private
   result poisons the whole answer), and the transport connects to a
   validated IP ("pinned") while preserving the Host header and TLS
   SNI/certificate hostname. There is no second, unchecked resolution
   for an attacker-controlled TTL to flip.
5. Optional per-tenant allowlists: authorized domains and ports.
   Both the allowlist AND the destination check must pass — an
   allowlisted domain that resolves to a private address is still
   blocked (unless a lab flag explicitly lifts that category).

Lab flags: ``allow_loopback_lab`` lifts only the loopback category
(local demo/test servers); ``allow_private_lab`` additionally lifts
private / link-local / CGNAT / non-global (LAN labs). Metadata,
multicast, reserved, and unspecified destinations are NEVER lifted:
a lab flag must not become a metadata-service oracle.

This module is deliberately independent of aegisops.authz (built in
parallel): ``NetPolicy.from_context`` duck-types an
AuthorizationContext-like object (attributes or dict keys named
``authorized_domains``, ``allowed_ports``, ``allowed_subdomains``,
``allow_loopback_lab``, ``allow_private_lab``) so the coordinator can
wire the two together without an import cycle.

Residual risk (honest): when an HTTP proxy from the environment
applies to a destination, the proxy performs the final resolution;
the transport still validates the URL and its own resolution first
and revalidates immediately before handing the request to the proxy,
but a hostile DNS answer served only to the proxy cannot be pinned
from here. Direct connections are fully pinned (no TOCTOU window).
"""
import ipaddress
import os
import re
import socket


def _env_flag(name):
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes")
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit, urlunsplit

__all__ = [
    "NetPolicy", "NetPolicyError", "CanonicalURL", "ValidatedDestination",
    "DEFAULT_POLICY", "canonicalize_url", "check_ip", "classify_ip",
    "validate_url", "validate_redirect", "validate_host_destination",
    "set_resolver", "resolver_context",
]


class NetPolicyError(Exception):
    """Destination refused by network policy.

    ``kind`` is one of "blocked" (policy category refusal),
    "invalid" (malformed/confused URL or IP literal), or
    "resolution" (DNS produced no usable answer).
    """

    def __init__(self, message, kind="blocked"):
        super().__init__(f"netpolicy: {message}")
        self.kind = kind


# Cloud metadata endpoints: always blocked, lab flags never lift these.
METADATA_IPS = frozenset({
    "169.254.169.254",      # AWS/GCP/Azure/OpenStack IMDS (IPv4)
    "fd00:ec2::254",        # AWS IMDS (IPv6)
    "100.100.100.200",      # Alibaba Cloud metadata
})
METADATA_HOSTNAMES = frozenset({"metadata.google.internal"})

_V4_NETS = {
    "loopback": [ipaddress.ip_network("127.0.0.0/8")],
    "private": [ipaddress.ip_network(n) for n in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")],
    "link_local": [ipaddress.ip_network("169.254.0.0/16")],
    "cgnat": [ipaddress.ip_network("100.64.0.0/10")],
    "multicast": [ipaddress.ip_network("224.0.0.0/4")],
    "reserved": [ipaddress.ip_network("240.0.0.0/4"),
                 ipaddress.ip_network("0.0.0.0/8")],
    "unspecified": [ipaddress.ip_network("0.0.0.0/32")],
}
_V6_NETS = {
    "loopback": [ipaddress.ip_network("::1/128")],
    "private": [ipaddress.ip_network("fc00::/7")],
    "link_local": [ipaddress.ip_network("fe80::/10")],
    "multicast": [ipaddress.ip_network("ff00::/8")],
    "unspecified": [ipaddress.ip_network("::/128")],
}
# Categories a lab flag may lift. Metadata/multicast/reserved/
# unspecified are absent on purpose.
_LOOPBACK_LIFTABLE = frozenset({"loopback"})
_PRIVATE_LIFTABLE = frozenset(
    {"loopback", "private", "link_local", "cgnat", "non_global"})


@dataclass(frozen=True)
class NetPolicy:
    """Destination policy. Default: public destinations only.

    authorized_domains: None = no domain restriction; otherwise an
        iterable of host patterns ("example.com" exact, or
        "*.example.com" for the apex plus subdomains).
    allowed_ports: None = any port; otherwise an iterable of ints.
    allow_loopback_lab / allow_private_lab: explicit authorized-lab
        flags (see module docstring).
    max_redirects: redirect hops the transport will follow, each
        revalidated.
    """
    authorized_domains: object = None
    allowed_ports: object = None
    allow_loopback_lab: bool = False
    allow_private_lab: bool = False
    max_redirects: int = 10

    def __post_init__(self):
        if self.authorized_domains is not None:
            object.__setattr__(self, "authorized_domains", tuple(
                str(d).strip().lower().rstrip(".")
                for d in self.authorized_domains if str(d).strip()))
        if self.allowed_ports is not None:
            object.__setattr__(self, "allowed_ports",
                               frozenset(int(p) for p in self.allowed_ports))

    @classmethod
    def from_context(cls, ctx):
        """Build a policy from an AuthorizationContext-like object.

        Duck-typed (attribute or dict access); no import of the authz
        module. Empty authorized_domains/allowed_ports in the context
        mean "unrestricted at the network layer" (the authz layer
        enforces scope separately). ``allowed_subdomains=True`` turns
        each authorized domain into an apex+subdomain pattern.
        """
        if ctx is None:
            return cls()

        def _get(name, default=None):
            if isinstance(ctx, dict):
                return ctx.get(name, default)
            return getattr(ctx, name, default)

        domains = _get("authorized_domains") or None
        if domains and _get("allowed_subdomains") is True:
            domains = tuple(
                d if str(d).startswith("*.") else "*." + str(d).lstrip("*.")
                for d in domains)
        return cls(
            authorized_domains=domains,
            allowed_ports=_get("allowed_ports") or None,
            # Lab flags: context flag OR the operator's explicit env
            # flag (same vars tools._default_netpolicy honors), so a
            # context-derived policy never silently drops an operator
            # lab authorization. Metadata stays blocked either way.
            allow_loopback_lab=bool(_get("allow_loopback_lab", False)) or _env_flag("AEGISOPS_ALLOW_LOOPBACK_LAB"),
            allow_private_lab=bool(_get("allow_private_lab", False)) or _env_flag("AEGISOPS_ALLOW_PRIVATE_LAB"),
        )

    def domain_allowed(self, host):
        if not self.authorized_domains:
            return True
        for pattern in self.authorized_domains:
            if pattern.startswith("*."):
                if host == pattern[2:] or host.endswith(pattern[1:]):
                    return True
            elif host == pattern:
                return True
        return False

    def port_allowed(self, port):
        return self.allowed_ports is None or port in self.allowed_ports


DEFAULT_POLICY = NetPolicy()


# ---------------------------------------------------------------------------
# IP classification
# ---------------------------------------------------------------------------

def _embedded_ipv4(ip):
    """IPv4 addresses embedded in an IPv6 address (mapped/6to4/Teredo)."""
    out = []
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            out.append(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            out.append(ip.sixtofour)
        if ip.teredo is not None:
            out.append(ip.teredo[1])  # client IPv4
    return out


def classify_ip(ip):
    """Most-severe policy category for an IP address.

    Returns "public" for globally routable unicast, else one of
    metadata/loopback/private/link_local/cgnat/multicast/reserved/
    unspecified/non_global. Embedded IPv4 forms are judged by the
    worst of the outer and embedded categories.
    """
    if isinstance(ip, str):
        ip = ipaddress.ip_address(ip)
    severity = ["metadata", "unspecified", "multicast", "reserved",
                "loopback", "link_local", "private", "cgnat", "non_global"]
    found = []
    for candidate in [ip] + _embedded_ipv4(ip):
        if str(candidate) in METADATA_IPS:
            found.append("metadata")
            continue
        nets = _V4_NETS if candidate.version == 4 else _V6_NETS
        hits = [category for category, networks in nets.items()
                if any(candidate in n for n in networks)]
        if not hits and not candidate.is_global:
            hits = ["non_global"]
        found.extend(hits)
    if not found:
        return "public"
    return min(found, key=severity.index)


def check_ip(ip, policy=DEFAULT_POLICY):
    """Raise NetPolicyError unless `ip` may be connected to."""
    category = classify_ip(ip)
    if category == "public":
        return
    if policy.allow_private_lab and category in _PRIVATE_LIFTABLE:
        return
    if policy.allow_loopback_lab and category in _LOOPBACK_LIFTABLE:
        return
    raise NetPolicyError(
        f"destination {ip} is {category} and not permitted by policy")


# ---------------------------------------------------------------------------
# URL canonicalization
# ---------------------------------------------------------------------------

_NUMERIC_PART = re.compile(r"^(0[xX][0-9a-fA-F]+|[0-9]+)$")
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _parse_ipv4_part(part):
    """One inet_aton component (hex/octal/decimal) -> int."""
    if part.lower().startswith("0x"):
        return int(part, 16)
    if len(part) > 1 and part.startswith("0"):
        if any(c in "89" for c in part):
            # Ambiguous: octal readers stop/fail, WHATWG reads decimal.
            # Refuse to guess which destination was meant.
            raise NetPolicyError(
                f"ambiguous leading-zero IP component {part!r}", kind="invalid")
        return int(part, 8)
    return int(part, 10)


def _parse_obfuscated_ipv4(host):
    """Decode inet_aton-style IPv4 forms.

    Returns an IPv4Address, None if `host` is not IP-shaped at all,
    and raises NetPolicyError if it is IP-shaped but invalid.
    """
    parts = host.split(".")
    if not all(_NUMERIC_PART.match(p) for p in parts):
        return None
    if len(parts) > 4:
        raise NetPolicyError(f"invalid IP literal {host!r}", kind="invalid")
    values = [_parse_ipv4_part(p) for p in parts]
    for v in values[:-1]:
        if v > 255:
            raise NetPolicyError(f"invalid IP literal {host!r}", kind="invalid")
    last_max = 256 ** (5 - len(values)) - 1
    if values[-1] > last_max:
        raise NetPolicyError(f"invalid IP literal {host!r}", kind="invalid")
    addr = values[-1]
    for i, v in enumerate(values[:-1]):
        addr += v << (8 * (3 - i))
    return ipaddress.IPv4Address(addr)


@dataclass(frozen=True)
class CanonicalURL:
    url: str            # canonical URL the transport must request
    scheme: str
    host: str           # canonical host (punycode or IP literal text)
    port: int           # effective port
    ip: object = None   # ipaddress object when host is an IP literal


def _canonical_host(raw_host):
    """Canonical host text + IP object (or None for DNS names)."""
    host = raw_host.strip().rstrip(".")
    if not host:
        raise NetPolicyError("URL has no host", kind="invalid")
    if "%" in host:
        # IPv6 zone ids (fe80::1%eth0) name local interfaces; refuse.
        raise NetPolicyError("IPv6 zone ids are not permitted", kind="invalid")
    if ":" in host:
        try:
            ip = ipaddress.IPv6Address(host)
        except ValueError:
            raise NetPolicyError(f"invalid IPv6 literal {host!r}", kind="invalid")
        return str(ip), ip
    ip = _parse_obfuscated_ipv4(host)
    if ip is not None:
        return str(ip), ip
    # DNS name: IDNA-normalize (also lowercases). Reject empty labels.
    if ".." in host or host.startswith(".") or host.startswith("-"):
        raise NetPolicyError(f"invalid host {host!r}", kind="invalid")
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        raise NetPolicyError(f"invalid host {host!r}", kind="invalid")
    if len(ascii_host) > 253 or any(len(label) > 63 or not label
                                     for label in ascii_host.split(".")):
        raise NetPolicyError(f"invalid host {host!r}", kind="invalid")
    return ascii_host, None


def canonicalize_url(url):
    """Strictly canonicalize `url` or raise NetPolicyError."""
    if not isinstance(url, str) or not url:
        raise NetPolicyError("empty URL", kind="invalid")
    if any(ord(c) <= 0x20 or ord(c) == 0x7f for c in url):
        raise NetPolicyError("URL contains whitespace/control characters",
                             kind="invalid")
    if "\\" in url:
        raise NetPolicyError("URL contains backslashes", kind="invalid")
    try:
        parts = urlsplit(url)
    except ValueError:
        raise NetPolicyError("unparseable URL", kind="invalid")
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        raise NetPolicyError(f"scheme {scheme!r} is not permitted",
                             kind="invalid")
    if parts.username is not None or parts.password is not None:
        raise NetPolicyError("credentials in URL are not permitted",
                             kind="invalid")
    if not parts.hostname:
        raise NetPolicyError("URL has no host", kind="invalid")
    try:
        explicit_port = parts.port
    except ValueError:
        raise NetPolicyError("invalid port in URL", kind="invalid")
    port = explicit_port or _DEFAULT_PORTS[scheme]
    if not (1 <= port <= 65535):
        raise NetPolicyError("port out of range", kind="invalid")
    host, ip = _canonical_host(parts.hostname)
    netloc = f"[{host}]" if ":" in host else host
    if explicit_port and explicit_port != _DEFAULT_PORTS[scheme]:
        netloc += f":{explicit_port}"
    path = parts.path or "/"
    canonical = urlunsplit((scheme, netloc, path, parts.query, ""))
    return CanonicalURL(url=canonical, scheme=scheme, host=host,
                        port=port, ip=ip)


# ---------------------------------------------------------------------------
# Resolution + validation
# ---------------------------------------------------------------------------

_RESOLVER = None


def set_resolver(resolver):
    """Install a custom DNS resolver: fn(host, port) -> iterable of IP
    strings. Embedding/test hook; None restores system resolution."""
    global _RESOLVER
    _RESOLVER = resolver


class resolver_context:
    """Context manager form of set_resolver (restores on exit)."""

    def __init__(self, resolver):
        self._resolver = resolver
        self._previous = None

    def __enter__(self):
        global _RESOLVER
        self._previous = _RESOLVER
        _RESOLVER = self._resolver
        return self

    def __exit__(self, *exc):
        global _RESOLVER
        _RESOLVER = self._previous
        return False


def _system_resolve(host, port):
    infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    ips = []
    for info in infos:
        text = info[4][0]
        if text not in ips:
            ips.append(text)
    return ips


def _resolve(host, port, resolver=None):
    fn = resolver or _RESOLVER or _system_resolve
    try:
        answers = fn(host, port)
    except NetPolicyError:
        raise
    except Exception as e:
        raise NetPolicyError(f"DNS resolution failed for {host}: {e}",
                             kind="resolution")
    ips = []
    for answer in answers or []:
        try:
            ip = ipaddress.ip_address(str(answer).split("%")[0])
        except ValueError:
            raise NetPolicyError(
                f"resolver returned invalid address {answer!r} for {host}",
                kind="resolution")
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise NetPolicyError(f"DNS resolution returned no addresses for {host}",
                             kind="resolution")
    return ips


@dataclass(frozen=True)
class ValidatedDestination:
    canonical: CanonicalURL
    ips: tuple          # every validated address (all passed policy)
    pinned_ip: object   # the address the transport must connect to

    @property
    def url(self):
        return self.canonical.url

    @property
    def host(self):
        return self.canonical.host

    @property
    def port(self):
        return self.canonical.port

    @property
    def scheme(self):
        return self.canonical.scheme


def _is_loopback_name(host):
    return host == "localhost" or host.endswith(".localhost")


def validate_url(url, policy=DEFAULT_POLICY, resolver=None):
    """Canonicalize + authorize + resolve `url`.

    Returns a ValidatedDestination whose pinned_ip is safe to connect
    to. Raises NetPolicyError on any refusal. Every resolved address
    must pass: one blocked address poisons the whole answer.
    """
    canonical = canonicalize_url(url)
    if not policy.port_allowed(canonical.port):
        raise NetPolicyError(f"port {canonical.port} is not in the "
                             f"authorized port list")
    if canonical.host in METADATA_HOSTNAMES:
        raise NetPolicyError(
            f"destination {canonical.host} is metadata and not permitted "
            f"by policy")
    if not policy.domain_allowed(canonical.host):
        raise NetPolicyError(
            f"host {canonical.host} is not in the authorized domain list")
    if canonical.ip is not None:
        check_ip(canonical.ip, policy)
        return ValidatedDestination(canonical, (canonical.ip,), canonical.ip)
    if _is_loopback_name(canonical.host):
        # Judge localhost names without trusting resolver behavior.
        check_ip(ipaddress.ip_address("127.0.0.1"), policy)
        ips = _resolve(canonical.host, canonical.port, resolver)
        for ip in ips:
            check_ip(ip, policy)
        return ValidatedDestination(canonical, tuple(ips), ips[0])
    ips = _resolve(canonical.host, canonical.port, resolver)
    for ip in ips:
        check_ip(ip, policy)
    return ValidatedDestination(canonical, tuple(ips), ips[0])


def validate_redirect(current_url, location, policy=DEFAULT_POLICY,
                      resolver=None):
    """Validate one redirect hop (relative Locations resolved first)."""
    if not location:
        raise NetPolicyError("redirect without Location", kind="invalid")
    return validate_url(urljoin(current_url, location), policy, resolver)


def validate_host_destination(host, port, policy=DEFAULT_POLICY,
                              resolver=None):
    """Validate a bare host:port destination (TLS/socket probes).

    Returns the pinned IP to connect to. IP literals (including
    obfuscated forms) and localhost names are judged directly;
    DNS names are resolved and every answer must pass.
    """
    canonical_host, ip = _canonical_host(str(host).lower())
    if not policy.port_allowed(int(port)):
        raise NetPolicyError(f"port {port} is not in the authorized port list")
    if canonical_host in METADATA_HOSTNAMES:
        raise NetPolicyError(
            f"destination {canonical_host} is metadata and not permitted "
            f"by policy")
    if not policy.domain_allowed(canonical_host):
        raise NetPolicyError(
            f"host {canonical_host} is not in the authorized domain list")
    if ip is not None:
        check_ip(ip, policy)
        return ip
    if _is_loopback_name(canonical_host):
        check_ip(ipaddress.ip_address("127.0.0.1"), policy)
    ips = _resolve(canonical_host, int(port), resolver)
    for candidate in ips:
        check_ip(candidate, policy)
    return ips[0]

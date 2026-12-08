"""Safety & trust infrastructure (v10): safe to run against production
estates you own.

- Domain-ownership verification: DNS TXT token OR /.well-known token
  file. Active probing can require a verified target.
- Scope allowlist: targets outside the allowlist are refused BEFORE any
  probe traffic.
- Per-target rate limiting: token-bucket limiter enforced in the HTTP
  transport, so every probe inherits it.
- Append-only hash-chained audit log: every run/probe/alert event is
  chained (sha256); tampering breaks verification.
- Kill switch: a stop event (or kill file) halts probing mid-run.

All stdlib. These are selling points, not afterthoughts: automated
scanning lives or dies on trust.
"""
import hashlib
import json
import os
import secrets
import threading
import time
import urllib.request
from urllib.parse import urlparse

TOKEN_PREFIX = "aegisops-verify="
WELL_KNOWN_PATH = "/.well-known/aegisops-verification.txt"


class ScopeError(Exception):
    """Target refused by scope allowlist / ownership gate."""


# --------------------------------------------------------------------------
# Ownership verification
# --------------------------------------------------------------------------
def generate_verification_token():
    return TOKEN_PREFIX + secrets.token_hex(16)


# A token shorter than this can never prove ownership: "" is a substring
# of every body, so an empty (or trivially short) token would pass the
# well-known check against any host that answers 200 on every path
# (SPA catch-alls). Generated tokens are TOKEN_PREFIX + 32 hex chars.
# Require the prefix plus at least 16 chars of entropy so hand-typed
# short strings ("tok", "aegisops-verify=abc") can never satisfy the
# gate either.
MIN_OWNERSHIP_TOKEN_LEN = len(TOKEN_PREFIX) + 16


def _valid_ownership_token(token):
    return (isinstance(token, str)
            and token == token.strip()
            and token.startswith(TOKEN_PREFIX)
            and len(token) >= MIN_OWNERSHIP_TOKEN_LEN)


def dns_txt_records(host, resolver=None):
    """TXT records via DNS-over-HTTPS (resolver injectable for tests)."""
    if resolver is not None:
        return resolver(host)
    url = f"https://dns.google/resolve?name={host}&type=TXT"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        data = json.loads(r.read().decode())
    records = []
    for answer in data.get("Answer", []):
        if answer.get("type") == 16:
            records.append((answer.get("data") or "").strip('"'))
    return records


def verify_ownership_dns(host, token, resolver=None):
    if not _valid_ownership_token(token):
        return False
    try:
        return token in dns_txt_records(host, resolver=resolver)
    except Exception:
        return False


def verify_ownership_wellknown(base_url, token, fetcher=None):
    """Check /.well-known/aegisops-verification.txt contains the token."""
    if not _valid_ownership_token(token):
        return False
    url = base_url.rstrip("/") + WELL_KNOWN_PATH
    try:
        if fetcher is not None:
            status, body = fetcher(url)
        else:
            req = urllib.request.Request(url, headers={"User-Agent": "AegisOps-Agent/1.0"})
            with urllib.request.urlopen(req, timeout=8) as r:
                status, body = r.status, r.read().decode(errors="ignore")
        return status == 200 and token in body
    except Exception:
        return False


def verify_ownership(base_url, token, resolver=None, fetcher=None):
    """Either path proves ownership. Returns (ok, method)."""
    if not _valid_ownership_token(token):
        return False, ""
    host = urlparse(base_url).hostname or ""
    if host and verify_ownership_dns(host, token, resolver=resolver):
        return True, "dns-txt"
    if verify_ownership_wellknown(base_url, token, fetcher=fetcher):
        return True, "well-known"
    return False, ""


# --------------------------------------------------------------------------
# Scope allowlist
# --------------------------------------------------------------------------
def _host_matches(host, pattern):
    pattern = pattern.strip().lower()
    host = (host or "").lower()
    if pattern.startswith("*."):
        return host == pattern[2:] or host.endswith(pattern[1:])
    return host == pattern


def in_scope(url, allowlist):
    """allowlist: list of host patterns ('example.com', '*.example.com').
    Empty allowlist = everything in scope (local/demo default)."""
    if not allowlist:
        return True
    host = urlparse(url).hostname or ""
    return any(_host_matches(host, p) for p in allowlist)


def enforce_scope(targets, allowlist):
    """Raise ScopeError listing refused targets (before any probing)."""
    refused = [t for t in targets if not in_scope(t, allowlist)]
    if refused:
        raise ScopeError(
            "out-of-scope target(s) refused before probing: " + ", ".join(refused))
    return list(targets)


# --------------------------------------------------------------------------
# Per-target rate limiting (token bucket, enforced in transport)
# --------------------------------------------------------------------------
class RateLimiter:
    """Per-host token bucket. acquire() blocks until a token is available."""

    def __init__(self, rate_per_second=5.0, burst=5, clock=time.monotonic, sleep=time.sleep):
        self.rate = float(rate_per_second)
        self.burst = int(burst)
        self.clock = clock
        self.sleep = sleep
        self._buckets = {}
        self._lock = threading.Lock()

    def _bucket(self, host):
        now = self.clock()
        tokens, updated = self._buckets.get(host, (float(self.burst), now))
        tokens = min(float(self.burst), tokens + (now - updated) * self.rate)
        self._buckets[host] = (tokens, now)
        return tokens

    def acquire(self, host):
        while True:
            with self._lock:
                tokens = self._bucket(host)
                if tokens >= 1.0:
                    self._buckets[host] = (tokens - 1.0, self.clock())
                    return
                wait = (1.0 - tokens) / self.rate if self.rate > 0 else 0.0
            self.sleep(min(wait, 0.25) if wait else 0.01)

    def try_acquire(self, host):
        with self._lock:
            tokens = self._bucket(host)
            if tokens >= 1.0:
                self._buckets[host] = (tokens - 1.0, self.clock())
                return True
            return False


# --------------------------------------------------------------------------
# Append-only hash-chained audit log
# --------------------------------------------------------------------------
AUDIT_SEED = "aegisops-audit-v1"


class AuditLog:
    """JSONL append-only log; each entry chains sha256(prev|entry)."""

    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()
        self._head = self._read_head()

    def _read_head(self):
        head = hashlib.sha256(AUDIT_SEED.encode()).hexdigest()
        if self.path and os.path.isfile(self.path):
            try:
                for line in open(self.path):
                    entry = json.loads(line)
                    head = entry.get("chain", head)
            except Exception:
                pass
        return head

    def append(self, event_type, detail=None):
        with self._lock:
            entry = {"time": time.time(), "type": event_type,
                     "detail": detail or {}}
            payload = json.dumps(entry, sort_keys=True, default=str)
            chain = hashlib.sha256(f"{self._head}|{payload}".encode()).hexdigest()
            entry["chain"] = chain
            self._head = chain
            if self.path:
                os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
                with open(self.path, "a") as fh:
                    fh.write(json.dumps(entry, default=str) + "\n")
            return entry

    @property
    def head(self):
        return self._head


def verify_audit_log(path):
    """Recompute the chain. Returns (ok, entries, errors)."""
    errors, entries = [], []
    head = hashlib.sha256(AUDIT_SEED.encode()).hexdigest()
    if not os.path.isfile(path):
        return False, [], ["audit log missing"]
    for i, line in enumerate(open(path), 1):
        try:
            entry = json.loads(line)
        except Exception:
            errors.append(f"line {i}: invalid JSON")
            continue
        entries.append(entry)
        payload = json.dumps({k: v for k, v in entry.items() if k != "chain"},
                             sort_keys=True, default=str)
        expected = hashlib.sha256(f"{head}|{payload}".encode()).hexdigest()
        if expected != entry.get("chain"):
            errors.append(f"line {i}: chain mismatch")
        head = entry.get("chain", head)
    return (not errors), entries, errors


# --------------------------------------------------------------------------
# Encrypted credential store (test-account profiles at rest)
# --------------------------------------------------------------------------
import base64 as _base64
import hmac as _hmac


def create_keyfile(path):
    """Create a 32-byte local keyfile (0600). Returns path."""
    key = secrets.token_bytes(32)
    with open(path, "wb") as fh:
        fh.write(key)
    os.chmod(path, 0o600)
    return path


def _keystream(key, nonce, length):
    out, counter = b"", 0
    while len(out) < length:
        out += _hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        counter += 1
    return out[:length]


def save_credentials(path, keyfile, auth):
    """Encrypt an auth profile JSON to disk (HMAC stream + encrypt-then-MAC)."""
    key = open(keyfile, "rb").read()
    if len(key) != 32:
        raise ValueError("keyfile must contain exactly 32 bytes")
    plaintext = json.dumps(auth, sort_keys=True).encode()
    nonce = secrets.token_bytes(16)
    stream = _keystream(key, nonce, len(plaintext))
    ciphertext = bytes(p ^ s for p, s in zip(plaintext, stream))
    tag = _hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    blob = {"format": "aegisops-creds-v1",
            "nonce": _base64.b64encode(nonce).decode(),
            "ciphertext": _base64.b64encode(ciphertext).decode(),
            "tag": _base64.b64encode(tag).decode()}
    with open(path, "w") as fh:
        json.dump(blob, fh, indent=2)
    os.chmod(path, 0o600)
    return path


def load_credentials(path, keyfile):
    """Decrypt an auth profile; raises ValueError on tamper/wrong key."""
    key = open(keyfile, "rb").read()
    blob = json.load(open(path))
    nonce = _base64.b64decode(blob["nonce"])
    ciphertext = _base64.b64decode(blob["ciphertext"])
    tag = _base64.b64decode(blob["tag"])
    expected = _hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    if not _hmac.compare_digest(expected, tag):
        raise ValueError("credential store integrity check failed (tampered or wrong key)")
    stream = _keystream(key, nonce, len(ciphertext))
    plaintext = bytes(c ^ s for c, s in zip(ciphertext, stream))
    return json.loads(plaintext.decode())


# --------------------------------------------------------------------------
# Kill switch
# --------------------------------------------------------------------------
class KillSwitch:
    """Halt probing mid-run: threading.Event or a kill file on disk."""

    def __init__(self, kill_file=None):
        self.event = threading.Event()
        self.kill_file = kill_file

    def stop(self):
        self.event.set()

    def triggered(self):
        if self.event.is_set():
            return True
        if self.kill_file and os.path.isfile(self.kill_file):
            return True
        return False

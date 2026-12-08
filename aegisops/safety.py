"""Safety & trust infrastructure (v10): safe to run against production
estates you own.

- Domain-ownership verification: DNS TXT token OR /.well-known token
  file. Active probing can require a verified target.
- Scope allowlist: targets outside the allowlist are refused BEFORE any
  probe traffic.
- Per-target rate limiting: token-bucket limiter enforced in the HTTP
  transport, so every probe inherits it.
- Append-only hash-chained audit log: every run/probe/alert event is
  chained (sha256); tampering breaks verification. v14 adds HMAC-signed
  checkpoints (separate audit key) so a file owner who rewrites and
  recomputes the whole chain is still detected by a key holder.
- Kill switch: a stop event (or kill file) halts probing mid-run.
- Credential storage (v14): authenticated encryption (AES-256-GCM via
  the `cryptography` package when available; a vendored, RFC 8439
  test-vector-verified ChaCha20-Poly1305 fallback otherwise) with
  HKDF key separation. The v10 HMAC-XOR format remains decryptable and
  migrates to v2 on read.

These are selling points, not afterthoughts: automated scanning lives
or dies on trust.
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
    # v14: route through the policy transport (pinned IP, redirect
    # revalidation). The DoH endpoint is a fixed public host, so a
    # plain public-only policy applies regardless of any run policy.
    from . import tools as _tools
    from .netpolicy import NetPolicy
    with _tools.netpolicy_context(NetPolicy()):
        r, _unverified = _tools._open_with_tls_retry(req, 10)
        with r:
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
            # v14: policy transport, no redirects (a well-known file
            # must be served directly). Destination-class policy:
            # metadata/private/link-local always blocked; loopback
            # allowed only for an explicit loopback lab target (the
            # authz gate has already scoped this target).
            from . import tools as _tools
            from .netpolicy import NetPolicy, _env_flag
            host = (urlparse(base_url).hostname or "").lower()
            policy = NetPolicy(
                allow_loopback_lab=host in ("127.0.0.1", "localhost", "::1")
                or _env_flag("AEGISOPS_ALLOW_LOOPBACK_LAB"),
                allow_private_lab=_env_flag("AEGISOPS_ALLOW_PRIVATE_LAB"))
            with _tools.netpolicy_context(policy):
                r, _unverified = _tools._open_with_tls_retry(
                    req, 8, follow_redirects=False)
                with r:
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


def _checkpoint_sig(audit_key, head, count, ts):
    import hmac as _hmac_mod
    msg = f"aegisops-audit-checkpoint-v1|{head}|{count}|{ts}".encode()
    return _hmac_mod.new(audit_key, msg, hashlib.sha256).hexdigest()


def derive_audit_key(master_key):
    """Audit checkpoint key, HKDF-separated from the encryption key."""
    return _hkdf_sha256(master_key, salt=b"aegisops-v2",
                        info=b"audit-checkpoint", length=32)


def audit_key_from_keyfile(keyfile):
    return derive_audit_key(_read_master_key(keyfile))


class AuditLog:
    """JSONL append-only log; each entry chains sha256(prev|entry).

    v14: pass ``checkpoint_key`` (bytes, e.g. ``audit_key_from_keyfile``)
    to maintain an HMAC-signed checkpoint file next to the log
    (``<path>.checkpoint.json`` by default). The checkpoint binds the
    chain head + entry count + timestamp under a key the log writer
    need not hold in the same place as the file, so rewriting the log
    and recomputing the chain (possible for any file owner) fails
    checkpoint verification. Without a key, behavior is the v10 chain
    only — honestly weaker, and ``verify_audit_log`` says so via the
    checkpoint checks being skipped.
    """

    def __init__(self, path, checkpoint_key=None, checkpoint_path=None):
        self.path = path
        self._lock = threading.Lock()
        self._checkpoint_key = checkpoint_key
        self.checkpoint_path = checkpoint_path or (
            (path + ".checkpoint.json") if path else None)
        self._head, self._count = self._read_head()

    def _read_head(self):
        head = hashlib.sha256(AUDIT_SEED.encode()).hexdigest()
        count = 0
        if self.path and os.path.isfile(self.path):
            try:
                for line in open(self.path):
                    entry = json.loads(line)
                    head = entry.get("chain", head)
                    count += 1
            except Exception:
                pass
        return head, count

    def append(self, event_type, detail=None):
        with self._lock:
            entry = {"time": time.time(), "type": event_type,
                     "detail": detail or {}}
            payload = json.dumps(entry, sort_keys=True, default=str)
            chain = hashlib.sha256(f"{self._head}|{payload}".encode()).hexdigest()
            entry["chain"] = chain
            self._head = chain
            self._count += 1
            if self.path:
                os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
                with open(self.path, "a") as fh:
                    fh.write(json.dumps(entry, default=str) + "\n")
                if self._checkpoint_key is not None:
                    self._write_checkpoint_locked()
            return entry

    def _write_checkpoint_locked(self):
        ts = time.time()
        checkpoint = {
            "format": "aegisops-audit-checkpoint-v1",
            "head": self._head, "count": self._count, "time": ts,
            "sig": _checkpoint_sig(self._checkpoint_key, self._head,
                                   self._count, ts),
        }
        tmp = self.checkpoint_path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(checkpoint, fh, indent=2)
        os.replace(tmp, self.checkpoint_path)
        return checkpoint

    def write_checkpoint(self):
        """Write a signed checkpoint for the current head (key required)."""
        if self._checkpoint_key is None or not self.checkpoint_path:
            raise ValueError("checkpoint_key required to sign checkpoints")
        with self._lock:
            return self._write_checkpoint_locked()

    @property
    def head(self):
        return self._head

    @property
    def count(self):
        return self._count


def verify_audit_checkpoint(path, checkpoint_key, checkpoint_path=None):
    """Verify the signed checkpoint against the log at ``path``.

    Returns (ok, errors). Detects: forged/unsigned checkpoint, chain
    rewrite (head at checkpoint count differs), and truncation
    (fewer entries than the checkpoint count).
    """
    import hmac as _hmac_mod
    checkpoint_path = checkpoint_path or (path + ".checkpoint.json")
    if not os.path.isfile(checkpoint_path):
        return False, ["audit checkpoint missing"]
    try:
        checkpoint = json.load(open(checkpoint_path))
    except Exception:
        return False, ["audit checkpoint unreadable"]
    errors = []
    expected_sig = _checkpoint_sig(checkpoint_key, checkpoint.get("head", ""),
                                   checkpoint.get("count", -1),
                                   checkpoint.get("time", ""))
    if not _hmac_mod.compare_digest(expected_sig, checkpoint.get("sig", "")):
        errors.append("checkpoint signature invalid")
        return False, errors
    ok, entries, chain_errors = verify_audit_log(path)
    if chain_errors:
        errors.extend(chain_errors)
    count = checkpoint.get("count", 0)
    if len(entries) < count:
        errors.append(
            f"audit log truncated: {len(entries)} entries < checkpoint count {count}")
    elif count > 0:
        head_at_count = entries[count - 1].get("chain")
        if head_at_count != checkpoint.get("head"):
            errors.append("chain head at checkpoint count mismatch (log rewritten?)")
    elif checkpoint.get("head") != hashlib.sha256(AUDIT_SEED.encode()).hexdigest():
        errors.append("checkpoint head mismatch for empty log")
    return (not errors), errors


def verify_audit_log(path, checkpoint_key=None, checkpoint_path=None):
    """Recompute the chain. Returns (ok, entries, errors).

    With ``checkpoint_key``, also verifies the signed checkpoint, which
    is what detects a full rewrite-and-recompute by the file owner.
    """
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
    if checkpoint_key is not None:
        _ok, cp_errors = verify_audit_checkpoint(path, checkpoint_key,
                                                 checkpoint_path)
        # Avoid duplicating chain errors already reported above.
        errors.extend(e for e in cp_errors if e not in errors)
    return (not errors), entries, errors


# --------------------------------------------------------------------------
# Encrypted credential store (test-account profiles at rest)
#
# v14 (reviewer finding, verified): v10 used a custom HMAC-XOR keystream
# with the SAME key for encryption and MAC. v14 replaces it with real
# authenticated encryption and HKDF key separation:
#   master key (32-byte keyfile, secrets.token_bytes)
#     |- HKDF info=b"credential-encryption" -> AEAD key
#     '- HKDF info=b"audit-checkpoint"      -> audit HMAC key
# AEAD: AES-256-GCM via the `cryptography` package when importable
# (declared in requirements.txt; verified installable). When it is not
# importable (zero-dependency local runs), a vendored ChaCha20-Poly1305
# implementation is used; it is verified against the RFC 8439 AEAD test
# vector in tests/test_v14_crypto.py. The envelope records the algorithm
# so either implementation can decrypt the other's output only via the
# matching algorithm — AES-GCM blobs require `cryptography`, ChaCha
# blobs decrypt anywhere. Legacy v1 blobs (HMAC-XOR) remain decryptable
# and migrate to v2 on read.
# --------------------------------------------------------------------------
import base64 as _base64
import hmac as _hmac

CREDS_FORMAT_V2 = "aegisops-creds-v2"
_CREDS_AAD = b"aegisops-creds-v2"

try:  # pragma: no cover - depends on environment
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
    _HAS_CRYPTOGRAPHY = True
except Exception:  # pragma: no cover
    _AESGCM = None  # type: ignore[assignment,misc]
    _HAS_CRYPTOGRAPHY = False


def _hkdf_sha256(ikm, salt, info, length=32):
    """RFC 5869 HKDF-SHA256 (stdlib hmac/hashlib)."""
    prk = _hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = _hmac.new(prk, block + info + bytes([counter]),
                          hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def create_keyfile(path):
    """Create a 32-byte local master keyfile (0600). Returns path."""
    key = secrets.token_bytes(32)
    with open(path, "wb") as fh:
        fh.write(key)
    os.chmod(path, 0o600)
    return path


def _read_master_key(keyfile):
    key = open(keyfile, "rb").read()
    if len(key) != 32:
        raise ValueError("keyfile must contain exactly 32 bytes")
    return key


def _encryption_key(master_key):
    return _hkdf_sha256(master_key, salt=b"aegisops-v2",
                        info=b"credential-encryption", length=32)


# --- Vendored ChaCha20-Poly1305 (RFC 8439) fallback -----------------------
def _rotl32(v, c):
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _quarter_round(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = _rotl32(x[b] ^ x[c], 7)


def _chacha20_block(key, counter, nonce):
    consts = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
    kw = [int.from_bytes(key[i:i + 4], "little") for i in range(0, 32, 4)]
    nw = [int.from_bytes(nonce[i:i + 4], "little") for i in range(0, 12, 4)]
    state = consts + kw + [counter] + nw
    work = list(state)
    for _ in range(10):
        _quarter_round(work, 0, 4, 8, 12); _quarter_round(work, 1, 5, 9, 13)
        _quarter_round(work, 2, 6, 10, 14); _quarter_round(work, 3, 7, 11, 15)
        _quarter_round(work, 0, 5, 10, 15); _quarter_round(work, 1, 6, 11, 12)
        _quarter_round(work, 2, 7, 8, 13); _quarter_round(work, 3, 4, 9, 14)
    out = b""
    for i in range(16):
        out += ((work[i] + state[i]) & 0xFFFFFFFF).to_bytes(4, "little")
    return out


def _chacha20_xor(key, counter, nonce, data):
    out = b""
    for i in range(0, len(data), 64):
        block = _chacha20_block(key, counter, nonce)
        chunk = data[i:i + 64]
        out += bytes(c ^ k for c, k in zip(chunk, block))
        counter += 1
    return out


def _poly1305_mac(msg, key):
    r = int.from_bytes(key[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        chunk = msg[i:i + 16]
        n = int.from_bytes(chunk, "little") + (1 << (8 * len(chunk)))
        acc = ((acc + n) * r) % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


def _pad16(data):
    return b"\x00" * ((16 - len(data) % 16) % 16)


def _chacha20poly1305_encrypt(key, nonce, plaintext, aad):
    otk = _chacha20_block(key, 0, nonce)[:32]
    ciphertext = _chacha20_xor(key, 1, nonce, plaintext)
    mac_data = (aad + _pad16(aad) + ciphertext + _pad16(ciphertext)
                + len(aad).to_bytes(8, "little")
                + len(ciphertext).to_bytes(8, "little"))
    return ciphertext + _poly1305_mac(mac_data, otk)


def _chacha20poly1305_decrypt(key, nonce, ciphertext_and_tag, aad):
    if len(ciphertext_and_tag) < 16:
        raise ValueError("credential store integrity check failed (truncated)")
    ciphertext, tag = ciphertext_and_tag[:-16], ciphertext_and_tag[-16:]
    otk = _chacha20_block(key, 0, nonce)[:32]
    mac_data = (aad + _pad16(aad) + ciphertext + _pad16(ciphertext)
                + len(aad).to_bytes(8, "little")
                + len(ciphertext).to_bytes(8, "little"))
    if not _hmac.compare_digest(_poly1305_mac(mac_data, otk), tag):
        raise ValueError("credential store integrity check failed (tampered or wrong key)")
    return _chacha20_xor(key, 1, nonce, ciphertext)


def _aead_encrypt(key, nonce, plaintext, aad, prefer=None):
    """Returns (alg, ciphertext+tag). prefer='chacha20-poly1305' forces
    the vendored path (tests); default prefers AES-256-GCM."""
    if prefer != "chacha20-poly1305" and _HAS_CRYPTOGRAPHY:
        return "aes-256-gcm", _AESGCM(key).encrypt(nonce, plaintext, aad)
    return "chacha20-poly1305", _chacha20poly1305_encrypt(key, nonce, plaintext, aad)


def _aead_decrypt(alg, key, nonce, ciphertext_and_tag, aad):
    if alg == "aes-256-gcm":
        if not _HAS_CRYPTOGRAPHY:
            raise ValueError(
                "credential blob uses AES-256-GCM but the `cryptography` "
                "package is not installed; install requirements.txt")
        try:
            return _AESGCM(key).decrypt(nonce, ciphertext_and_tag, aad)
        except Exception:
            raise ValueError(
                "credential store integrity check failed (tampered or wrong key)")
    if alg == "chacha20-poly1305":
        return _chacha20poly1305_decrypt(key, nonce, ciphertext_and_tag, aad)
    raise ValueError(f"unknown credential envelope algorithm: {alg!r}")


def save_credentials(path, keyfile, auth):
    """Encrypt an auth profile JSON to disk (v2 AEAD envelope, 0600)."""
    master = _read_master_key(keyfile)
    key = _encryption_key(master)
    plaintext = json.dumps(auth, sort_keys=True).encode()
    nonce = secrets.token_bytes(12)
    alg, ciphertext = _aead_encrypt(key, nonce, plaintext, _CREDS_AAD)
    blob = {"format": CREDS_FORMAT_V2, "alg": alg,
            "kid": hashlib.sha256(master).hexdigest()[:16],
            "nonce": _base64.b64encode(nonce).decode(),
            "ciphertext": _base64.b64encode(ciphertext).decode()}
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(blob, fh, indent=2)
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    return path


# --- Legacy v1 (HMAC-XOR) decrypt-only path, for migration -----------------
def _keystream(key, nonce, length):
    """LEGACY v1 only. Do not use for new encryption."""
    out, counter = b"", 0
    while len(out) < length:
        out += _hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        counter += 1
    return out[:length]


def _load_credentials_v1(blob, key):
    nonce = _base64.b64decode(blob["nonce"])
    ciphertext = _base64.b64decode(blob["ciphertext"])
    tag = _base64.b64decode(blob["tag"])
    expected = _hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    if not _hmac.compare_digest(expected, tag):
        raise ValueError("credential store integrity check failed (tampered or wrong key)")
    stream = _keystream(key, nonce, len(ciphertext))
    plaintext = bytes(c ^ s for c, s in zip(ciphertext, stream))
    return json.loads(plaintext.decode())


def load_credentials(path, keyfile, migrate=True):
    """Decrypt an auth profile; raises ValueError on tamper/wrong key.

    Legacy v1 blobs decrypt via the old HMAC-XOR path and, when
    ``migrate`` is true (default), are re-encrypted in place as v2 so
    stored credentials keep working while the weak format drains away.
    """
    master = _read_master_key(keyfile)
    blob = json.load(open(path))
    fmt = blob.get("format", "")
    if fmt == "aegisops-creds-v1":
        auth = _load_credentials_v1(blob, master)
        if migrate:
            save_credentials(path, keyfile, auth)
        return auth
    if fmt != CREDS_FORMAT_V2:
        raise ValueError(f"unknown credential store format: {fmt!r}")
    nonce = _base64.b64decode(blob["nonce"])
    ciphertext = _base64.b64decode(blob["ciphertext"])
    plaintext = _aead_decrypt(blob.get("alg", ""), _encryption_key(master),
                              nonce, ciphertext, _CREDS_AAD)
    return json.loads(plaintext.decode())


def rotate_credentials(path, old_keyfile, new_keyfile):
    """Re-encrypt stored credentials from the old keyfile to a new one.

    The new keyfile must already exist (``create_keyfile``). Returns
    path. Decryptability is preserved across the rotation; the old
    keyfile no longer opens the store afterwards.
    """
    auth = load_credentials(path, old_keyfile, migrate=False)
    save_credentials(path, new_keyfile, auth)
    return path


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

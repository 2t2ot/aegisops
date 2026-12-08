# ADR-002: Cryptography — AEAD credential storage and signed audit checkpoints

Status: Accepted (v14, PR-3)

## Context

v10–v13 stored test-account credentials with a custom HMAC-XOR
keystream plus encrypt-then-MAC, using the *same* key for encryption
and MAC. The construction was not obviously broken, but "custom
crypto with no key separation" is exactly what a security product
must not ship: it invites subtle misuse (nonce reuse across saves was
avoided only by random 16-byte nonces), has no algorithm agility, and
fails review on sight. Separately, the audit log's hash chain proved
integrity only against naive edits: anyone who can write the file can
rewrite history and recompute the chain, and verification passed.

## Decision

### Credential storage

- **AEAD only.** New saves use a versioned envelope
  (`aegisops-creds-v2`) recording the algorithm:
  - **AES-256-GCM** via the `cryptography` package when importable
    (declared in `requirements.txt`; install verified in the build
    environment).
  - **ChaCha20-Poly1305** vendored fallback (pure Python, RFC 8439)
    when `cryptography` is absent, so zero-dependency local runs keep
    working. The fallback is verified against the RFC 8439 AEAD test
    vector in `tests/test_v14_crypto.py`; AES-GCM blobs honestly
    require the package to decrypt.
- **Key separation via HKDF-SHA256** (RFC 5869, test-vector checked):
  the 32-byte master keyfile derives an encryption key
  (`info=b"credential-encryption"`) and an audit key
  (`info=b"audit-checkpoint"`) independently. Compromise of one
  derived key does not yield the other.
- **Key generation** stays `secrets.token_bytes(32)`, keyfile and
  store written `0600`, store writes are atomic (tmp + replace).
- **Migration**: legacy v1 blobs decrypt via the old path and are
  re-encrypted as v2 on read (opt-out `migrate=False`).
  `rotate_credentials()` re-encrypts a store under a new keyfile.
- Tamper or wrong key raises `ValueError` on both algorithms; AAD
  binds ciphertexts to the v2 envelope format.

### Audit log

- Keep the sha256 hash chain (cheap, offline-verifiable), and add
  **HMAC-signed checkpoints**: after each append (when a checkpoint
  key is configured), a separate checkpoint file records
  `{head, count, time, sig}` with the HKDF-separated audit key.
- `verify_audit_log(path, checkpoint_key=...)` /
  `verify_audit_checkpoint(...)` detect: forged signatures,
  rewrite-and-recompute (head at checkpoint count differs), and
  truncation (fewer entries than checkpoint count). Tests prove the
  v13 weakness (chain-only verify passes a rewrite) and the v14
  detection.

## Consequences

- One new runtime dependency (`cryptography`), isolated behind a
  fallback so the stdlib-only story survives for local/demo use.
- Key custody is now the critical operational duty: master keyfile
  and store on the same disk means a full-disk attacker wins. The
  checkpoint design assumes the audit key can be held separately
  from the log file's writer in hosted deployments; locally it is a
  speed bump with teeth, not a vault.
- Algorithm agility is real but small: two AEADs, envelope-versioned.
  A future v3 (e.g. XChaCha20-Poly1305, or age/libsodium) slots into
  the same envelope shape.
- Rejected alternatives: keeping HMAC-XOR with separated keys (still
  custom crypto); Fernet (AES-CBC+HMAC, fine but GCM/ChaCha are
  better defaults and the envelope is ours anyway); mandatory
  `cryptography` with no fallback (breaks the zero-dependency local
  run that demos and benchmarks rely on).

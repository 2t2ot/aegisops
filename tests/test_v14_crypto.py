"""v14 cryptography: AEAD credential store, key separation, rotation,
legacy migration, and signed audit checkpoints."""
import base64
import hashlib
import hmac
import json
import os
import tempfile
import unittest

from aegisops import safety


def _write_v1_blob(path, keyfile, auth):
    """Craft a legacy v10 HMAC-XOR blob exactly as v10 save did."""
    key = open(keyfile, "rb").read()
    plaintext = json.dumps(auth, sort_keys=True).encode()
    nonce = b"\x01" * 16
    stream = safety._keystream(key, nonce, len(plaintext))
    ciphertext = bytes(p ^ s for p, s in zip(plaintext, stream))
    tag = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    blob = {"format": "aegisops-creds-v1",
            "nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(ciphertext).decode(),
            "tag": base64.b64encode(tag).decode()}
    json.dump(blob, open(path, "w"))


class VendoredPrimitiveVectorTests(unittest.TestCase):
    def test_chacha20poly1305_rfc8439_aead_vector(self):
        key = bytes.fromhex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        nonce = bytes.fromhex("070000004041424344454647")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        pt = (b"Ladies and Gentlemen of the class of '99: If I could offer "
              b"you only one tip for the future, sunscreen would be it.")
        ct = safety._chacha20poly1305_encrypt(key, nonce, pt, aad)
        self.assertEqual(
            ct.hex(),
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d"
            "63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b"
            "3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d"
            "7bc3ff4def08e4b7a9de576d26586cec64b6116"
            "1ae10b594f09e26a7e902ecbd0600691")
        self.assertEqual(safety._chacha20poly1305_decrypt(key, nonce, ct, aad), pt)

    def test_hkdf_rfc5869_case1(self):
        okm = safety._hkdf_sha256(bytes.fromhex("0b" * 22),
                                  bytes.fromhex("000102030405060708090a0b0c"),
                                  bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42)
        self.assertEqual(
            okm.hex(),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865")

    def test_key_separation_encryption_vs_audit(self):
        master = bytes(range(32))
        self.assertNotEqual(safety._encryption_key(master),
                            safety.derive_audit_key(master))
        self.assertNotEqual(safety._encryption_key(master), master)


class CredentialStoreV2Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.keyfile = os.path.join(self.tmp.name, "key.bin")
        self.store = os.path.join(self.tmp.name, "creds.json")
        safety.create_keyfile(self.keyfile)

    def tearDown(self):
        self.tmp.cleanup()

    def test_v2_envelope_and_roundtrip(self):
        auth = {"username": "alice", "password": "wonderland"}
        safety.save_credentials(self.store, self.keyfile, auth)
        blob = json.load(open(self.store))
        self.assertEqual(blob["format"], "aegisops-creds-v2")
        self.assertIn(blob["alg"], ("aes-256-gcm", "chacha20-poly1305"))
        if safety._HAS_CRYPTOGRAPHY:
            self.assertEqual(blob["alg"], "aes-256-gcm")
        self.assertNotIn("wonderland", open(self.store).read())
        self.assertEqual(safety.load_credentials(self.store, self.keyfile), auth)

    def test_chacha_fallback_roundtrip_and_cross_decrypt(self):
        # Force the vendored path; decrypt must work via envelope alg.
        key = safety._encryption_key(safety._read_master_key(self.keyfile))
        nonce = b"\x02" * 12
        alg, ct = safety._aead_encrypt(key, nonce, b"hello", safety._CREDS_AAD,
                                       prefer="chacha20-poly1305")
        self.assertEqual(alg, "chacha20-poly1305")
        self.assertEqual(
            safety._aead_decrypt(alg, key, nonce, ct, safety._CREDS_AAD), b"hello")

    def test_tampered_v2_rejected(self):
        safety.save_credentials(self.store, self.keyfile, {"password": "x"})
        blob = json.load(open(self.store))
        raw = bytearray(base64.b64decode(blob["ciphertext"]))
        raw[0] ^= 1
        blob["ciphertext"] = base64.b64encode(bytes(raw)).decode()
        json.dump(blob, open(self.store, "w"))
        with self.assertRaises(ValueError):
            safety.load_credentials(self.store, self.keyfile)

    def test_wrong_key_rejected_v2(self):
        safety.save_credentials(self.store, self.keyfile, {"password": "x"})
        other = os.path.join(self.tmp.name, "other.bin")
        safety.create_keyfile(other)
        with self.assertRaises(ValueError):
            safety.load_credentials(self.store, other)

    def test_legacy_v1_decrypts_and_migrates_on_read(self):
        auth = {"username": "bob", "password": "builder"}
        _write_v1_blob(self.store, self.keyfile, auth)
        self.assertEqual(safety.load_credentials(self.store, self.keyfile), auth)
        blob = json.load(open(self.store))
        self.assertEqual(blob["format"], "aegisops-creds-v2")
        self.assertEqual(safety.load_credentials(self.store, self.keyfile), auth)

    def test_legacy_v1_no_migrate_when_disabled(self):
        _write_v1_blob(self.store, self.keyfile, {"password": "x"})
        safety.load_credentials(self.store, self.keyfile, migrate=False)
        self.assertEqual(json.load(open(self.store))["format"], "aegisops-creds-v1")

    def test_rotation_preserves_decryptability(self):
        auth = {"username": "alice", "password": "wonderland"}
        safety.save_credentials(self.store, self.keyfile, auth)
        new_keyfile = os.path.join(self.tmp.name, "key2.bin")
        safety.create_keyfile(new_keyfile)
        safety.rotate_credentials(self.store, self.keyfile, new_keyfile)
        self.assertEqual(safety.load_credentials(self.store, new_keyfile), auth)
        with self.assertRaises(ValueError):
            safety.load_credentials(self.store, self.keyfile)

    def test_rotation_from_legacy(self):
        _write_v1_blob(self.store, self.keyfile, {"password": "legacy"})
        new_keyfile = os.path.join(self.tmp.name, "key2.bin")
        safety.create_keyfile(new_keyfile)
        safety.rotate_credentials(self.store, self.keyfile, new_keyfile)
        self.assertEqual(safety.load_credentials(self.store, new_keyfile),
                         {"password": "legacy"})


class AuditCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "audit.jsonl")
        self.keyfile = os.path.join(self.tmp.name, "key.bin")
        safety.create_keyfile(self.keyfile)
        self.audit_key = safety.audit_key_from_keyfile(self.keyfile)

    def tearDown(self):
        self.tmp.cleanup()

    def _log(self):
        log = safety.AuditLog(self.path, checkpoint_key=self.audit_key)
        log.append("run_start", {"targets": ["http://x.example"]})
        log.append("run_complete", {"score": 42})
        return log

    def _rewrite_chain(self, mutate):
        entries = [json.loads(l) for l in open(self.path)]
        mutate(entries)
        head = hashlib.sha256(safety.AUDIT_SEED.encode()).hexdigest()
        for e in entries:
            payload = json.dumps({k: v for k, v in e.items() if k != "chain"},
                                 sort_keys=True, default=str)
            e["chain"] = hashlib.sha256(f"{head}|{payload}".encode()).hexdigest()
            head = e["chain"]
        with open(self.path, "w") as fh:
            for e in entries:
                fh.write(json.dumps(e) + "\n")

    def test_checkpoint_written_and_verifies(self):
        self._log()
        self.assertTrue(os.path.isfile(self.path + ".checkpoint.json"))
        ok, entries, errors = safety.verify_audit_log(
            self.path, checkpoint_key=self.audit_key)
        self.assertTrue(ok, errors)
        self.assertEqual(len(entries), 2)

    def test_plain_tamper_fails_chain_verify(self):
        self._log()
        lines = open(self.path).read().replace('"score": 42', '"score": 100')
        open(self.path, "w").write(lines)
        ok, _e, errors = safety.verify_audit_log(self.path)
        self.assertFalse(ok)
        self.assertTrue(errors)

    def test_rewrite_and_recompute_defeats_chain_but_not_checkpoint(self):
        # The v10 weakness: file owner rewrites history and recomputes
        # the chain; chain-only verification passes, checkpoint fails.
        self._log()
        self._rewrite_chain(lambda es: es[1].update({"detail": {"score": 100}}))
        chain_ok, _e, _err = safety.verify_audit_log(self.path)
        self.assertTrue(chain_ok)
        ok, _e, errors = safety.verify_audit_log(
            self.path, checkpoint_key=self.audit_key)
        self.assertFalse(ok)
        self.assertTrue(any("checkpoint" in e or "rewritten" in e for e in errors))

    def test_truncation_detected_by_checkpoint(self):
        self._log()
        lines = open(self.path).readlines()
        open(self.path, "w").writelines(lines[:1])
        ok, errors = safety.verify_audit_checkpoint(self.path, self.audit_key)
        self.assertFalse(ok)
        self.assertTrue(any("truncated" in e for e in errors))

    def test_wrong_checkpoint_key_rejected(self):
        self._log()
        ok, errors = safety.verify_audit_checkpoint(self.path, b"\x00" * 32)
        self.assertFalse(ok)
        self.assertTrue(any("signature" in e for e in errors))

    def test_checkpoint_survives_append_after_reopen(self):
        self._log()
        log2 = safety.AuditLog(self.path, checkpoint_key=self.audit_key)
        log2.append("later", {})
        ok, entries, errors = safety.verify_audit_log(
            self.path, checkpoint_key=self.audit_key)
        self.assertTrue(ok, errors)
        self.assertEqual(len(entries), 3)


if __name__ == "__main__":
    unittest.main()

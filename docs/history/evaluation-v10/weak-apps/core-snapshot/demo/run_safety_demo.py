"""Safety & trust proof: ownership (both paths), scope refusal, rate
limiting, hash-chained audit log (+tamper detection), kill switch,
encrypted credential store. Receipt: safety-receipt.json."""
import json
import os
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from demo.target_server import WeakHandler
from aegisops.agent import AegisAgent
from aegisops import safety

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOKEN = "aegisops-verify=demo-token-123"


class TokenHandler(WeakHandler):
    def do_GET(self):
        if self.path.split("?")[0] == "/.well-known/aegisops-verification.txt":
            self._send(200, TOKEN.encode())
            return
        super().do_GET()


def serve(handler, port):
    s = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def main():
    receipt = {}
    server = serve(TokenHandler, 8781)
    tmp = tempfile.mkdtemp(prefix="aegisops-safety-")
    try:
        # Ownership: well-known path (live local) + DNS path (stubbed resolver).
        ok_wk, method_wk = safety.verify_ownership("http://127.0.0.1:8781", TOKEN)
        ok_dns, method_dns = safety.verify_ownership(
            "http://shop.example", TOKEN, resolver=lambda host: [TOKEN])
        ok_bad, _ = safety.verify_ownership("http://127.0.0.1:8781", "aegisops-verify=wrong")
        receipt["ownership"] = {"well_known": [ok_wk, method_wk],
                                "dns_txt": [ok_dns, method_dns],
                                "wrong_token_rejected": not ok_bad}
        print("ownership well-known:", ok_wk, method_wk, "| dns:", ok_dns, method_dns,
              "| wrong token rejected:", not ok_bad)

        # Scope refusal before probing.
        try:
            AegisAgent(["http://127.0.0.1:8781"], scope=["example.com"],
                       log=lambda *_: None).run()
            receipt["scope_refusal"] = False
        except safety.ScopeError as e:
            receipt["scope_refusal"] = True
            print("scope refusal:", e)

        # Ownership gate: deep mode without token on non-loopback refused;
        # loopback with verified token runs.
        try:
            AegisAgent(["http://shop.example"], mode="deep",
                       ownership_token="aegisops-verify=wrong", log=lambda *_: None).run()
            receipt["ownership_gate"] = False
        except safety.ScopeError:
            receipt["ownership_gate"] = True
            print("ownership gate: unverified deep target refused")

        # Rate limiting: 3 rps limiter over 9 requests takes >= ~2s.
        limiter = safety.RateLimiter(rate_per_second=3.0, burst=1)
        t0 = time.monotonic()
        for _ in range(7):
            limiter.acquire("127.0.0.1")
        elapsed = time.monotonic() - t0
        receipt["rate_limit"] = {"requests": 7, "rate_rps": 3.0,
                                 "elapsed_s": round(elapsed, 2),
                                 "enforced": elapsed >= 1.8}
        print("rate limit elapsed:", round(elapsed, 2), "s for 7 acquires @3rps")

        # Audit log: chained, verifies, tamper detected.
        audit_path = os.path.join(tmp, "audit.jsonl")
        agent = AegisAgent(["http://127.0.0.1:8781"], mode="safe",
                           audit_log_path=audit_path, log=lambda *_: None, seed=42)
        agent.run()
        ok, entries, errors = safety.verify_audit_log(audit_path)
        lines = open(audit_path).read().splitlines()
        tampered = json.loads(lines[1])
        tampered["detail"] = {"probe": "forged"}
        lines[1] = json.dumps(tampered)
        open(audit_path, "w").write("\n".join(lines) + "\n")
        ok_after, _e, errors_after = safety.verify_audit_log(audit_path)
        receipt["audit_log"] = {"entries": len(entries), "verified": ok,
                                "tamper_detected": not ok_after,
                                "tamper_errors": errors_after[:2]}
        print("audit entries:", len(entries), "verified:", ok, "tamper detected:", not ok_after)

        # Kill switch: pre-triggered -> halted, no probes.
        ks = safety.KillSwitch()
        ks.stop()
        killed = AegisAgent(["http://127.0.0.1:8781"], kill_switch=ks,
                            log=lambda *_: None, seed=42).run()
        receipt["kill_switch"] = {"halted": killed["halted"],
                                  "findings": len(killed["findings"])}
        print("kill switch halted:", killed["halted"], "findings:", len(killed["findings"]))

        # Encrypted credential store round-trip + tamper rejection.
        keyfile = safety.create_keyfile(os.path.join(tmp, "key.bin"))
        creds_path = os.path.join(tmp, "creds.json")
        auth = {"username": "alice", "password": "wonderland"}
        safety.save_credentials(creds_path, keyfile, auth)
        loaded = safety.load_credentials(creds_path, keyfile)
        blob = json.load(open(creds_path))
        blob["ciphertext"] = blob["ciphertext"][:-4] + "AAAA"
        json.dump(blob, open(creds_path, "w"))
        tamper_rejected = False
        try:
            safety.load_credentials(creds_path, keyfile)
        except ValueError:
            tamper_rejected = True
        receipt["credential_store"] = {"roundtrip": loaded == auth,
                                       "tamper_rejected": tamper_rejected,
                                       "keyfile_mode": oct(os.stat(keyfile).st_mode)[-3:]}
        print("credential store roundtrip:", loaded == auth, "tamper rejected:", tamper_rejected)

        with open(os.path.join(ROOT, "safety-receipt.json"), "w") as fh:
            json.dump(receipt, fh, indent=2)
    finally:
        server.shutdown()


if __name__ == "__main__":
    main()

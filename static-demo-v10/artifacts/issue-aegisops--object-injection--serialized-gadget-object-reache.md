**Target:** http://127.0.0.1:8765/api/import-profile
**Severity:** high
**Evidence:** benign array import -> HTTP 200 (no canary); O:11:"AdminExport" payload -> HTTP 200 with AEGISOPS-OBJECT-INJECTION-CANARY
**Why it matters:** Deserializing attacker-controlled objects triggers magic methods (__wakeup/__unserialize) in gadget classes — property-oriented programming to file write or code execution.
**Fix:** Never deserialize untrusted serialized objects; accept JSON with a strict schema, and sign any serialized state that must round-trip.

_Filed autonomously by AegisOps; re-run to verify closure._

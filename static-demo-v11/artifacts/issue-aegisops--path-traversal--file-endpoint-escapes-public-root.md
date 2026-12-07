**Target:** http://127.0.0.1:8765/files?name=
**Severity:** high
**Evidence:** control public.txt -> HTTP 200; traversal canary returned via ../secret.txt; ..%2fsecret.txt; ....//secret.txt
**Why it matters:** Uncanonicalized file paths read arbitrary files (config, credentials, source) outside the web root.
**Fix:** Canonicalize the resolved path and require it to stay under the public root; serve an allowlist of basenames; reject .. and encoded separators.

_Filed autonomously by AegisOps; re-run to verify closure._

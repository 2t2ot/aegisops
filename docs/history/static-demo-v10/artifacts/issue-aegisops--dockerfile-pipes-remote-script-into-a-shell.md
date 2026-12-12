**Target:** Dockerfile
**Severity:** high
**Evidence:** RUN curl -sL https://example.com/install.sh | sh
**Why it matters:** curl|sh executes unpinned remote code at build time — a supply-chain compromise vector.
**Fix:** Download, verify (checksum/signature), then execute pinned installers.

_Filed autonomously by AegisOps; re-run to verify closure._

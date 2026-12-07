**Target:** Dockerfile
**Severity:** high
**Evidence:** no USER instruction
**Why it matters:** A container escape or app RCE lands as root inside the container, easing host breakout.
**Fix:** Add a non-root USER and drop capabilities at runtime.

_Filed autonomously by AegisOps; re-run to verify closure._

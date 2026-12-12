**Target:** Dockerfile
**Severity:** critical
**Evidence:** COPY .env /app/.env
**Why it matters:** Secrets baked into image layers are extractable by anyone who can pull the image.
**Fix:** Inject secrets at runtime (env/secret store); never COPY them into layers.

_Filed autonomously by AegisOps; re-run to verify closure._

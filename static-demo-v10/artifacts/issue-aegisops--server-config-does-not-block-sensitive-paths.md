**Target:** apache.conf
**Severity:** high
**Evidence:** apache config has no deny rule for: /.env, /.git/config, /.aws/credentials, /backup.sql
**Why it matters:** If these files ever land in the web root, nothing at the edge stops disclosure.
**Fix:** Add explicit deny rules for sensitive paths (defense in depth).

_Filed autonomously by AegisOps; re-run to verify closure._

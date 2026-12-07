**Target:** http://127.0.0.1:8765/greet?name=
**Severity:** high
**Evidence:** {{7*7}} rendered as 49 and {{8*8}} rendered as 64 (benign baseline has neither)
**Why it matters:** Template evaluation of user input escalates to sandbox escape and remote code execution in most engines.
**Fix:** Never render user input as a template; pass it as data with autoescaping on.

_Filed autonomously by AegisOps; re-run to verify closure._

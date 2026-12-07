**Target:** http://127.0.0.1:8765/api/coupons/redeem
**Severity:** high
**Evidence:** 8 concurrent redeems -> 8 x HTTP 200 (expected exactly 1)
**Why it matters:** Check-then-act without atomicity lets one single-use coupon (or balance, or seat) be spent many times.
**Fix:** Redeem atomically (conditional UPDATE ... WHERE used=0, or a lock/unique constraint); verify with a concurrent retest.

_Filed autonomously by AegisOps; re-run to verify closure._

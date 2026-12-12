# Case Study: Real Responsible Disclosures

AegisOps is built by a working security researcher (sableproof). The
disclosures below are real, published, and credited. Honesty rule: these
were found by the researcher; AegisOps detectors encode the same classes
and the same evidence discipline (differential proof, controls, reproducible
receipts), but we do **not** claim the tool autonomously found them.

| Advisory | Project | Severity | Outcome |
|---|---|---|---|
| GHSA-g2gx-9q2c-f477 | Algernon | Critical 9.4 | Accepted, fix shipped, retested clean |
| GHSA-r3vr-69wr-qp8c | sqlite-mcp-server | High 8.8 | Confirmed in 10 minutes, fix in v1.1.1 |
| GHSA-5qw9-qxg4-j436 | pinepaper | Medium 6.1 | Published with credit |
| GHSA-5jxc-7cp4-pjfg | Vue I18n | Medium 5.4 | Published with credit |

What transferred from disclosure work into the tool:

- **Evidence bar**: every AegisOps finding carries raw request/response +
  curl, because triagers reject what they cannot reproduce.
- **Controls**: normal path blocked, exploit succeeds — the same
  positive/negative control pair used in manual reports.
- **Honest severity**: scores recomputed mechanically from vectors;
  downgrades disclosed in-text rather than argued after the fact.
- **Retest after fix**: the verify loop exists because "fixed" claims
  without a re-probe are how regressions ship.

Next milestone (not yet done): a disclosure where AegisOps itself produces
the first evidence bundle end-to-end, published with the maintainer's
permission. Until then, this page claims exactly what the table shows.

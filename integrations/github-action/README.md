
## Verifier action (repo root)

The root `action.yml` is the Claude-loop round-1 verifier action: it runs
AegisOps per PR (passive/read-only by default), uploads SARIF to code
scanning, and posts the redacted proof bundle (`aegisops-proof.md`) as a
PR comment when one is produced. Access-control findings imported from
Semgrep/CodeQL/Snyk SARIF, Nuclei JSONL, or ZAP JSON are confirmed via
`aegisops.importers` (owner control + attacker request) before anything
is presented as confirmed.

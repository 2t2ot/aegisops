# AegisOps integrations

## GitHub Action (SARIF → code scanning)

Copy `integrations/github-action/` to `.github/actions/aegisops/` in
your repo, then use `integrations/github-action/example-workflow.yml`.
The action runs AegisOps, writes SARIF 2.1.0, and uploads it via
`github/codeql-action/upload-sarif` so findings land in GitHub code
scanning. Deep mode requires the ownership token secret
(`AEGISOPS_OWNERSHIP_TOKEN`); Safe Mode needs none.

## Jira (dry-run payloads today, posting with your creds)

```bash
python3 -m aegisops.agent https://your-site.example \
  --jira-out jira-payloads/ --jira-project SEC
```

Generates one validated Jira Cloud REST v3 create-issue payload per
finding (ADF description with evidence + reproduce command, priority
mapped from severity, `aegisops` labels). Payloads are schema-validated
locally (`aegisops.jira.validate_jira_payload`). To post for real:
`POST https://<your-domain>.atlassian.net/rest/api/3/issue` with your
Atlassian API token — credentials stay yours; AegisOps never stores them.

## REST API (SaaS server)

Auth: `X-Api-Key` header (per-tenant, hashed at rest).

| Endpoint | Purpose |
|---|---|
| `POST /api/tenants` | Create workspace → API key (shown once) |
| `POST /api/scan` (alias `/api/run`) | Run agent `{url, mode: safe|deep, ownership_token}` |
| `GET /api/findings?run_id=` | Findings for a run (default latest) |
| `POST /api/fix` | PR package for a run `{run_id}` → branch, patch, PR body |
| `POST /api/retest` | Verify closure `{run_id, target}` → verification comment |
| `POST /api/webhooks/deploy` | Auto-retest on deploy `{target}` |
| `GET /api/runs`, `/api/history`, `/api/alerts` | Runs, posture history, regression alerts |
| `POST /api/schedules` | Scheduled scans `{url, interval_seconds, webhook_url, email}` |
| `GET /api/agency/rollup` | Agency view: all clients, scores, worst findings |
| `POST /api/branding` | White-label `{name, logo_text, color}` |

## Deploy webhook (auto-retest on deploy)

Point your CI/CD deploy step at:

```http
POST /api/webhooks/deploy
X-Api-Key: ak_...
Content-Type: application/json

{"target": "https://staging.example.com"}
```

AegisOps retests the tenant's latest run for that target and stores a
verification comment artifact (closed / still open, before/after
scores, fix-survival). GitHub setup: repository Settings → Webhooks →
payload URL = your AegisOps server + `/api/webhooks/deploy`, content
type JSON; or call it from a GitHub Actions deploy job with `curl`.

## MCP server (Claude Code / Cursor)

```bash
python3 -m aegisops.mcp_server   # stdio JSON-RPC
```

Tools: `scan_target`, `get_findings`, `explain_finding`,
`generate_fix`, `retest`. Claude Code config:

```json
{"mcpServers": {"aegisops": {"command": "python3",
  "args": ["-m", "aegisops.mcp_server"], "cwd": "/path/to/aegisops"}}}
```

## Alerts

Scheduled runs compare against posture history and fire on
closed→reopened regressions + new critical/high findings:
Slack-compatible webhook payloads (POST to your `webhook_url`) and
ready-to-send email artifacts (`.eml` text stored with the alert;
SMTP sending is operator-configured).

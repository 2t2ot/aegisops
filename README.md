# 🛡 AegisOps — Autonomous Security-Posture Agent

**Security teams drown in scanner noise; small teams have no security team at all.**
AegisOps is an autonomous AI agent that continuously audits a web estate and closes
the loop by itself: it **perceives** (probes targets with real tools), **plans**
(ranks findings by severity × exposure), **acts** (generates remediation artifacts —
GitHub issue drafts, header-hardening snippets, tickets), and **verifies** (re-checks
after fixes and reports what actually closed).

**Live demo:** https://2t2ot.github.io/aegisops/
**Demo video:** https://youtu.be/9yM5YuBR6lo


## Why an agent, not another scanner
- **Closed loop:** scanners stop at a report. AegisOps files the fix and verifies it.
- **Prioritization with reasoning:** every finding carries evidence, impact, and a
  concrete fix — ranked by a transparent priority model (optional LLM re-ranking).
- **Zero-dependency core:** pure Python stdlib. Runs anywhere, no keys required.
  The LLM layer is an enhancement, never a single point of failure.

## What it checks today
- Security headers (CSP, HSTS, frame/MIME/referrer/permissions policies) + info leaks
- Publicly exposed sensitive files (`.env`, `.git/config`, backups, credentials…)
- TLS posture (expiry horizon, deprecated protocol versions)
- Dependency vulnerabilities via the free OSV API (npm `package.json`)

## Quickstart
```bash
# 1) start the intentionally weak demo target
python3 demo/target_server.py &
# 2) run the agent (CLI)
python3 -m aegisops.agent http://127.0.0.1:8765
# 3) or open the dashboard
python3 -m aegisops.server   # http://127.0.0.1:8790
# audit your own site + dependencies
python3 -m aegisops.agent https://your-site.example ./package.json
```

## Architecture
```
targets ─▶ PERCEIVE (tools.py: headers · exposed files · TLS · OSV deps)
        ─▶ PLAN     (dedupe + severity×exposure ranking; optional LLM re-rank)
        ─▶ ACT      (GitHub issue drafts · header snippets · tickets)
        ─▶ VERIFY   (re-perceive; report resolved vs still-open)
```
- `aegisops/agent.py` — agent loop + decision trace
- `aegisops/tools.py` — perception tools
- `aegisops/server.py` — dashboard UI + `/api/run`
- `demo/target_server.py` — weak demo target for the walkthrough
- `static-demo/index.html` — deployable static snapshot of a real run

## Hardening snippets (what the agent emits)
```nginx
add_header Content-Security-Policy "default-src 'self'" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Content-Type-Options nosniff always;
add_header X-Frame-Options DENY always;
add_header Referrer-Policy no-referrer always;
location ~ /\.(env|git) { deny all; }
```

## Roadmap
- Scheduled autonomous runs + drift alerts (Slack/Telegram/webhook)
- One-click PR generation for header/dependency fixes
- Authenticated checks (login flows, IDOR probes) behind explicit scope config
- Multi-tenant SaaS dashboard with per-team posture scores

## Built for
SLAY HACKS 2026 · Zyrelyx Global AI Hackathon — by ashly (GitHub: 2t2ot).

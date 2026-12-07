# AegisOps demo walkthrough — v7 script (~2:00)

Video design: animated walkthrough built from the real run screenshots.
Slow zoom + highlight sweep per segment, trace lines reveal progressively,
crossfades between segments. **No burned-in captions** — narration plus the
YouTube caption track (`aegisops-captions-v7.srt`) carry the words.

All numbers below come from `aegisops-report.json` produced by
`python3 demo/run_demo.py`: posture **13/100**, **26 findings**
(4 critical, 7 high, 8 medium, 7 low), **19 remediation artifacts**
(11 GitHub issue drafts), verify loop **21 resolved / 5 still open /
0 newly introduced**.

| Segment | On screen | Narration |
|---|---|---|
| 00 Title | AegisOps title card | "AegisOps. Autonomous Security-Posture Agent." |
| 01 Dashboard | `01-dashboard.png`, highlight sweeps score + summary | "Meet AegisOps, an autonomous security agent. Not another scanner: it finds, prioritizes, files the fix, and verifies closure." |
| 02 Target | `01-dashboard.png`, highlight on target URL + top findings | "We point it at a demo shop with real-world mistakes: exposed secrets, public source metadata, unsafe cookies, wildcard CORS, and no security headers." |
| 03 Trace | `02-agent-trace.png`, trace lines reveal one by one | "Watch the loop: perceive with real tools, plan by severity and exposure, act by generating remediation artifacts, then verify against the fixed deployment." |
| 04 Findings | `03-findings.png`, highlight sweeps the four critical rows | "Four criticals come first: an exposed environment file, Git configuration, server status, and actuator environment data. Every finding ships evidence, impact, and a concrete fix." |
| 05 Artifacts | `04-remediation-artifacts.png`, highlight on inventory + nginx block | "The agent drafts eleven GitHub issues, hardening snippets for nginx and Apache, and a prioritized fix plan with exact retest commands. A human approves. The agent does the legwork." |
| 06 OSV | `05-osv-audit.png`, highlight sweeps dependency rows | "It also audits dependencies against the live OSV database. Here it catches five known-vulnerable lodash and express advisories, ranked with the rest of the posture." |
| 07 Verify | `06-verify-loop.png`, highlight on resolved/still-open panels | "After fixes, AegisOps re-checks the deployment. Twenty-one findings resolved, five dependency findings still open because the packages did not change, and zero regressions introduced." |
| 08 Close | `07-architecture.png` + end card | "Posture score thirteen out of one hundred on the weak target, one hundred on the fixed web target. Next: scheduled drift alerts and one-click fix pull requests. AegisOps: security that runs itself." |

Build: `python3 build_video_v7.py` (Piper narration, loudnorm −14 LUFS,
AAC 48 kHz stereo, `aegisops-captions-v7.srt`). Preview gate: ashly approves
`preview/preview-v7-35-60.mp4` before any upload replaces the live v6.

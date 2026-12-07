# AegisOps demo walkthrough (2–4 min video script)

Recording setup: screen-record the dashboard at http://127.0.0.1:8790 with the
demo target on :8765. Voiceover can be TTS or silent captions (both hackathons
accept demo links; SLAY recommends 2–4 min video, Zyrelyx requires a demo video —
neither mandates on-camera narration).

| Time | On screen | Narration / caption |
|---|---|---|
| 0:00 | Dashboard landing | "Meet AegisOps — an autonomous security agent. Not another scanner: it finds, prioritizes, files the fix, and verifies closure." |
| 0:20 | Click "Run agent" on the demo shop | "We point it at a demo shop with real-world mistakes: an exposed .env file, a public .git folder, and no security headers." |
| 0:45 | Agent trace fills (PERCEIVE→PLAN→ACT) | "Watch the loop: perceive with real tools, plan by severity and exposure, act by generating remediation artifacts." |
| 1:15 | Findings list, criticals on top | "Two criticals first — secrets and source code publicly reachable. Every finding ships evidence, impact, and a concrete fix." |
| 1:45 | Remediation artifacts | "The agent drafts the GitHub issues and the exact header snippets. A human approves; the agent does the legwork." |
| 2:10 | CLI run with package.json (OSV) | "It also audits dependencies against the live OSV database — here it catches known-vulnerable lodash." |
| 2:35 | Verify loop output | "After fixes, AegisOps re-checks and reports what actually closed. The loop is the product." |
| 3:00 | Score + roadmap slide | "Posture score, drift alerts, one-click fix PRs next. AegisOps: security that runs itself." |

Fallback if recording slips: submit the static demo URL + this script's screenshots
(dashboard states are reproducible via `python3 -m aegisops.server`).

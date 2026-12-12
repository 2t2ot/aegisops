# Safety: what AegisOps sends, and what it never does

One page. If anything here contradicts the code, the code wins and this
page is a bug — please report it.

## Defaults

- **Report-only Action**: `dry-run: true` is the default. The GitHub
  Action scans and writes files + a job summary; it uploads nothing and
  comments nowhere until you set `dry-run: false`.
- **Read-only live targets**: write-class confirmation (POST/PUT/PATCH/
  DELETE) is refused against live targets; it runs only in a sandbox
  (a target you run yourself / disposable staging).
- **Passive first**: `--safe` sends only passive checks (headers,
  cookies, TLS, security.txt). Active/deep checks require ownership
  verification (DNS TXT or `/.well-known` token) or an explicit
  loopback-lab flag. Ownership proof is technical evidence of control,
  not legal authorization — only test what you are allowed to test.
- **Pre-seeded credentials only**: confirmation uses the owner/attacker
  accounts or bearer tokens *you* supply (`aegisops/credentials.py`).
  AegisOps never registers users, guesses credentials, or tries lists.

## What it sends

- HTTP requests to the target you named, rate-limited per target, inside
  the scope allowlist (checked before any probe traffic).
- Login requests with your supplied credentials, and authenticated
  requests as owner/attacker for the confirmation matrix.
- Nothing to third parties: no telemetry, no phone-home. The optional
  LLM layer receives only redacted finding+evidence JSON, and only if
  you configure it.

## What it never does

- Never scans a target outside the allowlist; private/metadata IPs are
  denied (metadata is never lifted by the lab opt-in).
- Never auto-merges, never opens PRs/issues on third-party repos, never
  contacts maintainers. Fix packages are drafts for a human.
- Never sends real-money transactions; never needs production
  credentials; secrets are redacted before hashing/logging/LLM use.
- Never guesses: findings are confirmed / suspected / clean /
  not-tested, with control + attack evidence or an explicit reason.

## Minimal token scopes

- GitHub Action: default `GITHUB_TOKEN` is enough. Dry-run needs no
  write permissions at all. With `dry-run: false`, SARIF upload needs
  `security-events: write`; the PR comment needs
  `pull-requests: write`. Grant nothing else.
- Bearer tokens for confirmation: use disposable staging accounts with
  the least privilege that can read their own objects. Never production
  admin tokens.

## Install

Zero runtime dependencies (Python 3.12 stdlib). Clean-room timing on
our VM (Dec 12, 2026): `python3 -m venv` 5.9s, `pip install .` 14.3s
(local build; PyPI publish pending trusted-publisher registration),
then `aegisops --help` works immediately.

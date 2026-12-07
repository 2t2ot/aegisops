# AegisOps plugin API

Extend AegisOps with custom probes — no fork required. A plugin is a
Python module in a plugins directory exposing `register(registry)`.

## Contract

```python
def check_my_probe(base_url):
    """Return a list of finding dicts (standard schema)."""
    return [{"check": "my-probe", "severity": "medium",
             "title": "...", "target": base_url,
             "evidence": "...", "why": "...", "fix": "..."}]

def register(registry):
    registry.register(
        "my-probe", check_my_probe,
        owasp="A05:2021 Security Misconfiguration",
        cwe="CWE-693 Protection Mechanism Failure",
        passive=True,          # safe for passive/Safe Mode runs
        auth=False,            # True = needs an auth profile
        description="What this probe proves")
```

- **Finding schema:** `check`, `severity` (`critical|high|medium|low|info`),
  `title`, `target`, `evidence`, `why`, `fix`. The agent adds OWASP/CWE
  (from registration), compliance mapping defaults, priority, and an
  evidence bundle automatically.
- **Transport:** use `aegisops.tools.http_get / http_request / http_send`
  so your probe inherits evidence recording, deterministic replay, and
  per-target rate limiting.
- **Crash isolation:** a raising probe becomes an honest `info` finding
  ("Plugin probe crashed") — it never takes down the run.
- **Load errors** are collected and reported, not raised.
- **Safety:** plugins run with the same scope/ownership/kill-switch
  gates as built-ins. Non-destructive probes only.

## Run it

```bash
python3 -m aegisops.agent https://your-site.example --plugins plugins/
```

## Shipped example

`plugins/server_banner.py` — Server-header version disclosure
(passive). Proof: `plugin-receipt.json` (fires on the weak shop;
crash-isolation demonstrated with a deliberately broken plugin).

## Rules for quality probes

1. Prove, don't guess: fire on canary/read-back evidence, not status
   codes alone.
2. Ship a silent case: your probe must stay silent on the fixed twin.
3. Keep evidence reproducible: the recorded exchange becomes the
   finding's curl bundle.

"""Run AegisAgent once against one loopback URL; write raw result JSON.

Usage: run_agent_once.py <url> <out.json> [auth-json]
Full active mode, seed 42, parallel=1 (deterministic, no probe interference),
no packages / no config dir / no plugins (runtime-probe evaluation only).
"""
import json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, ROOT)  # v11 eval: live aegisops core (not the v10 snapshot)
from aegisops.agent import AegisAgent

if __name__ == "__main__":
    url, out = sys.argv[1], sys.argv[2]
    auth = json.loads(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3] != "-" else None
    agent = AegisAgent([url], auth=auth, parallel=1, seed=42,
                       log=lambda *a: None)
    result = agent.run()
    result["evalMeta"] = {"url": url, "authProfile": bool(auth),
                          "parallel": 1, "seed": 42, "mode": "full-active"}
    with open(out, "w") as fh:
        json.dump(result, fh, indent=2)
    from collections import Counter
    counts = Counter(f["severity"] for f in result["findings"])
    print(f"score={result['score']} findings={len(result['findings'])} {dict(counts)}")
    for f in result["findings"]:
        print(f"  [{f['severity']}] {f['check']}: {f['title']}")

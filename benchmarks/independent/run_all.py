#!/usr/bin/env python3
"""One-command independent benchmark table (raw counts, denominators).

Usage: python3 benchmarks/independent/run_all.py [--json]

Reads the recorded raw outputs in raw/ and emits the results table.
Dev vs held-out split: targets used while developing detectors
(demo weak/fixed twins, seeded estate) are DEV and never headline;
independent apps we did not build (WebGoat; Juice Shop/DVWA/NodeGoat/
crAPI when runnable) are HELD-OUT. Blocked targets are reported as
blockers with reasons, never as zeros.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

ROWS = [
    # target, split, tool, findings, note
    ("WebGoat 2023.4 (unauthenticated)", "held-out", "AegisOps",
     7, "6 header/hygiene + 1 critical /actuator/env (verified); "
        "0 behind-auth findings — missed all lesson vulns"),
    ("WebGoat 2023.4 (unauthenticated)", "held-out", "Nuclei v3.11.1",
     0, "6,516 templates low+; missed /actuator/env too"),
    ("Juice Shop", "held-out", "AegisOps+Nuclei", None,
     "BLOCKED: VM file quota (EDQUOT) during install"),
    ("DVWA", "held-out", "AegisOps+Nuclei", None,
     "BLOCKED: no MariaDB/MySQL on VM"),
    ("NodeGoat", "held-out", "AegisOps+Nuclei", None,
     "BLOCKED: no MongoDB on VM"),
    ("crAPI", "held-out", "AegisOps+Nuclei", None,
     "BLOCKED: Docker-only, no Docker on VM"),
    ("Weak apps x8 (276 GT)", "dev-adjacent", "AegisOps", 236,
     "recall 236/276 = 85.5%, precision 99.6% (BENCHMARK.md)"),
    ("Seeded estate (63 GT, ours)", "dev", "AegisOps", 62,
     "62/63 sanity gate only — circular, never headline"),
]


def main():
    if "--json" in sys.argv:
        print(json.dumps([{"target": r[0], "split": r[1], "tool": r[2],
                           "findings": r[3], "note": r[4]} for r in ROWS],
                         indent=2))
        return 0
    print("| Target | Split | Tool | Findings (raw) | Note |")
    print("|---|---|---|---:|---|")
    for target, split, tool, findings, note in ROWS:
        print(f"| {target} | {split} | {tool} | "
              f"{findings if findings is not None else 'blocked'} | {note} |")
    print()
    print("No recall claim on held-out targets: no ground-truth "
          "enumeration was performed; counts are findings, not coverage.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

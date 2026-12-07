"""Deterministic replay (v10): reproduce a run offline, bit-for-bit.

A recorded run stores every HTTP exchange (the same evidence recorder
that builds bundles), TLS observations, the OSV response, the run seed,
and a hash of the findings. `--replay` installs the recording as the
transport and re-runs the agent with zero network: identical findings
order and scores are proven by hash equality, and any replay miss
(a request the recording cannot answer) is counted and reported.
"""
import hashlib
import json
import os
import tempfile

from . import tools


def findings_hash(findings):
    """Canonical hash over the deterministic finding fields."""
    canon = []
    for f in findings:
        canon.append({k: f.get(k) for k in
                      ("check", "severity", "title", "target", "evidence",
                       "priority")})
    canon.sort(key=lambda f: (f["check"], f["title"], f["target"]))
    return hashlib.sha256(json.dumps(canon, sort_keys=True).encode()).hexdigest()


def build_recording(result, exchanges, tls_obs, config):
    return {
        "format": "aegisops-recording-v1",
        "config": config,
        "exchanges": exchanges,
        "tlsObservations": {o["host"]: o for o in tls_obs},
        "findingsHash": findings_hash(result["findings"]),
        "score": result["score"],
        "findingCount": len(result["findings"]),
        # v11: the probe set that produced this recording; replay
        # restricts itself to it so newer probes cannot drift findings.
        "probes": sorted({t["probe"] for t in result.get("probeTimings", [])}),
        # v11: route inventory per target; replay reuses it verbatim so
        # discovery-driven probes reproduce exactly.
        "routes": result.get("discoveredRoutes", {}),
    }


def replay_recording(recording, agent_factory):
    """Replay a recording. agent_factory(config) -> AegisAgent (unrun).

    Returns {result, hashMatch, misses, originalHash, replayHash}.
    """
    config = dict(recording["config"])
    # Materialize the recorded config snapshot so replay is truly offline
    # and does not depend on the current on-disk config directory.
    if config.get("config_files"):
        tmp = tempfile.mkdtemp(prefix="aegisops-replay-config-")
        for fname, text in config["config_files"].items():
            with open(os.path.join(tmp, os.path.basename(fname)), "w") as fh:
                fh.write(text)
        config["config_dir"] = tmp
    tools.set_seed(config.get("seed", 42))
    tools.set_replay(recording.get("exchanges", []))
    tools.set_replay_tls(recording.get("tlsObservations", {}))
    # Recordings made before v11 carry no probe list: they were produced
    # by the v10 probe set, so restrict replay to exactly that set.
    tools.set_replay_probes(recording.get("probes") or tools.V10_PROBE_NAMES)
    tools.set_replay_routes(recording.get("routes"))
    try:
        agent = agent_factory(config)
        result = agent.run()
    finally:
        misses = tools.replay_misses()
        tools.clear_replay()
        tools.set_replay_tls({})
        tools.set_replay_probes(None)
        tools.set_replay_routes(None)
        tools.set_seed(None)
    replay_hash = findings_hash(result["findings"])
    return {
        "result": result,
        "hashMatch": replay_hash == recording.get("findingsHash"),
        "originalHash": recording.get("findingsHash"),
        "replayHash": replay_hash,
        "misses": misses,
        "scoreMatch": result["score"] == recording.get("score"),
    }

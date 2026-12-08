"""Probe plugin API (v10): extend AegisOps without forking it.

A plugin is a Python module in a plugins directory exposing
``register(registry)``. A probe is ``fn(base_url) -> list[finding]``
where each finding is the standard dict (check/severity/title/target/
evidence/why/fix). Registration carries the OWASP/CWE mapping so plugin
findings annotate exactly like built-ins. Plugin crashes are isolated:
a raising probe becomes an honest info finding, never an agent crash.

See PLUGINS.md for the full contract and plugins/server_banner.py for a
working example.
"""
import importlib.util
import os


class ProbeRegistry:
    def __init__(self):
        self._probes = {}

    def register(self, name, fn, *, owasp, cwe, passive=False, auth=False,
                 description=""):
        if not callable(fn):
            raise TypeError(f"probe {name!r} is not callable")
        if name in self._probes:
            raise ValueError(f"duplicate probe name: {name}")
        self._probes[name] = {"name": name, "fn": fn, "owasp": owasp,
                              "cwe": cwe, "passive": passive, "auth": auth,
                              "description": description}
        return fn

    def probes(self):
        return [self._probes[k] for k in sorted(self._probes)]

    def __len__(self):
        return len(self._probes)

    def __contains__(self, name):
        return name in self._probes


def load_plugins(directory, registry=None):
    """Load every *.py plugin in directory. Returns (registry, errors).

    Load errors are collected, not raised: one broken plugin must not
    take down the run, and the operator sees exactly what failed.
    """
    registry = registry or ProbeRegistry()
    errors = []
    if not directory or not os.path.isdir(directory):
        return registry, [f"plugins directory not found: {directory}"]
    for fname in sorted(os.listdir(directory)):
        if not fname.endswith(".py") or fname.startswith("_"):
            continue
        path = os.path.join(directory, fname)
        mod_name = f"aegisops_plugin_{fname[:-3]}"
        try:
            spec = importlib.util.spec_from_file_location(mod_name, path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            register = getattr(module, "register", None)
            if register is None:
                errors.append(f"{fname}: no register(registry) function")
                continue
            register(registry)
        except Exception as e:
            errors.append(f"{fname}: {type(e).__name__}: {e}")
    return registry, errors


def run_plugin_probe(probe, base):
    """Run one plugin probe with crash isolation + annotation."""
    try:
        findings = probe["fn"](base) or []
    except Exception as e:
        return [{"check": probe["name"], "severity": "info",
                 "title": f"Plugin probe '{probe['name']}' crashed",
                 "target": base, "evidence": "plugin probe raised an exception",
                 "detail": f"{type(e).__name__}: {e}"[:200],
                 "why": "A crashing probe must surface honestly, not silently skip coverage.",
                 "fix": "Fix the plugin; AegisOps isolated the failure and continued."}]
    out = []
    for f in findings:
        f.setdefault("check", probe["name"])
        f.setdefault("owasp", probe["owasp"])
        f.setdefault("cwe", probe["cwe"])
        f.setdefault("source", "plugin")
        out.append(f)
    return out

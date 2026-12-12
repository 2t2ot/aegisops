"""Bootstrap helpers (v16.2.0): get a target app running locally, or
say exactly why it couldn't run.

Detection order: docker-compose file -> package.json scripts
(start/dev) -> common entry files. Planning is pure (testable without
executing anything); execution is explicit, loopback-only, with a
scrubbed environment (no inherited secrets) and wait-for-ready.
"""
import json
import os
import subprocess
import time

from . import idor

COMPOSE_FILES = ("docker-compose.yml", "docker-compose.yaml",
                 "compose.yml", "compose.yaml")
ENTRY_FILES = ("app.js", "server.js", "index.js", "src/index.js",
               "src/server.js", "src/app.js")
# Only these inherited variables reach a third-party app process.
ENV_ALLOWLIST = ("PATH", "HOME", "LANG", "LC_ALL", "TZ")


class BootstrapError(RuntimeError):
    """Couldn't run because X — message is the user-facing reason."""


def scrubbed_env(extra=None, base_env=None):
    base = os.environ if base_env is None else base_env
    env = {k: base[k] for k in ENV_ALLOWLIST if k in base}
    env.update(extra or {})
    return env


def detect(repo_path):
    """Inspect a checkout; return a plan dict or raise BootstrapError
    with a clear couldn't-run reason. Never executes target code."""
    if not os.path.isdir(repo_path):
        raise BootstrapError(
            f"couldn't run: {repo_path} is not a directory")
    for name in COMPOSE_FILES:
        if os.path.isfile(os.path.join(repo_path, name)):
            return {"kind": "docker-compose", "compose_file": name,
                    "command": ["docker", "compose", "-f", name, "up"],
                    "needs_install": False}
    pkg_path = os.path.join(repo_path, "package.json")
    if os.path.isfile(pkg_path):
        try:
            pkg = json.load(open(pkg_path, encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            raise BootstrapError(
                f"couldn't run: package.json is unreadable ({e})")
        scripts = pkg.get("scripts") or {}
        for script in ("start", "dev"):
            if scripts.get(script):
                return {"kind": "npm", "script": script,
                        "command": ["npm", "run", script],
                        "needs_install": not os.path.isdir(
                            os.path.join(repo_path, "node_modules")),
                        "dependencies": sorted(
                            (pkg.get("dependencies") or {}).keys())}
        main = pkg.get("main")
        if main and os.path.isfile(os.path.join(repo_path, main)):
            return {"kind": "node-entry", "entry": main,
                    "command": ["node", main],
                    "needs_install": not os.path.isdir(
                        os.path.join(repo_path, "node_modules"))}
        raise BootstrapError(
            "couldn't run: package.json has no start/dev script and no "
            "usable main entry")
    for entry in ENTRY_FILES:
        if os.path.isfile(os.path.join(repo_path, entry)):
            return {"kind": "node-entry", "entry": entry,
                    "command": ["node", entry], "needs_install": False}
    raise BootstrapError(
        "couldn't run: no docker-compose file, no package.json, and no "
        "recognizable entry file (" + ", ".join(ENTRY_FILES) + ")")


def wait_for_ready(base_url, timeout=30, interval=0.3):
    """True once the app answers HTTP at all (any status)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        status, _h, _b = idor._http("GET", base_url.rstrip("/") + "/",
                                    timeout=2)
        if status != 0:
            return True
        time.sleep(interval)
    return False


def start(repo_path, port, extra_env=None, ready_timeout=30,
          install_timeout=300):
    """Boot the app on loopback. Returns (process, base_url, plan).
    Raises BootstrapError with the exact reason on any failure.
    docker-compose plans are detected but not executed here (no docker
    assumption): caller decides."""
    plan = detect(repo_path)
    if plan["kind"] == "docker-compose":
        raise BootstrapError(
            "couldn't run automatically: docker-compose target "
            f"({plan['compose_file']}); start it yourself and point "
            "AegisOps at the loopback URL")
    env = scrubbed_env({"PORT": str(port), "NODE_ENV": "development",
                        **(extra_env or {})})
    if plan["needs_install"]:
        try:
            r = subprocess.run(
                ["npm", "install", "--ignore-scripts", "--no-audit",
                 "--no-fund"], cwd=repo_path, env=env,
                capture_output=True, text=True, timeout=install_timeout)
        except subprocess.TimeoutExpired:
            raise BootstrapError(
                f"couldn't run: npm install timed out after "
                f"{install_timeout}s")
        if r.returncode != 0:
            tail = (r.stderr or r.stdout or "").strip().splitlines()
            raise BootstrapError(
                "couldn't run: npm install failed: "
                + (tail[-1] if tail else f"exit {r.returncode}"))
    proc = subprocess.Popen(plan["command"], cwd=repo_path, env=env,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    if not wait_for_ready(base, timeout=ready_timeout):
        proc.kill()
        proc.wait()
        raise BootstrapError(
            f"couldn't run: app started ({' '.join(plan['command'])}) "
            f"but never answered HTTP on {base} within "
            f"{ready_timeout}s (missing env vars or DB are the usual "
            "causes)")
    return proc, base, plan

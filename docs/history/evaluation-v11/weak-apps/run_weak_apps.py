"""Orchestrate weak-apps evaluation runs (loopback only).

For each run spec: start a fresh server subprocess, wait for readiness,
run the agent subprocess (full active mode), archive raw JSON, kill server.
"""
import json, os, signal, subprocess, sys, time, urllib.request, ssl

HERE = os.path.dirname(os.path.abspath(__file__))
APPS = os.path.join(HERE, "apps")
RAW = os.path.join(HERE, "raw")
PY = sys.executable
sys.path.insert(0, HERE)
from gt_definitions import AUTH_PROFILES

UNVERIFIED = ssl._create_unverified_context()


def wait_ready(url, timeout=120):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "eval-readiness"})
            try:
                with urllib.request.urlopen(req, timeout=5, context=UNVERIFIED) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                return e.code
        except Exception:
            time.sleep(1)
    return 0


def start(cmd, env_extra=None, cwd=None):
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, env=env, cwd=cwd, start_new_session=True)
    return proc


def stop(proc):
    if proc.poll() is None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            proc.wait(timeout=10)
        except Exception:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:
                pass


def run_agent(url, out_name, auth=None, env_extra=None, timeout=420):
    out = os.path.join(RAW, out_name)
    cmd = [PY, os.path.join(APPS, "run_agent_once.py"), url, out,
           json.dumps(auth) if auth else "-"]
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    t0 = time.time()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    elapsed = round(time.time() - t0, 1)
    print(proc.stdout.strip())
    if proc.returncode != 0:
        print("AGENT STDERR:", proc.stderr[-2000:])
    return {"raw": out_name, "seconds": elapsed, "rc": proc.returncode}


def demo_run(run_id, handler, port, auth_key="demo", tls=False, trusted=False):
    cmd = [PY, os.path.join(APPS, "serve_demo.py"), handler, str(port)]
    cert_dir = "/tmp/aegisops-tls-eval"
    if tls:
        cmd += ["--tls", cert_dir]
    proc = start(cmd)
    try:
        scheme = "https" if tls else "http"
        url = f"{scheme}://127.0.0.1:{port}"
        status = wait_ready(url, timeout=60)
        print(f"[{run_id}] server ready status={status}")
        env = {}
        if tls and trusted:
            env["SSL_CERT_FILE"] = os.path.join(cert_dir, "cert.pem")
        auth = AUTH_PROFILES[auth_key] if auth_key else None
        return run_agent(url, f"{run_id}.json", auth=auth, env_extra=env)
    finally:
        stop(proc)
        time.sleep(1)


def seeded_run(run_id, app, port, auth_key):
    proc = start([PY, os.path.join(APPS, "serve_seeded.py"), app, str(port)])
    try:
        url = f"http://127.0.0.1:{port}"
        status = wait_ready(url, timeout=30)
        print(f"[{run_id}] server ready status={status}")
        auth = AUTH_PROFILES[auth_key] if auth_key else None
        return run_agent(url, f"{run_id}.json", auth=auth)
    finally:
        stop(proc)
        time.sleep(1)


def juice_run(run_id="juice-shop"):
    juice_dir = os.path.join(HERE, "external", "juice-shop")
    proc = start(["node", "build/app"], env_extra={"NODE_ENV": "production"}, cwd=juice_dir)
    try:
        url = "http://127.0.0.1:3000"
        status = wait_ready(url, timeout=240)
        print(f"[{run_id}] server ready status={status}")
        return run_agent(url, f"{run_id}.json", auth=None, timeout=600)
    finally:
        stop(proc)
        time.sleep(2)


def dvga_run(run_id="dvga"):
    dvga_dir = os.path.join(HERE, "external", "dvga")
    proc = start([PY, "app.py"], cwd=dvga_dir)
    try:
        url = "http://127.0.0.1:5013"
        status = wait_ready(url, timeout=60)
        print(f"[{run_id}] server ready status={status}")
        return run_agent(url, f"{run_id}.json", auth=None, timeout=420)
    finally:
        stop(proc)
        time.sleep(1)


def main(only=None):
    os.makedirs(RAW, exist_ok=True)
    manifest = {}
    runs = [
        ("weak-shop", lambda: demo_run("weak-shop", "weak", 19101)),
        ("weak-shop-fixed", lambda: demo_run("weak-shop-fixed", "fixed", 19102)),
        ("legacy-shop", lambda: demo_run("legacy-shop", "legacy", 19103)),
        ("legacy-shop-fixed", lambda: demo_run("legacy-shop-fixed", "fixed", 19113)),
        ("partially-fixed", lambda: demo_run("partially-fixed", "partial", 19104)),
        ("partially-fixed-fixed", lambda: demo_run("partially-fixed-fixed", "fixed", 19114)),
        ("tls-weak-untrusted", lambda: demo_run("tls-weak-untrusted", "weak", 443, tls=True, trusted=False)),
        ("tls-weak-trusted", lambda: demo_run("tls-weak-trusted", "weak", 443, tls=True, trusted=True)),
        ("tls-weak-19443-trusted", lambda: demo_run("tls-weak-19443-trusted", "weak", 19443, tls=True, trusted=True)),
        ("tls-fixed-trusted", lambda: demo_run("tls-fixed-trusted", "fixed", 443, tls=True, trusted=True)),
        ("tls-fixed-untrusted", lambda: demo_run("tls-fixed-untrusted", "fixed", 443, tls=True, trusted=False)),
        ("s1-aligned", lambda: seeded_run("s1-aligned", "s1", 19201, "s1")),
        ("s1-aligned-fixed", lambda: seeded_run("s1-aligned-fixed", "s1-fixed", 19202, "s1")),
        ("s2-shifted", lambda: seeded_run("s2-shifted", "s2", 19203, "s2")),
        ("s2-shifted-fixed", lambda: seeded_run("s2-shifted-fixed", "s2-fixed", 19204, "s2")),
        ("s3-trap", lambda: seeded_run("s3-trap", "s3", 19205, "s3")),
        ("s3-trap-fixed", lambda: seeded_run("s3-trap-fixed", "s3-fixed", 19206, "s3")),
        ("juice-shop", lambda: juice_run()),
        ("dvga", lambda: dvga_run()),
    ]
    for run_id, fn in runs:
        if only and run_id not in only:
            continue
        print(f"\n=== RUN {run_id} ===", flush=True)
        try:
            manifest[run_id] = fn()
        except Exception as e:
            print(f"RUN FAILED {run_id}: {type(e).__name__}: {e}", flush=True)
            manifest[run_id] = {"error": f"{type(e).__name__}: {e}"}
        with open(os.path.join(RAW, "run-manifest.json"), "w") as fh:
            json.dump(manifest, fh, indent=2)
    print("\nDONE", json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main(only=sys.argv[1:] or None)

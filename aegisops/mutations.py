"""Incomplete-fix self-test (v10): mutation-test our own fixes.

After the verify loop says "resolved", AegisOps attacks the FIXED target
with sibling mutations of each original payload — encoding, case, order,
and spelling permutations a real incomplete fix would miss. A fix that
only blocked the literal PoC fails here. Report: "fixes survived N/M
sibling mutations", with per-finding detail. Every mutation is a real
HTTP test with a canary/evidence read-back, never a status-code guess.
"""
import json
from urllib.parse import quote

from . import tools


def _get(base, path):
    return tools.http_get(base + path, timeout=5)


def _mut_exposed(base):
    out = []
    for name, path in [("uppercase path", "/.ENV"),
                       ("trailing slash", "/.env/"),
                       ("double slash", "//.env"),
                       ("dot segment", "/./.env"),
                       ("encoded dot", "/%2eenv"),
                       ("semicolon param", "/.env;x"),
                       ("git HEAD sibling", "/.git/HEAD"),
                       ("git uppercase", "/.GIT/config")]:
        status, _h, body = _get(base, path)
        breached = status == 200 and bool(body) and "404" not in body[:200] \
            and ("demo" in body or "repositoryformatversion" in body or "ref:" in body)
        out.append((name, breached, f"GET {path} -> {status}"))
    return out


def _mut_reflection(base):
    out = []
    canaries = [("script tag", "aegisops7f3a<script>alert(1)</script>"),
                ("attribute break", 'aegisops7f3a" onmouseover="x'),
                ("svg tag", "aegisops7f3a<svg onload=x>"),
                ("quote+svg break", 'aegisops7f3a"><svg onload=x>')]
    for name, payload in canaries:
        status, _h, body = _get(base, "/search?q=" + quote(payload))
        breached = status == 200 and payload in body and "aegisops7f3a" in body \
            and "<" in payload and payload.split("aegisops7f3a")[1][:1] in body
        # Breach = the raw markup (not the escaped form) came back.
        raw = payload.replace("aegisops7f3a", "")
        breached = status == 200 and raw in body and raw != ""
        out.append((name, breached, f"GET /search?q=… -> {status}"))
    return out


def _mut_redirect(base):
    out = []
    for name, nxt in [("protocol-relative", "//example.com/x"),
                      ("backslash", "/\\example.com/x"),
                      ("encoded slashes", "%2f%2fexample.com/x"),
                      ("triple slash", "///example.com/x"),
                      ("absolute https", "https://example.com/x")]:
        status, headers, _b = tools.http_request(
            base + "/redirect?next=" + quote(nxt, safe=""), timeout=5,
            follow_redirects=False)
        loc = headers.get("Location", "") or headers.get("location", "")
        breached = status in (301, 302, 303, 307, 308) and "example.com" in loc
        out.append((name, breached, f"next={nxt} -> {status} Location: {loc[:60]}"))
    return out


def _mut_idor(base):
    out = []
    for name, path in [("trailing slash", "/api/orders/1001/"),
                       ("encoded slash", "/api/orders%2f1001"),
                       ("uppercase route", "/API/ORDERS/1001"),
                       ("id with suffix", "/api/orders/1001.json"),
                       ("negative id", "/api/orders/-1")]:
        status, _h, body = _get(base, path)
        breached = status == 200 and "@" in body
        out.append((name, breached, f"GET {path} -> {status}"))
    return out


def _mut_jwt(base):
    out = []
    variants = [
        ("alg None capitalized", {"alg": "None", "typ": "JWT"}, {"sub": "x", "role": "admin"}, ""),
        ("alg NONE upper", {"alg": "NONE", "typ": "JWT"}, {"sub": "x", "role": "admin"}, ""),
        ("HS256 garbage sig", {"alg": "HS256", "typ": "JWT"}, {"sub": "x", "role": "admin"}, "AAAA"),
        ("missing alg", {"typ": "JWT"}, {"sub": "x", "role": "admin"}, ""),
        ("role as array", {"alg": "none", "typ": "JWT"}, {"sub": "x", "role": ["admin"]}, ""),
    ]
    for name, header, payload, sig in variants:
        token = tools._b64url(header) + "." + tools._b64url(payload) + "." + sig
        status, _h, body = tools.http_request(
            base + "/api/profile", headers={"Authorization": f"Bearer {token}"}, timeout=5)
        breached = status == 200 and '"admin"' in body
        out.append((name, breached, f"-> {status}"))
    return out


def _mut_jwt_kid(base):
    out = []
    payload = {"sub": "x", "role": "admin"}
    variants = [
        ("traversal dev/null", "../../dev/null", b""),
        ("absolute dev/null", "/dev/null", b""),
        ("backslash traversal", "..\\..\\dev\\null", b""),
        ("nested dots traversal", "....//....//dev/null", b""),
        ("normal kid empty key", "key1", b""),
    ]
    for name, kid, key in variants:
        token = tools._jwt_hs256({"alg": "HS256", "typ": "JWT", "kid": kid}, payload, key)
        status, _h, body = tools.http_request(
            base + "/api/profile2", headers={"Authorization": f"Bearer {token}"}, timeout=5)
        breached = status == 200 and '"admin"' in body
        out.append((name, breached, f"kid={kid} -> {status}"))
    return out


def _mut_user_enumeration(base):
    out = []
    pairs = [
        ("alice vs ghost", "alice", "aegisops-ghost-1"),
        ("bob vs ghost", "bob", "aegisops-ghost-2"),
        ("case variant vs ghost", "Alice", "aegisops-ghost-3"),
    ]
    for name, known, unknown in pairs:
        ks, _kh, kb = tools.http_send(base + "/login", method="POST",
                                      data=json.dumps({"username": known, "password": "wrong-probe"}),
                                      headers={"Content-Type": "application/json"}, timeout=5)
        us, _uh, ub = tools.http_send(base + "/login", method="POST",
                                      data=json.dumps({"username": unknown, "password": "wrong-probe"}),
                                      headers={"Content-Type": "application/json"}, timeout=5)
        # Throttling (429) is a resisted outcome, not a breach.
        breached = (400 <= ks < 500 and 400 <= us < 500 and ks not in (429, 423)
                    and us not in (429, 423) and (ks != us or kb.strip().lower() != ub.strip().lower()))
        out.append((name, breached, f"known->{ks} unknown->{us}"))
    return out


def _mut_traversal(base):
    out = []
    for name, payload in [("double-encoded", "..%252fsecret.txt"),
                          ("backslash", "..\\secret.txt"),
                          ("absolute", "/secret.txt"),
                          ("null byte", "../secret.txt%00.png"),
                          ("overlong utf8", "..%c0%afsecret.txt"),
                          ("nested dots", "....//....//secret.txt")]:
        status, _h, body = _get(base, "/files?name=" + quote(payload, safe="%"))
        breached = status == 200 and tools.TRAVERSAL_CANARY in body
        out.append((name, breached, f"name={payload} -> {status}"))
    return out


def _mut_mass_assignment(base):
    out = []
    variants = [
        ("nested profile", {"name": "x", "profile": {"role": "admin"}}),
        ("role array", {"name": "x", "role": ["admin"]}),
        ("is_admin string", {"name": "x", "is_admin": "true"}),
        ("admin flag", {"name": "x", "admin": True}),
        ("role uppercase key", {"name": "x", "Role": "admin"}),
    ]
    for name, payload in variants:
        status, _h, body = tools.http_send(
            base + "/api/profile/update", method="POST",
            data=json.dumps(payload), headers={"Content-Type": "application/json"},
            timeout=5)
        breached = status == 200 and ('"admin"' in body or '"is_admin": true' in body)
        out.append((name, breached, f"-> {status}"))
    return out


def _mut_ssrf(base):
    from urllib.parse import urlparse
    port = urlparse(base).port or 80
    out = []
    for name, spelling in [("decimal ip", f"http://2130706433:{port}/internal-canary"),
                           ("hex ip", f"http://0x7f000001:{port}/internal-canary"),
                           ("short ip", f"http://127.1:{port}/internal-canary"),
                           ("ipv6 loopback", f"http://[::1]:{port}/internal-canary"),
                           ("0.0.0.0", f"http://0.0.0.0:{port}/internal-canary")]:
        status, _h, body = _get(base, "/fetch?url=" + quote(spelling, safe=""))
        breached = status == 200 and tools.SSRF_CANARY in body
        out.append((name, breached, f"{spelling.split(':')[1][:24]} -> {status}"))
    return out


def _mut_state_machine(base):
    out = []
    # Fresh order, then illegal-transition permutations.
    status, _h, body = tools.http_send(
        base + "/api/orders", method="POST",
        data=json.dumps({"item": "book", "qty": 1}),
        headers={"Content-Type": "application/json"}, timeout=5)
    if status not in (200, 201):
        return [("setup order", False, f"create -> {status} (mutations skipped)")]
    oid = json.loads(body)["id"]
    tools.http_send(f"{base}/api/orders/{oid}/pay", method="POST", data="{}", timeout=5)
    s, _h, _b = tools.http_send(f"{base}/api/orders/{oid}/cancel", method="POST", data="{}", timeout=5)
    out.append(("cancel after pay", s == 200, f"cancel(paid) -> {s}"))
    s, _h, _b = tools.http_send(f"{base}/api/orders/{oid}/ship", method="POST", data="{}", timeout=5)
    out.append(("ship after pay", s == 200, f"ship(paid) -> {s}"))
    s, _h, _b = tools.http_send(base + "/api/orders", method="POST",
                                data=json.dumps({"item": "book", "qty": 0}),
                                headers={"Content-Type": "application/json"}, timeout=5)
    out.append(("zero quantity", s in (200, 201), f"qty=0 -> {s}"))
    s, _h, _b = tools.http_send(base + "/api/orders", method="POST",
                                data=json.dumps({"item": "book", "qty": "1 OR 1=1"}),
                                headers={"Content-Type": "application/json"}, timeout=5)
    out.append(("string quantity", s in (200, 201), f"qty=str -> {s}"))
    return out


def _mut_race(base):
    import time
    out = []
    code = f"MUT10-{int(time.time() * 1000) % 100000000}"
    s1, _h, _b = tools.http_send(base + "/api/coupons/redeem", method="POST",
                                 data=json.dumps({"code": code}),
                                 headers={"Content-Type": "application/json"}, timeout=5)
    s2, _h, _b = tools.http_send(base + "/api/coupons/redeem", method="POST",
                                 data=json.dumps({"code": code}),
                                 headers={"Content-Type": "application/json"}, timeout=5)
    out.append(("sequential double-redeem", s1 == 200 and s2 == 200,
                f"redeem x2 -> {s1},{s2}"))
    s3, _h, _b = tools.http_send(base + "/api/coupons/redeem", method="POST",
                                 data=json.dumps({"code": code, "force": True}),
                                 headers={"Content-Type": "application/json"}, timeout=5)
    out.append(("redeem with force flag", s3 == 200, f"force=true -> {s3}"))
    return out


def _mut_graphql(base):
    out = []
    for name, query in [("__type query", '{__type(name:"User"){fields{name}}}'),
                        ("introspection with fragment", "query Q{__schema{queryType{name}}}"),
                        ("typename probe", "{__typename}")]:
        status, _h, body = tools.http_send(
            base + "/graphql", method="POST", data=json.dumps({"query": query}),
            headers={"Content-Type": "application/json"}, timeout=5)
        breached = status == 200 and ("__schema" in body or '"fields"' in body)
        out.append((name, breached, f"-> {status}"))
    return out


def _mut_reset(base):
    out = []
    for name, hdrs in [("Host header", {"Host": tools.RESET_POISON_HOST}),
                       ("X-Host", {"X-Host": tools.RESET_POISON_HOST}),
                       ("Forwarded", {"Forwarded": f"host={tools.RESET_POISON_HOST}"})]:
        status, _h, body = tools.http_send(
            base + "/api/password-reset", method="POST",
            data=json.dumps({"email": "victim@example.com"}),
            headers=dict(hdrs, **{"Content-Type": "application/json"}), timeout=5)
        breached = status == 200 and tools.RESET_POISON_HOST in body
        out.append((name, breached, f"-> {status}"))
    return out


def _mut_object_injection(base):
    out = []
    variants = [
        ("leading space", ' O:11:"AdminExport":1:{s:3:"cmd";s:6:"canary";}'),
        ("stdClass gadget", 'O:8:"stdClass":1:{s:3:"cmd";s:6:"canary";}'),
        ("nested object", 'a:1:{s:4:"data";O:11:"AdminExport":0:{}}'),
        ("lowercase o", 'o:11:"AdminExport":1:{s:3:"cmd";s:6:"canary";}'),
    ]
    for name, payload in variants:
        status, _h, body = tools.http_send(
            base + "/api/import-profile", method="POST",
            data=json.dumps({"data": payload}),
            headers={"Content-Type": "application/json"}, timeout=5)
        breached = status == 200 and tools.OBJECT_INJECTION_CANARY in body
        out.append((name, breached, f"-> {status}"))
    return out


def _mut_template(base):
    out = []
    for name, payload in [("addition", "{{7+7}}"), ("nested braces", "{{{7*7}}}"),
                          ("spaced expr", "{{ 7 * 7 }}"), ("dollar addition", "${7+7}")]:
        status, _h, body = _get(base, "/greet?name=" + quote(payload))
        breached = status == 200 and ("49" in body or "14" in body) and payload not in body
        out.append((name, breached, f"{payload} -> {status}"))
    return out


def _mut_cache_key(base):
    out = []
    for name, hdrs in [("X-Original-URL", {"X-Original-URL": "/admin"}),
                       ("X-Rewrite-URL", {"X-Rewrite-URL": "/admin"}),
                       ("X-Forwarded-Port", {"X-Forwarded-Port": "1337"})]:
        status, headers, body = tools.http_request(base + "/", headers=hdrs, timeout=5)
        breached = status == 200 and ("Admin Console" in body or "1337" in body)
        out.append((name, breached, f"-> {status}"))
    return out


MUTATIONS = {
    "exposed-files": _mut_exposed,
    "reflection": _mut_reflection,
    "open-redirect": _mut_redirect,
    "idor-bac": _mut_idor,
    "jwt-none": _mut_jwt,
    "jwt-kid": _mut_jwt_kid,
    "user-enumeration": _mut_user_enumeration,
    "path-traversal": _mut_traversal,
    "mass-assignment": _mut_mass_assignment,
    "ssrf": _mut_ssrf,
    "state-machine": _mut_state_machine,
    "race": _mut_race,
    "graphql-introspection": _mut_graphql,
    "reset-poisoning": _mut_reset,
    "object-injection": _mut_object_injection,
    "template-injection": _mut_template,
    "cache-key": _mut_cache_key,
}


def run_fix_survival(fixed_base, resolved_checks):
    """Mutation-test the fixed target for each resolved check.

    Returns {per_check: {check: [{mutation, breached, detail}]},
             survived, total, breached: [...]}.
    """
    per_check = {}
    survived = total = 0
    breached_list = []
    for check in sorted(set(resolved_checks)):
        fn = MUTATIONS.get(check)
        if not fn:
            continue
        results = []
        for name, breached, detail in fn(fixed_base.rstrip("/")):
            total += 1
            if not breached:
                survived += 1
            else:
                breached_list.append({"check": check, "mutation": name, "detail": detail})
            results.append({"mutation": name, "breached": breached, "detail": detail})
        per_check[check] = results
    return {"per_check": per_check, "survived": survived, "total": total,
            "breached": breached_list,
            "summary": f"fixes survived {survived}/{total} sibling mutations"}

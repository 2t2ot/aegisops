"""AegisOps v11 — route discovery.

v10's weakest generalization signal was route discovery: S2 (shifted
routes) recall 47.9% and Juice Shop 27.8%, while route-aligned recall
was 100% wherever a probe's hard-coded path matched (EVAL-V10.md §3).
This module harvests the target's real route inventory from sources the
target itself publishes — initial HTML (links, forms, scripts), JS
bundles (path-like strings), robots.txt, sitemap.xml, and OpenAPI/Swagger
specs — so differential probes run against discovered routes, not only
conventional guesses.

Pure extractors (unit-tested offline) + one network driver that reuses
tools.http_get so every fetch lands in the evidence recording.
Same-origin only; inventory capped; deterministic order.
"""
import json
import re
from urllib.parse import urljoin, urlparse, parse_qsl

MAX_ROUTES = 80
MAX_JS_FILES = 8
MAX_JS_BYTES = 2_000_000

# Path-like strings inside JS bundles: quoted "/api/..." style literals.
# The opener also allows "}" — template literals like
# `${this.hostServer}/rest/products/search?q=${t}` start the path right
# after an interpolation (Juice Shop eval miss).
_JS_PATH_RE = re.compile(r"""['"`}](/(?:[A-Za-z0-9._~!$&'()*+,;=:@%/?{}$-]{1,160}))['"`]""")
# Relative API paths are common in SPA bundles ("rest/products/search?q=",
# "api/Users"): no leading slash, joined onto a host variable at runtime.
_JS_RELATIVE_RE = re.compile(
    r"""['"`]((?:rest|api|v1|v2|v3|graphql|auth|oauth)/[A-Za-z0-9._~!$&'()*+,;=:@%/?{}$-]{1,160})['"`]""")
_HREF_RE = re.compile(r"""<(?:a|link|area)\b[^>]*\bhref\s*=\s*["']([^"']+)["']""", re.I)
_SCRIPT_RE = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.I)
_FORM_RE = re.compile(r"""<form\b([^>]*)>(.*?)</form>""", re.I | re.S)
_FORM_ACTION_RE = re.compile(r"""\baction\s*=\s*["']([^"']*)["']""", re.I)
_FORM_METHOD_RE = re.compile(r"""\bmethod\s*=\s*["']([^"']+)["']""", re.I)
_INPUT_RE = re.compile(r"""<(?:input|select|textarea)\b[^>]*\bname\s*=\s*["']([^"']+)["']""", re.I)
_ROBOTS_PATH_RE = re.compile(r"^\s*(?:Disallow|Allow)\s*:\s*(\S+)", re.I | re.M)
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)

# Extensions that are assets, not probeable routes.
_ASSET_EXT = (".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
              ".woff", ".woff2", ".ttf", ".eot", ".map", ".mp4", ".webp",
              ".pdf", ".zip", ".gz", ".txt")


def _same_origin(base, url):
    b, u = urlparse(base), urlparse(url)
    return (u.scheme in ("http", "https") and u.hostname == b.hostname
            and (u.port or (443 if u.scheme == "https" else 80))
            == (b.port or (443 if b.scheme == "https" else 80)))


def _route(path, method="GET", params=(), source="html", form_fields=()):
    return {"path": path, "method": method.upper(),
            "params": sorted(set(params)), "source": source,
            "form_fields": sorted(set(form_fields))}


def _clean_path(raw, base):
    """Absolute same-origin path (with query stripped into params) or None."""
    if not raw or raw.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
        return None
    absolute = urljoin(base.rstrip("/") + "/", raw)
    if not _same_origin(base, absolute):
        return None
    parsed = urlparse(absolute)
    path = parsed.path or "/"
    if path.lower().endswith(_ASSET_EXT) and not path.endswith(".txt"):
        return None
    params = [k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)]
    return path, params


def extract_html_routes(base, html):
    routes = []
    for raw in _HREF_RE.findall(html or ""):
        cleaned = _clean_path(raw, base)
        if cleaned:
            path, params = cleaned
            routes.append(_route(path, "GET", params, "html-link"))
    for attrs, inner in _FORM_RE.findall(html or ""):
        action_m = _FORM_ACTION_RE.search(attrs)
        method_m = _FORM_METHOD_RE.search(attrs)
        cleaned = _clean_path(action_m.group(1) if action_m else "/", base)
        if cleaned:
            path, params = cleaned
            fields = _INPUT_RE.findall(inner)
            routes.append(_route(path, method_m.group(1) if method_m else "GET",
                                 params, "html-form", fields))
    return routes


def extract_script_srcs(base, html):
    srcs = []
    for raw in _SCRIPT_RE.findall(html or ""):
        absolute = urljoin(base.rstrip("/") + "/", raw)
        if _same_origin(base, absolute):
            srcs.append(absolute)
    return srcs


def extract_js_routes(base, js_text):
    routes = []
    raws = _JS_PATH_RE.findall(js_text or "")
    raws += ["/" + r for r in _JS_RELATIVE_RE.findall(js_text or "")]
    for raw in raws:
        cleaned = _clean_path(raw, base)
        if cleaned:
            path, params = cleaned
            # JS template leftovers like /users/${id} keep the literal
            # prefix; param names are recovered from ${...} placeholders.
            placeholders = re.findall(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", raw)
            routes.append(_route(path, "GET", params + placeholders, "js-bundle"))
    return routes


def extract_robots_routes(base, robots_text):
    routes = []
    for raw in _ROBOTS_PATH_RE.findall(robots_text or ""):
        cleaned = _clean_path(raw.replace("*", "").replace("$", ""), base)
        if cleaned:
            path, params = cleaned
            routes.append(_route(path, "GET", params, "robots"))
    return routes


def extract_sitemap_routes(base, sitemap_text):
    routes = []
    for raw in _SITEMAP_LOC_RE.findall(sitemap_text or ""):
        cleaned = _clean_path(raw, base)
        if cleaned:
            path, params = cleaned
            routes.append(_route(path, "GET", params, "sitemap"))
    return routes


def extract_openapi_routes(base, spec):
    """OpenAPI 3 / Swagger 2 JSON -> routes with methods + param names."""
    routes = []
    if not isinstance(spec, dict):
        return routes
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return routes
    for path, ops in paths.items():
        if not isinstance(path, str) or not isinstance(ops, dict):
            continue
        placeholders = re.findall(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", path)
        if not ops:
            # Path listed with no operations still proves the route exists.
            routes.append(_route(path, "GET", placeholders, "openapi"))
            continue
        for method, op in ops.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete"):
                continue
            params = list(placeholders)
            fields = []
            if isinstance(op, dict):
                for p in op.get("parameters") or []:
                    if isinstance(p, dict) and p.get("name"):
                        if p.get("in") == "query":
                            params.append(p["name"])
                        elif p.get("in") == "path":
                            params.append(p["name"])
                body = (op.get("requestBody") or {}).get("content") or {}
                for media in body.values():
                    schema = (media or {}).get("schema") or {}
                    fields += list((schema.get("properties") or {}).keys())
            routes.append(_route(path, method, params, "openapi", fields))
    return routes


_API_PREFIXES = ("/api/", "/rest/", "/v1/", "/v2/", "/v3/", "/graphql")


def _route_priority(r):
    """Sort key: parameterized + API-shaped routes first (they carry the
    probeable surface), junk numeric fragments last. Alphabetical cap
    truncation dropped /rest/products/search behind 80 SPA page routes
    in the Juice Shop eval — priority order fixes that."""
    path = r["path"]
    api_like = path.startswith(_API_PREFIXES) or "/api/" in path
    return (0 if r["params"] else 1, 0 if api_like else 1, path, r["method"])


def merge_routes(route_lists, cap=MAX_ROUTES):
    """Deterministic merge: dedupe by (method, path), union params/fields,
    keep the earliest (most authoritative) source label."""
    merged = {}
    order = []
    for routes in route_lists:
        for r in routes:
            if re.fullmatch(r"/\d+", r["path"]):
                continue  # JS numeric fragments ("/10", "/160"), not routes
            key = (r["method"], r["path"])
            if key not in merged:
                merged[key] = dict(r)
                order.append(key)
            else:
                cur = merged[key]
                cur["params"] = sorted(set(cur["params"]) | set(r["params"]))
                cur["form_fields"] = sorted(set(cur["form_fields"]) | set(r["form_fields"]))
    out = [merged[k] for k in order]
    out.sort(key=_route_priority)
    return out[:cap]


OPENAPI_CANDIDATES = ("/openapi.json", "/swagger.json", "/api/openapi.json",
                      "/api/docs", "/v3/api-docs", "/api/spec.json",
                      "/swagger/v1/swagger.json")


def discover_routes(base, initial_body=""):
    """Network driver: harvest routes from everything the target
    publishes. Returns (routes, sources_summary). All fetches go
    through tools.http_get (evidence-recorded, replay-aware)."""
    from . import tools
    base = base.rstrip("/")
    lists = []
    sources = {}

    def add(name, routes):
        if routes:
            lists.append(routes)
            sources[name] = len(routes)

    body = initial_body
    if not body:
        status, _, body = tools.http_get(base + "/", timeout=6)
        if status != 200:
            body = ""
    add("html", extract_html_routes(base, body))

    for src in extract_script_srcs(base, body)[:MAX_JS_FILES]:
        status, _, js = tools.http_get_large(src)
        if status == 200 and js:
            add("js", extract_js_routes(base, js[:MAX_JS_BYTES]))
            # Source maps embed original sources — mine them for routes
            # the minified bundle may have mangled away.
            m = re.search(r"sourceMappingURL=(\S+)", js[-4096:])
            if m:
                map_url = urljoin(src, m.group(1))
                if _same_origin(base, map_url):
                    ms, _, map_text = tools.http_get_large(map_url)
                    if ms == 200 and map_text:
                        add("sourcemap", extract_js_routes(base, map_text[:MAX_JS_BYTES]))

    # Bounded 1-level crawl: follow same-origin page links from the
    # landing page and harvest their links/forms/scripts too.
    crawled = 0
    for r in extract_html_routes(base, body):
        if crawled >= 10 or r["method"] != "GET":
            continue
        if r["path"] in ("/", "") or r["path"].endswith((".js", ".json")):
            continue
        status, _, page = tools.http_get(base + r["path"], timeout=5)
        crawled += 1
        if status == 200 and page and "<" in page[:2000]:
            add("crawl", extract_html_routes(base, page))

    status, _, robots = tools.http_get(base + "/robots.txt", timeout=5)
    if status == 200 and robots and "<html" not in robots[:200].lower():
        add("robots", extract_robots_routes(base, robots))

    status, _, sitemap = tools.http_get(base + "/sitemap.xml", timeout=5)
    if status == 200 and sitemap and "<loc>" in sitemap:
        add("sitemap", extract_sitemap_routes(base, sitemap))

    for candidate in OPENAPI_CANDIDATES:
        status, _, spec_text = tools.http_get(base + candidate, timeout=5)
        if status != 200 or not spec_text:
            continue
        try:
            spec = json.loads(spec_text)
        except Exception:
            continue
        routes = extract_openapi_routes(base, spec)
        if routes:
            add("openapi", routes)
            break

    return merge_routes(lists), sources

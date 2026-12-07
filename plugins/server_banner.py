"""Example AegisOps plugin probe: Server banner version disclosure.

Ships in the repo as the reference implementation of the plugin API
(see PLUGINS.md). Fires when the Server response header carries a
product/version token attackers can fingerprint.
"""
import re

from aegisops import tools


def check_server_banner(base):
    status, headers, _body = tools.http_get(base.rstrip("/") + "/", timeout=5)
    server = headers.get("Server") or headers.get("server") or ""
    if status and re.search(r"[A-Za-z]+/\d", server):
        return [{"check": "server-banner", "severity": "low",
                 "title": "Server header discloses product/version",
                 "target": base,
                 "evidence": f"Server: {server}",
                 "why": "Exact version banners let attackers match known CVEs without probing.",
                 "fix": "Suppress or genericize the Server header at the edge."}]
    return []


def register(registry):
    registry.register(
        "server-banner", check_server_banner,
        owasp="A05:2021 Security Misconfiguration",
        cwe="CWE-200 Exposure of Sensitive Information",
        passive=True,
        description="Server banner version disclosure (example plugin)")

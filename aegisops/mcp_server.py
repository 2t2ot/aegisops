"""AegisOps MCP server (v10): posture tools for Claude Code / Cursor.

Stdio JSON-RPC implementation of the Model Context Protocol subset:
initialize, tools/list, tools/call. Tools:
- scan_target(url, passive?, auth?) — run the agent, return score+findings
- get_findings() — findings from the last scan in this session
- explain_finding(title) — evidence-bound explanation (validator-gated)
- generate_fix(title) — stack-specific fix + ticket text
- retest(target) — verify closure of the last scan's findings

Run: python3 -m aegisops.mcp_server  (stdio; see INTEGRATIONS.md)
"""
import json
import sys

from .agent import AegisAgent
from .llm import explain_finding, stack_specific_fix, detect_stack
from .triage import write_ticket

TOOLS = [
    {"name": "scan_target", "description": "Run AegisOps against a target URL (safe/passive by default; deep mode requires a valid authorization context plus verified ownership). Returns posture score and findings.",
     "inputSchema": {"type": "object", "properties": {
         "url": {"type": "string"}, "passive": {"type": "boolean", "default": True},
         "mode": {"type": "string", "enum": ["safe", "deep"]},
         "ownership_token": {"type": "string"},
         "authorization": {"type": "object"},
         "packages": {"type": "array", "items": {"type": "object"}}},
         "required": ["url"]}},
    {"name": "get_findings", "description": "Findings from the most recent scan in this MCP session.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "explain_finding", "description": "Evidence-bound explanation of one finding (by title substring).",
     "inputSchema": {"type": "object", "properties": {"title": {"type": "string"}}, "required": ["title"]}},
    {"name": "generate_fix", "description": "Stack-specific fix + dev ticket for one finding (by title substring).",
     "inputSchema": {"type": "object", "properties": {"title": {"type": "string"}}, "required": ["title"]}},
    {"name": "retest", "description": "Re-probe a post-fix target and report resolved/still-open/new vs the last scan. Retesting a deep scan requires the authorization context to still be valid.",
     "inputSchema": {"type": "object", "properties": {"target": {"type": "string"},
         "ownership_token": {"type": "string"}, "authorization": {"type": "object"}},
         "required": ["target"]}},
]


class MCPState:
    def __init__(self):
        self.agent = None
        self.result = None


def _find(state, title):
    if not state.result:
        return None
    q = (title or "").lower()
    for f in state.result["findings"]:
        if q in f["title"].lower():
            return f
    return None


def _mcp_deep_context(args, target):
    """Build a deep context for an MCP call, or (None, refusal).

    Ownership is satisfied by a live token verification (which builds
    the context) or by a context dict whose ownership was recorded as
    verified by the operator embedding this server. A bare
    passive=false / mode=deep request with neither is refused by the
    agent gate; this helper only translates MCP args into gate inputs.
    """
    from .authz import AuthorizationContext, check_scope, context_from_ownership
    from .safety import verify_ownership
    token = args.get("ownership_token")
    if token:
        ok, method = verify_ownership(target, token)
        if not ok:
            return None, (f"ownership not verified for {target}; deep mode refused")
        return context_from_ownership(target, method, tenant_id="mcp"), ""
    ctx = AuthorizationContext.from_dict(args.get("authorization"))
    if ctx is None:
        return None, ""
    ok, reason = check_scope(ctx, target, "deep")
    if not ok:
        return None, f"authorization refused: {reason}"
    if not ctx.ownership_verified:
        return None, f"ownership not verified for {target}; deep mode refused"
    return ctx, ""


def call_tool(state, name, args):
    args = args or {}
    if name == "scan_target":
        # Explicit key lookup: JSON object key order is not guaranteed,
        # so tuple(p.values()) would scramble (name, version, ecosystem).
        packages = [((p.get("name", ""), p.get("version", ""), p.get("ecosystem", "npm"))
                     if isinstance(p, dict) else tuple(p))
                    for p in args.get("packages", [])]
        mode = args.get("mode") or ("safe" if args.get("passive", True) else "deep")
        if mode not in ("safe", "deep"):
            return {"error": f"unknown scan mode {mode!r} (expected 'safe' or 'deep')"}
        ctx = None
        if mode == "deep":
            ctx, refusal = _mcp_deep_context(args, args["url"])
            if refusal:
                return {"error": refusal}
        from .safety import ScopeError
        try:
            state.agent = AegisAgent([args["url"]], packages, mode=mode,
                                     authorization_context=ctx,
                                     ownership_token=args.get("ownership_token"),
                                     log=lambda *_: None, seed=42)
            state.result = state.agent.run()
        except (ScopeError, ValueError) as e:
            return {"error": str(e)}
        return {"score": state.result["score"],
                "findings": [{k: f.get(k) for k in ("check", "severity", "title", "target", "evidence", "fix")}
                             for f in state.result["findings"]],
                "evidenceCompleteness": state.result.get("evidenceCompleteness")}
    if name == "get_findings":
        if not state.result:
            return {"error": "no scan yet in this session"}
        return {"score": state.result["score"], "findings": state.result["findings"]}
    if name == "explain_finding":
        f = _find(state, args.get("title", ""))
        if not f:
            return {"error": "finding not found"}
        return explain_finding(f)
    if name == "generate_fix":
        f = _find(state, args.get("title", ""))
        if not f:
            return {"error": "finding not found"}
        return {"fix": stack_specific_fix(f, detect_stack(f)),
                "ticket": write_ticket(f)}
    if name == "retest":
        if not state.agent:
            return {"error": "no scan yet in this session"}
        # Retesting a deep scan is active probing: refresh the gate
        # inputs so an expired/revoked context refuses the retest.
        if not state.agent.passive:
            ctx, refusal = _mcp_deep_context(args, args["target"])
            if refusal:
                return {"error": refusal}
            if ctx is not None:
                state.agent.authorization_context = ctx
            if args.get("ownership_token"):
                state.agent.ownership_token = args["ownership_token"]
        from .safety import ScopeError
        try:
            v = state.agent.verify_against([args["target"]])
        except (ScopeError, ValueError) as e:
            return {"error": str(e)}
        return {"resolved": v["resolved"], "still_open": v["still_open"],
                "new": v["new"], "fixSurvival": v.get("fixSurvival", {}).get("summary", "")}
    return {"error": f"unknown tool {name}"}


def handle_request(state, request):
    method = request.get("method", "")
    rid = request.get("id")
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05",
                  "capabilities": {"tools": {}},
                  "serverInfo": {"name": "aegisops", "version": "10.0.0"}}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = request.get("params") or {}
        try:
            payload = call_tool(state, params.get("name", ""), params.get("arguments"))
            result = {"content": [{"type": "text", "text": json.dumps(payload, default=str)}],
                      "isError": "error" in payload}
        except Exception as e:
            result = {"content": [{"type": "text", "text": f"{type(e).__name__}: {e}"}],
                      "isError": True}
    elif method == "ping":
        result = {}
    else:
        return {"jsonrpc": "2.0", "id": rid,
                "error": {"code": -32601, "message": f"method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def main():
    state = MCPState()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except Exception:
            continue
        if "id" not in request:  # notification
            continue
        response = handle_request(state, request)
        sys.stdout.write(json.dumps(response) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()

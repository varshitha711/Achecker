# backend/taint_engine.py
from collections import defaultdict

# Inputs we consider dangerous (sources of taint)
INPUT_SOURCES = ("msg.sender", "msg.value")

def mark_sources(fn_node):
    """Mark function parameters and msg.* as taint sources."""
    sources = set()
    # function parameters
    params = fn_node.get("parameters", {}).get("parameters", []) or []
    for p in params:
        if p.get("name"):
            sources.add(p["name"])
    # msg.sender and msg.value always considered tainted
    sources.update(INPUT_SOURCES)
    return sources

def walk_expr_for_reads(expr, tainted):
    """Check if an expression reads from a tainted variable."""
    if expr is None:
        return False
    t = expr.get("type")
    # direct identifier
    if t == "Identifier" and expr.get("name") in tainted:
        return True
    # member access like msg.sender or msg.value
    if t == "MemberAccess":
        base = expr.get("expression")
        if base and base.get("type") == "Identifier":
            name = base.get("name") + "." + expr.get("memberName", "")
            if name in tainted:
                return True
    # recursively walk children
    for v in expr.values():
        if isinstance(v, dict) and walk_expr_for_reads(v, tainted):
            return True
        if isinstance(v, list):
            for it in v:
                if isinstance(it, dict) and walk_expr_for_reads(it, tainted):
                    return True
    return False

def analyze_function_for_taint(fn_node):
    """
    Very simple taint analysis:
    - starts with sources (params, msg.*)
    - propagates taint through assignments
    - flags sinks like selfdestruct, delegatecall, call
    """
    tainted = set(mark_sources(fn_node))
    sinks_found = []

    body = fn_node.get("body") or {}
    stmts = []
    if isinstance(body, dict) and body.get("type") == "Block":
        stmts = body.get("statements", [])

    for stmt in stmts:
        if not isinstance(stmt, dict):
            continue

        # assignments: a = b
        if stmt.get("type") == "ExpressionStatement":
            expr = stmt.get("expression")
            if expr and expr.get("type") == "Assignment":
                left = expr.get("left")
                right = expr.get("right")
                if walk_expr_for_reads(right, tainted):
                    if left.get("type") == "Identifier":
                        tainted.add(left.get("name"))

            # function calls
            if expr and expr.get("type") == "FunctionCall":
                call = expr.get("expression")
                # selfdestruct(x)
                if call and call.get("type") == "Identifier" and call.get("name") == "selfdestruct":
                    args = expr.get("arguments") or []
                    if args and walk_expr_for_reads(args[0], tainted):
                        sinks_found.append({"sink": "selfdestruct", "location": stmt.get("loc")})
                # low-level call (delegatecall, call, callcode)
                if call and call.get("type") == "MemberAccess":
                    member = call.get("memberName") or call.get("member")
                    if member in ("delegatecall", "call", "callcode"):
                        if walk_expr_for_reads(call.get("expression"), tainted):
                            sinks_found.append({"sink": member, "location": stmt.get("loc")})

    return {"tainted": list(tainted), "sinks": sinks_found}

# backend/accesscheck.py
from parser import get_state_vars

def contains(expr, target):
    """Check if target name appears in AST expression"""
    if not isinstance(expr, dict):
        return False
    if expr.get("type") == "Identifier" and expr.get("name") == target:
        return True
    for v in expr.values():
        if isinstance(v, dict) and contains(v, target):
            return True
        if isinstance(v, list):
            for it in v:
                if isinstance(it, dict) and contains(it, target):
                    return True
    return False

def find_access_checks(contract_node):
    """
    Find require/if statements involving msg.sender and/or state vars.
    """
    svars = set(get_state_vars(contract_node).keys())
    checks = []

    for item in contract_node.get("subNodes", []) + contract_node.get("nodes", []):
        if item.get("type") == "FunctionDefinition":
            fname = item.get("name") or "<constructor>"
            body = item.get("body") or {}
            if not (isinstance(body, dict) and body.get("type") == "Block"):
                continue

            for stmt in body.get("statements", []):
                if not isinstance(stmt, dict):
                    continue

                # Handle if(condition)
                if stmt.get("type") == "IfStatement":
                    cond = stmt.get("condition")
                    if cond:
                        found_sender = contains(cond, "msg")
                        found_state = any(contains(cond, sv) for sv in svars)
                        if found_sender or found_state:
                            checks.append({
                                "function": fname,
                                "condition": "if(...)",
                                "msg_sender": found_sender,
                                "state_var": found_state
                            })

                # Handle require(condition)
                elif stmt.get("type") == "ExpressionStatement":
                    expr = stmt.get("expression")
                    if expr and expr.get("type") == "FunctionCall":
                        call = expr.get("expression")
                        if call and call.get("type") == "Identifier" and call.get("name") == "require":
                            args = expr.get("arguments") or []
                            if args:
                                cond = args[0]
                                found_sender = contains(cond, "msg")
                                found_state = any(contains(cond, sv) for sv in svars)
                                if found_sender or found_state:
                                    checks.append({
                                        "function": fname,
                                        "condition": "require(...)",
                                        "msg_sender": found_sender,
                                        "state_var": found_state
                                    })
    return checks

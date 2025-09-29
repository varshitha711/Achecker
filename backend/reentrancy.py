# backend/reentrancy.py
from parser import iter_functions, walk_all, get_state_vars

def find_potential_reentrancy(contract_node):
    """
    Heuristic reentrancy detection.
    Looks for external calls (call/delegatecall/callcode/send/transfer)
    followed by a state modification (assignment to state var / SSTORE-like).
    Returns list of dicts: {function, loc, reason}
    """
    results = []
    state_vars = set(get_state_vars(contract_node).keys())

    for fn in iter_functions(contract_node):
        fname = fn.get("name") or "<constructor>"
        body = fn.get("body") or {}
        stmts = body.get("statements", []) if body.get("type") == "Block" else []
        seen_external = False
        for stmt in stmts:
            for node in walk_all(stmt):
                # external call detection
                if node.get("type") == "FunctionCall":
                    expr = node.get("expression") or {}
                    # member calls: x.call(...), x.delegatecall(...), y.transfer(...)
                    if expr.get("type") == "MemberAccess":
                        m = expr.get("memberName") or expr.get("member")
                        if m in ("call", "delegatecall", "callcode", "send", "transfer"):
                            seen_external = True
                    # identifier call named "call"
                    if expr.get("type") == "Identifier" and expr.get("name") == "call":
                        seen_external = True

                # detect state write assignment after external call
                if node.get("type") == "Assignment":
                    left = node.get("left") or {}
                    if left.get("type") == "Identifier" and left.get("name") in state_vars and seen_external:
                        results.append({
                            "function": fname,
                            "loc": stmt.get("loc"),
                            "vuln": "Reentrancy-risk",
                            "reason": "State write after external call (possible reentrancy)"
                        })
    return results

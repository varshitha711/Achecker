# backend/dos_checks.py
from parser import iter_functions, walk_all

def find_unbounded_loops(contract_node):
    findings = []
    for fn in iter_functions(contract_node):
        fname = fn.get("name") or "<constructor>"
        for node in walk_all(fn):
            t = node.get("type")
            if t in ("WhileStatement", "ForStatement", "DoWhileStatement"):
                findings.append({
                    "function": fname,
                    "loc": node.get("loc"),
                    "note": "Loop found — check that it cannot be abused to cause out-of-gas (DoS)"
                })
    return findings

def find_expensive_array_writes(contract_node):
    """
    Heuristic: patterns that push to arrays that are iterated or grow unboundedly.
    """
    findings = []
    for fn in iter_functions(contract_node):
        fname = fn.get("name") or "<constructor>"
        for node in walk_all(fn):
            if node.get("type") == "FunctionCall":
                expr = node.get("expression") or {}
                # detect .push(...)
                if expr.get("type") == "MemberAccess" and expr.get("memberName") == "push":
                    findings.append({
                        "function": fname,
                        "loc": node.get("loc"),
                        "note": "Push to array detected — ensure arrays are bounded and iteration is safe"
                    })
    return findings

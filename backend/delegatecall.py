from parser import walk_all

def find_delegatecall_to_untrusted(contract_node):
    """
    Detect dangerous delegatecall usage (calling external input).
    """
    findings = []
    for fn in contract_node.get("subNodes", []) + contract_node.get("nodes", []):
        if fn.get("type") != "FunctionDefinition":
            continue
        fname = fn.get("name") or "<constructor>"
        for node in walk_all(fn):
            if not isinstance(node, dict):
                continue
            if node.get("type") == "FunctionCall":
                expr = node.get("expression")
                if expr and expr.get("type") == "MemberAccess" and expr.get("memberName") == "delegatecall":
                    findings.append({
                        "function": fname,
                        "loc": node.get("loc"),
                        "note": "Potential delegatecall risk"
                    })
    return findings

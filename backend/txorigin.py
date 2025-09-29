# backend/txorigin.py
from parser import iter_functions, walk_all

def find_txorigin_usage(contract_node):
    findings = []
    for fn in iter_functions(contract_node):
        fname = fn.get("name") or "<constructor>"
        for node in walk_all(fn):
            # MemberAccess with base Identifier 'tx' and memberName 'origin'
            if node.get("type") == "MemberAccess":
                base = node.get("expression") or {}
                if base.get("type") == "Identifier" and base.get("name") == "tx" and node.get("memberName") == "origin":
                    findings.append({
                        "function": fname,
                        "loc": node.get("loc"),
                        "note": "tx.origin used — avoid for authorization checks; use msg.sender"
                    })
    return findings

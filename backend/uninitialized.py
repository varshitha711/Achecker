# backend/uninitialized.py
from parser import iter_functions, walk_all

def find_uninitialized_state_writes(contract_node):
    """
    Detect patterns like setting a crucial ACL variable without a proper initialized flag
    or missing initialized flip.
    """
    findings = []
    for fn in iter_functions(contract_node):
        fname = fn.get("name") or "<constructor>"
        for node in walk_all(fn):
            # naive heuristic: assignment to a state var where condition check is always present like require(!initialized)
            if node.get("type") == "Assignment":
                # we will report potential uninitialized patterns elsewhere by checking for 'initialized' variable usage
                findings.append({
                    "function": fname,
                    "loc": node.get("loc"),
                    "note": "Assignment found — verify proper initialisation guards (e.g., initialized flag)"
                })
    return findings

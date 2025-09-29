# backend/arithmetic.py
from parser import iter_functions, walk_all

ARITH_OPS = {"+", "-", "*", "/", "%", "++", "--"}

def find_arithmetic_usage(contract_node):
    """
    Heuristic: find arithmetic ops that could be risky (pre-0.8.0).
    Later you can check whether contract uses pragma solidity >=0.8.0 or uses SafeMath.
    """
    findings = []
    for fn in iter_functions(contract_node):
        fname = fn.get("name") or "<constructor>"
        for node in walk_all(fn):
            if node.get("type") == "BinaryOperation" and node.get("operator") in ARITH_OPS:
                findings.append({
                    "function": fname,
                    "loc": node.get("loc"),
                    "operator": node.get("operator"),
                    "note": "Arithmetic op — consider overflow/underflow or use Solidity>=0.8.0"
                })
    return findings

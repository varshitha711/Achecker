#!/usr/bin/env python3
"""
Very simple Solidity scanner (text-based heuristics).
No external libraries. Produces a Markdown report (data/report.md).

Usage:
    python backend/run_full_scan.py path/to/contract.sol
"""

import re
import sys
import os
from datetime import datetime

# -------------------------
# Utilities: naive parser
# -------------------------
def read_file(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()

def find_contracts(code):
    """
    Return list of (contract_name, contract_text).
    Naive: finds 'contract Name { ... }' by scanning braces.
    """
    contracts = []
    # find contract declarations
    for m in re.finditer(r'\bcontract\s+([A-Za-z_][A-Za-z0-9_]*)\s*{', code):
        name = m.group(1)
        start = m.end()  # position after '{'
        # find matching closing brace
        idx = start
        depth = 1
        while idx < len(code) and depth > 0:
            if code[idx] == "{":
                depth += 1
            elif code[idx] == "}":
                depth -= 1
            idx += 1
        body = code[m.start():idx]  # include header for easier searching
        contracts.append((name, body))
    return contracts

def extract_state_vars(contract_text):
    """
    Find state variable declarations (very simple heuristics).
    Return set of names.
    Examples matched:
      - address public owner;
      - mapping(address => bool) public admins;
      - uint256 count;
    """
    vars = set()
    # split by semicolon lines
    for line in contract_text.split(";"):
        # attempt to find an identifier at end of declaration
        m = re.search(r'\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:=\s*[^;]+)?\s*$', line.strip())
        if m:
            name = m.group(1)
            # ensure this line looks like a var declaration (has a type)
            if re.search(r'\b(address|uint|uint256|bool|int|mapping|bytes|string)\b', line):
                vars.add(name)
    return vars

def split_functions(contract_text):
    """
    Naive function splitter.
    Returns list of dicts: {name, signature, body, is_constructor}
    """
    funcs = []
    pattern = re.compile(r'function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\((.*?)\)\s*([^;{]*){', re.S)
    # also consider 'constructor' keyword
    # We'll scan for 'function' occurrences and extract bodies by brace matching
    for m in pattern.finditer(contract_text):
        fname = m.group(1)
        sig_tail = m.group(3).strip()
        start = m.end() - 1  # position at '{'
        # find closing brace for function body
        idx = start + 1
        depth = 1
        while idx < len(contract_text) and depth > 0:
            if contract_text[idx] == "{":
                depth += 1
            elif contract_text[idx] == "}":
                depth -= 1
            idx += 1
        body = contract_text[start:idx]
        funcs.append({
            "name": fname,
            "signature_tail": sig_tail,
            "body": body,
            "is_constructor": False
        })
    # also detect constructor() { ... } pattern
    for m in re.finditer(r'\bconstructor\s*\((.*?)\)\s*([^;{]*){', contract_text, re.S):
        start = m.end() - 1
        idx = start + 1
        depth = 1
        while idx < len(contract_text) and depth > 0:
            if contract_text[idx] == "{":
                depth += 1
            elif contract_text[idx] == "}":
                depth -= 1
            idx += 1
        body = contract_text[start:idx]
        funcs.append({
            "name": "constructor",
            "signature_tail": m.group(2).strip(),
            "body": body,
            "is_constructor": True
        })
    return funcs

# helper to find assignments to state vars and mapping writes
def find_state_writes(func_body, state_vars):
    writes = []
    # pattern for simple assignment: owner = expr; or mapping[key] = expr;
    for m in re.finditer(r'([A-Za-z_][A-Za-z0-9_]*(?:\s*\[[^\]]+\])?)\s*=\s*([^;]+);', func_body):
        left = m.group(1).strip()
        loc = m.start()
        # normalize base for index access
        base_m = re.match(r'([A-Za-z_][A-Za-z0-9_]*)\s*\[', left)
        if base_m:
            base = base_m.group(1)
            if base in state_vars:
                writes.append({"left": left, "base": base, "loc": loc})
        else:
            if left in state_vars:
                writes.append({"left": left, "base": left, "loc": loc})
    return writes

# helper to detect simple access checks (require/if with msg.sender and state var)
def find_access_checks(func_body, state_vars):
    checks = []
    # find require(...) and if(...) patterns
    for m in re.finditer(r'\brequire\s*\(\s*([^\)]+)\)', func_body):
        cond = m.group(1)
        if 'msg.sender' in cond:
            for v in state_vars:
                if v in cond:
                    # determine operator used (==, !=)
                    op_m = re.search(r'\bmsg\.sender\s*([=!]=)\s*' + re.escape(v), cond)
                    operator = op_m.group(1) if op_m else None
                    checks.append({"type": "require", "cond": cond.strip(), "var": v, "operator": operator})
    # if (...) { ... }
    for m in re.finditer(r'\bif\s*\(\s*([^)]+)\)', func_body):
        cond = m.group(1)
        if 'msg.sender' in cond:
            for v in state_vars:
                if v in cond:
                    op_m = re.search(r'\bmsg\.sender\s*([=!]=)\s*' + re.escape(v), cond)
                    operator = op_m.group(1) if op_m else None
                    checks.append({"type": "if", "cond": cond.strip(), "var": v, "operator": operator})
    # check for modifier-like patterns: onlyOwner in signature --> treat as check
    # naive: look for 'onlyOwner' token in function body or signature is left out (we'll pass signature tail)
    return checks

# helper to extract msg.value numeric comparisons (for intended behavior)
def find_msgvalue_checks(func_body):
    results = []
    # patterns like msg.value >= 1000, msg.value >= priceToBecomeOwner
    for m in re.finditer(r'msg\.value\s*([<>]=?|==)\s*([A-Za-z0-9_\.]+)', func_body):
        results.append({"op": m.group(1), "rhs": m.group(2)})
    return results

# detect sinks
def find_sinks(func_body):
    sinks = []
    if 'selfdestruct' in func_body or 'suicide' in func_body:
        for m in re.finditer(r'\b(selfdestruct|suicide)\s*\(\s*([^\)]*)\)', func_body):
            sinks.append({"type": "selfdestruct", "arg": m.group(2).strip(), "loc": m.start()})
    # delegatecall: target.delegatecall(data)
    for m in re.finditer(r'([A-Za-z0-9_\.]+)\s*\.\s*delegatecall\s*\(', func_body):
        target = m.group(1).strip()
        sinks.append({"type": "delegatecall", "target": target, "loc": m.start()})
    # .call{value:...}(...), .call(...)
    for m in re.finditer(r'([A-Za-z0-9_\.]+)\s*\.\s*call\s*(?:\{[^\}]*\})?\s*\(', func_body):
        target = m.group(1).strip()
        sinks.append({"type": "call", "target": target, "loc": m.start()})
    # transfer/send
    for m in re.finditer(r'([A-Za-z0-9_\.]+)\s*\.\s*(transfer|send)\s*\(', func_body):
        target = m.group(1).strip()
        method = m.group(2)
        sinks.append({"type": method, "target": target, "loc": m.start()})
    return sinks

# naive check for tx.origin use
def uses_tx_origin(func_body):
    return 'tx.origin' in func_body

# -------------------------
# Analysis pipeline (simple)
# -------------------------
def analyze_file(path):
    code = read_file(path)
    found = {
        "file": path,
        "generated_on": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "contracts": []
    }

    contracts = find_contracts(code)
    if not contracts:
        # treat whole file as a single unnamed contract if none found
        contracts = [("<<no-contract-found>>", code)]

    for (cname, ctext) in contracts:
        state_vars = extract_state_vars(ctext)
        funcs = split_functions(ctext)

        # collect access checks per function
        access_checks = []
        taint_findings = []
        vaccs = []
        maccs = []
        potential_intended = []

        for fn in funcs:
            fname = fn["name"]
            body = fn["body"]
            # find state writes in this function
            writes = find_state_writes(body, state_vars)
            # find access checks
            checks = find_access_checks(body, state_vars)
            # msg.value constraints
            mv_checks = find_msgvalue_checks(body)
            # sinks
            sinks = find_sinks(body)
            # tx.origin use
            txorigin = uses_tx_origin(body)

            # record access checks
            for ch in checks:
                access_checks.append({"function": fname, "cond": ch["cond"], "var": ch["var"], "operator": ch["operator"]})

            # Evaluate writes: determine if they write to ACL vars (owner/mapping)
            for w in writes:
                base = w["base"]
                is_acl = base.lower() in ("owner", "admins", "admin", "operators") or base in state_vars
                # determine if function has guard referencing msg.sender==base
                guarded = False
                for ch in checks:
                    if ch["var"] == base:
                        # check operator: only '==' considered protective
                        if ch.get("operator") == "==":
                            guarded = True
                # if function contains 'onlyOwner' token in signature or body treat as guarded
                if 'onlyOwner' in fn.get("signature_tail","") or 'onlyOwner' in body:
                    guarded = True

                entry = {"function": fname, "acl_var": base, "loc": w.get("loc")}
                if not guarded:
                    # if there is msg.value guard in function, mark as potentially intended
                    if mv_checks:
                        entry["classification"] = "PotentiallyIntended"
                        entry["reason"] = "Guarded by msg.value check (possible intended ownership purchase)"
                        potential_intended.append(entry)
                    else:
                        entry["classification"] = "VACC"
                        vaccs.append(entry)
                else:
                    entry["classification"] = "Protected"

            # Evaluate sinks for MACC
            for s in sinks:
                # determine if guarded by access check in same function
                guarded = False
                for ch in checks:
                    if ch["var"] and ch.get("operator") == "==":
                        guarded = True
                # also check onlyOwner token
                if 'onlyOwner' in fn.get("signature_tail","") or 'onlyOwner' in body:
                    guarded = True
                sink_entry = {"function": fname, "sink": s["type"], "target": s.get("target") or s.get("arg"), "loc": s.get("loc")}
                if not guarded:
                    sink_entry["classification"] = "MACC"
                    maccs.append(sink_entry)
                else:
                    sink_entry["classification"] = "Protected"

            # record tx.origin usage
            if txorigin:
                taint_findings.append({"function": fname, "issue": "tx.origin usage", "loc": None})

        # If no access checks found but contract uses owner variable, mark lack
        if not access_checks and any(v.lower() == "owner" for v in state_vars):
            # note: not a vulnerability by itself; just record absence of explicit checks found
            pass

        found["contracts"].append({
            "name": cname,
            "state_vars": sorted(list(state_vars)),
            "functions": [fn["name"] for fn in funcs],
            "access_checks": access_checks,
            "vaccs": vaccs,
            "maccs": maccs,
            "potentially_intended": potential_intended,
            "taint_findings": taint_findings
        })

    return found

# -------------------------
# Report generation (markdown)
# -------------------------
def generate_markdown(report, outpath="data/report.md"):
    os.makedirs(os.path.dirname(outpath) or ".", exist_ok=True)
    lines = []
    lines.append("# Smart Contract Security Report\n")
    lines.append(f"Generated on: {report.get('generated_on')}\n")

    for c in report["contracts"]:
        lines.append(f"## File: `{report['file']}`\n")
        lines.append(f"### Contract: `{c['name']}`\n")
        lines.append("\n### Access Control State Variables")
        if c["state_vars"]:
            for v in c["state_vars"]:
                lines.append(f"- {v}")
        else:
            lines.append("- _None detected_")

        lines.append("\n### Access Control Checks")
        if c["access_checks"]:
            for ac in c["access_checks"]:
                lines.append(f"- {ac['function']}: {ac['cond']} (state var: {ac['var']})")
        else:
            lines.append("- _No access checks detected_")

        lines.append("\n---\n")
        lines.append("\n### Violated Access Control Checks (VACC)")
        if c["vaccs"]:
            for v in c["vaccs"]:
                lines.append(f"- `{v['function']}()` writes `{v['acl_var']}` → 🟥 **VACC** (unguarded write)")
        else:
            lines.append("- _No violated access control checks detected_")

        lines.append("\n### Missing Access Control Checks (MACC)")
        if c["maccs"]:
            for m in c["maccs"]:
                lines.append(f"- `{m['function']}()` has sink `{m['sink']}` (target: {m['target']}) → 🟥 **MACC** (no guarding by msg.sender==acl_var)")
        else:
            lines.append("- _No missing access control checks detected_")

        lines.append("\n### Potentially Intended Behaviors")
        if c["potentially_intended"]:
            for p in c["potentially_intended"]:
                lines.append(f"- `{p['function']}()` writes `{p['acl_var']}` but guarded by msg.value -> _Potentially Intended_")
        else:
            lines.append("- _No potentially intended behaviors detected_")

        lines.append("\n### Other findings (tx.origin / misc)")
        if c["taint_findings"]:
            for t in c["taint_findings"]:
                lines.append(f"- `{t['function']}()`: {t['issue']}")
        else:
            lines.append("- _No other findings_")

        lines.append("\n---\n\n")

    with open(outpath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    print(f"✅ Markdown report written to {outpath}")

# -------------------------
# Entrypoint
# -------------------------
def main():
    if len(sys.argv) != 2:
        print("Usage: python backend/run_full_scan.py path/to/contract.sol")
        sys.exit(1)
    sol = sys.argv[1]
    if not os.path.exists(sol):
        print("File not found:", sol)
        sys.exit(1)
    report = analyze_file(sol)
    outmd = "data/report.md"
    generate_markdown(report, outmd)
    print("Done.")

if __name__ == "__main__":
    main()


#python run_full_scan.py ../contracts/difficult.sol

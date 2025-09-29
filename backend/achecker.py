#!/usr/bin/env python3
"""
achecker.py
Simplified AChecker-style pipeline:
  1) identify access-control checks and access-control state variables (ACL vars)
  2) run lightweight taint-like checks for writes to ACL vars (VACC) and critical sinks (MACC)
  3) do simple "potentially intended behavior" filtering (heuristics)
  4) write JSON + Markdown reports to backend/data/

This file assumes these helper modules exist in backend/:
 - parser.py     (provides parse_file, iter_contracts, iter_functions, get_state_vars)
 - accesscheck.py (optional; we use it when present)
 - taint_engine.py (optional; not required here)
 - symbolic_filter.py (provides is_guarded_by_msgsender_state) -> used if present
If some helpers are missing, the script falls back to simpler heuristics.
"""

import os
import sys
import json
from collections import defaultdict

# Try to import your local helpers from backend/
try:
    from parser import parse_file, iter_contracts, iter_functions, get_state_vars
except Exception:
    # fallback to solidity_parser parse_file directly if parser.py is not present
    from solidity_parser import parser as solparser

    def parse_file(path):
        return solparser.parse_file(path)

    def iter_contracts(ast):
        # AST structure: top-level 'children', find ContractDefinition
        for child in ast.get("children", []):
            if child.get("type") == "ContractDefinition":
                yield child

    def iter_functions(contract_node):
        for n in contract_node.get("subNodes", []):
            if n.get("type") == "FunctionDefinition":
                yield n

    def get_state_vars(contract_node):
        out = {}
        for n in contract_node.get("subNodes", []):
            if n.get("type") == "StateVariableDeclaration":
                for v in (n.get("variables") or []):
                    if v.get("name"):
                        out[v["name"]] = v
        return out

# optional helpers
try:
    from accesscheck import find_access_checks
except Exception:
    find_access_checks = None

try:
    from symbolic_filter import is_guarded_by_msgsender_state
except Exception:
    is_guarded_by_msgsender_state = None


# -------------------------
# AST helpers
# -------------------------
def walk_all(node):
    """Yield every dict node in AST subtree (DFS)."""
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from walk_all(v)
    elif isinstance(node, list):
        for it in node:
            yield from walk_all(it)


def node_to_str(node):
    """Very small helper to stringify an AST node for human-readable condition text."""
    try:
        return json.dumps(node)
    except Exception:
        return str(node)


def is_msg_sender(node):
    if not isinstance(node, dict):
        return False
    if node.get("type") == "MemberAccess":
        base = node.get("expression")
        if base and base.get("type") == "Identifier" and base.get("name") == "msg":
            return node.get("memberName") == "sender"
    # recursive check
    for n in walk_all(node):
        if n.get("type") == "MemberAccess":
            base = n.get("expression")
            if base and base.get("type") == "Identifier" and base.get("name") == "msg" and n.get("memberName") == "sender":
                return True
    return False


def is_msg_value(node):
    if not isinstance(node, dict):
        return False
    if node.get("type") == "MemberAccess":
        base = node.get("expression")
        if base and base.get("type") == "Identifier" and base.get("name") == "msg":
            return node.get("memberName") == "value"
    for n in walk_all(node):
        if n.get("type") == "MemberAccess":
            base = n.get("expression")
            if base and base.get("type") == "Identifier" and base.get("name") == "msg" and n.get("memberName") == "value":
                return True
    return False


def find_require_conditions_in_fn(fn):
    """Return list of condition nodes for require(...) calls in function body."""
    conds = []
    body = fn.get("body") or {}
    if body.get("type") != "Block":
        return conds
    for stmt in body.get("statements", []) or []:
        # require(...) is a FunctionCall ExpressionStatement where callee.name == "require"
        if stmt.get("type") == "ExpressionStatement":
            expr = stmt.get("expression")
            if expr and expr.get("type") == "FunctionCall":
                callee = expr.get("expression", {})
                if callee.get("type") == "Identifier" and callee.get("name") == "require":
                    args = expr.get("arguments") or []
                    if args:
                        conds.append(args[0])
    return conds


def find_if_conditions_in_fn(fn):
    """Return list of IfStatement condition nodes in function body."""
    conds = []
    body = fn.get("body") or {}
    if body.get("type") != "Block":
        return conds
    for stmt in body.get("statements", []) or []:
        if stmt.get("type") == "IfStatement":
            cond = stmt.get("condition")
            if cond:
                conds.append(cond)
    return conds


def extract_identifiers(node):
    """Return a set of identifier names found under node."""
    ids = set()
    for n in walk_all(node):
        if n.get("type") == "Identifier" and n.get("name"):
            ids.add(n.get("name"))
    return ids


def extract_indexaccess_base_names(node):
    """Return set of base identifier names used in IndexAccess nodes under node."""
    bases = set()
    for n in walk_all(node):
        if n.get("type") == "IndexAccess":
            base = n.get("base") or {}
            if base.get("type") == "Identifier" and base.get("name"):
                bases.add(base.get("name"))
    return bases


# -------------------------
# AChecker stages (simplified)
# -------------------------
def identify_acl_checks_and_vars(contract_node):
    """
    Identify potential access-control checks and the corresponding state variables (ACL vars).
    Heuristics:
      - Look for require(...) and if(...) conditions that reference msg.sender and read storage
      - If condition references an Identifier that is a state var -> mark that var as ACL var
      - If condition uses IndexAccess with base mapping and index msg.sender -> mapping is ACL var candidate
    Returns:
      - access_checks: list of dicts {function, cond_node, cond_text, related_state_vars}
      - acl_vars: set of state variable names inferred as access-control variables
    """
    access_checks = []
    acl_vars = set()
    state_vars = set(get_state_vars(contract_node).keys())

    for fn in iter_functions(contract_node):
        fname = fn.get("name") or "<constructor>"
        # require (...)
        req_conds = find_require_conditions_in_fn(fn)
        ifconds = find_if_conditions_in_fn(fn)
        cond_nodes = req_conds + ifconds
        for cond in cond_nodes:
            # check if condition depends on msg.sender anywhere
            if not is_msg_sender(cond) and "msg.sender" not in node_to_str(cond):
                continue
            # find identifiers and indexaccess bases
            ids = extract_identifiers(cond)
            bases = extract_indexaccess_base_names(cond)
            related = set()
            for v in ids:
                if v in state_vars:
                    related.add(v)
                    acl_vars.add(v)
            for b in bases:
                # mapping base might be an ACL mapping
                if b in state_vars:
                    related.add(b)
                    acl_vars.add(b)
            access_checks.append({
                "function": fname,
                "cond_text": node_to_str(cond),
                "related_state_vars": list(sorted(related))
            })

    return access_checks, acl_vars


def find_writes_to_statevars(contract_node):
    """
    Find writes (assignments / SSTORE-like patterns) to state variables.
    Return list of tuples: (function_name, var_name_or_mapping_base, stmt_loc, node)
    """
    writes = []
    state_vars = set(get_state_vars(contract_node).keys())

    for fn in iter_functions(contract_node):
        fname = fn.get("name") or "<constructor>"
        body = fn.get("body") or {}
        stmts = body.get("statements", []) if body.get("type") == "Block" else []
        for stmt in stmts:
            for n in walk_all(stmt):
                # Assignment nodes: left can be Identifier (state var) or IndexAccess (mapping)
                if n.get("type") == "Assignment":
                    left = n.get("left") or {}
                    # left identifier -> state var write
                    if left.get("type") == "Identifier":
                        v = left.get("name")
                        if v in state_vars:
                            writes.append((fname, v, stmt.get("loc"), n))
                    # left index access: base may be mapping state var
                    if left.get("type") == "IndexAccess":
                        base = left.get("base") or {}
                        if base.get("type") == "Identifier" and base.get("name") in state_vars:
                            writes.append((fname, base.get("name"), stmt.get("loc"), n))
                # Direct ExpressionStatement writing via low-level or SSTORE pattern not directly captured in source AST:
                # also consider FunctionCall that might be 'selfdestruct' etc. handled elsewhere
    return writes


def find_critical_sinks(contract_node):
    """
    Find critical sink operations:
      - selfdestruct(...)  => missing AC if unguarded
      - delegatecall / call / callcode member calls with address param => potential MACC
    Return list of tuples: (function_name, sink_type, node, stmt_loc)
    """
    sinks = []
    for fn in iter_functions(contract_node):
        fname = fn.get("name") or "<constructor>"
        body = fn.get("body") or {}
        stmts = body.get("statements", []) if body.get("type") == "Block" else []
        for stmt in stmts:
            for n in walk_all(stmt):
                if n.get("type") == "FunctionCall":
                    call_expr = n.get("expression") or {}
                    # direct selfdestruct(...)
                    if call_expr.get("type") == "Identifier" and call_expr.get("name") == "selfdestruct":
                        sinks.append((fname, "selfdestruct", n, stmt.get("loc")))
                    # member access: x.delegatecall(...) / x.call(...) / x.callcode(...)
                    if call_expr.get("type") == "MemberAccess":
                        member = call_expr.get("memberName") or call_expr.get("member")
                        if member in ("delegatecall", "call", "callcode"):
                            sinks.append((fname, "lowlevel_"+member, n, stmt.get("loc")))
    return sinks


def function_has_msgsender_guard(fn):
    """Heuristic: function has any require/if that uses msg.sender (quick check)."""
    for cond in find_require_conditions_in_fn(fn) + find_if_conditions_in_fn(fn):
        if is_msg_sender(cond) or "msg.sender" in node_to_str(cond):
            return True
    return False


def function_has_non_sender_guard(fn):
    """Heuristic: function has guards involving msg.value or numeric checks (used for 'intended' filtering)."""
    for cond in find_require_conditions_in_fn(fn) + find_if_conditions_in_fn(fn):
        # if cond refers to msg.value or does numeric binary ops, it's a candidate non-ACL guard
        if is_msg_value(cond) or ("msg.value" in node_to_str(cond)):
            return True
        # detect simple BinaryOperation nodes with numeric operators
        for n in walk_all(cond):
            if n.get("type") == "BinaryOperation" and n.get("operator") in (">", ">=", "<", "<=", "==", "!="):
                # if neither side mentions msg.sender, treat as numeric guard
                if not is_msg_sender(n.get("left")) and not is_msg_sender(n.get("right")):
                    return True
    return False


# -------------------------
# Main pipeline
# -------------------------
def run_achecker_on_file(path):
    ast = parse_file(path)
    results = {
        "file": path,
        "contracts": []
    }

    for contract in iter_contracts(ast):
        cname = contract.get("name")
        state_vars_map = get_state_vars(contract)
        state_vars = list(state_vars_map.keys())

        # 1) identify ACL checks and ACL vars
        access_checks, acl_vars = identify_acl_checks_and_vars(contract)

        # 2) find writes to state vars (candidate VACC)
        writes = find_writes_to_statevars(contract)

        vaccs = []
        intended = []
        # for each write to a var that is in acl_vars, check whether the function is guarded
        for (fname, var, loc, node) in writes:
            if var not in acl_vars:
                continue
            # get function node to pass to symbolic filter if available
            fn_node = None
            for fn in iter_functions(contract):
                if (fn.get("name") or "<constructor>") == fname:
                    fn_node = fn
                    break
            # Check guard using provided symbolic_filter if available, else fallback to heuristics
            guarded = False
            if is_guarded_by_msgsender_state and fn_node is not None:
                try:
                    # If node has loc we can call filter; otherwise fallback
                    guarded = is_guarded_by_msgsender_state(fn_node, loc, set(state_vars))
                except Exception:
                    guarded = function_has_msgsender_guard(fn_node)
            else:
                guarded = fn_node is not None and function_has_msgsender_guard(fn_node)

            # detect non-sender guard hint (msg.value etc.) to mark as potentially intended
            non_sender_guard = fn_node is not None and function_has_non_sender_guard(fn_node)

            entry = {
                "function": fname,
                "acl_var": var,
                "location": loc,
                "guarded_by_msgsender_state": bool(guarded),
                "potentially_intended_guard": bool(non_sender_guard)
            }

            if not guarded and not non_sender_guard:
                # unguarded write -> VACC
                entry["classification"] = "VACC"  # Violated Access Control Check
                vaccs.append(entry)
            elif not guarded and non_sender_guard:
                # has non-sender guard -> mark as potentially intended behavior (needs SMT)
                entry["classification"] = "PotentiallyIntended"
                intended.append(entry)
            else:
                entry["classification"] = "Protected"
                # protected writes are harmless, don't add to vaccs

        # 3) find critical sinks (MACC)
        sinks = find_critical_sinks(contract)
        maccs = []
        for (fname, sink_type, node, loc) in sinks:
            fn_node = None
            for fn in iter_functions(contract):
                if (fn.get("name") or "<constructor>") == fname:
                    fn_node = fn
                    break
            guarded = False
            if is_guarded_by_msgsender_state and fn_node is not None:
                try:
                    guarded = is_guarded_by_msgsender_state(fn_node, loc, set(state_vars))
                except Exception:
                    guarded = function_has_msgsender_guard(fn_node)
            else:
                guarded = fn_node is not None and function_has_msgsender_guard(fn_node)

            entry = {
                "function": fname,
                "sink": sink_type,
                "location": loc,
                "guarded_by_msgsender_state": bool(guarded)
            }
            if not guarded:
                entry["classification"] = "MACC"  # Missing Access Control Check
                maccs.append(entry)
            else:
                entry["classification"] = "Protected"

        # 4) Compose contract result
        contract_result = {
            "contract": cname,
            "state_vars": state_vars,
            "access_checks": access_checks,
            "acl_vars": list(sorted(acl_vars)),
            "vaccs": vaccs,
            "maccs": maccs,
            "potentially_intended": intended
        }
        results["contracts"].append(contract_result)

    return results


# -------------------------
# Reporting (JSON + Markdown)
# -------------------------
def write_json(results, outdir="data", fname="achecker.json"):
    os.makedirs(outdir, exist_ok=True)
    path = os.path.join(outdir, fname)
    with open(path, "w") as f:
        json.dump(results, f, indent=2)
    print(f"✅ JSON written to {path}", file=sys.stderr)
    return path


def generate_markdown(results, outdir="data", fname="achecker_report.md"):
    os.makedirs(outdir, exist_ok=True)
    path = os.path.join(outdir, fname)
    lines = []
    import datetime
    lines.append("# Smart Contract Security Report\n")
    lines.append(f"Generated on: {datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC\n")
    for c in results.get("contracts", []):
        lines.append(f"## File: `{results['file']}`\n")
        lines.append(f"### Contract: `{c['contract']}`\n")
        lines.append("\n### Access Control State Variables")
        if c["acl_vars"]:
            for v in c["acl_vars"]:
                lines.append(f"- {v}")
        else:
            lines.append("- _None detected_")
        lines.append("\n### Access Control Checks")
        if c["access_checks"]:
            for ac in c["access_checks"]:
                related = ", ".join(ac.get("related_state_vars") or [])
                lines.append(f"- {ac.get('function')}: {ac.get('cond_text')}  (state vars: {related})")
        else:
            lines.append("- _No access checks detected_")

        lines.append("\n---\n")
        lines.append("### Violated Access Control Checks (VACC)")
        if c["vaccs"]:
            for v in c["vaccs"]:
                loc = v.get("location")
                locstr = loc if loc else "_unknown_"
                lines.append(f"- `{v['function']}()` writes `{v['acl_var']}` at {locstr} → 🟥 **VACC** (unguarded write)")
        else:
            lines.append("- _No violated access control checks detected_")

        lines.append("\n### Missing Access Control Checks (MACC)")
        if c["maccs"]:
            for m in c["maccs"]:
                loc = m.get("location")
                locstr = loc if loc else "_unknown_"
                lines.append(f"- `{m['function']}()` has sink `{m['sink']}` at {locstr} → 🟥 **MACC** (no guarding by msg.sender==acl_var)")
        else:
            lines.append("- _No missing access control checks detected_")

        lines.append("\n### Potentially Intended Behaviors")
        if c["potentially_intended"]:
            for p in c["potentially_intended"]:
                loc = p.get("location")
                locstr = loc if loc else "_unknown_"
                lines.append(f"- `{p['function']}()` writes `{p['acl_var']}` at {locstr} but guarded by non-ACL conditions → _Potentially Intended_ (requires manual / SMT check)")
        else:
            lines.append("- _No potentially intended behaviors detected_")

        lines.append("\n---\n\n")

    with open(path, "w") as f:
        f.write("\n".join(lines))
    print(f"✅ Markdown report written to {path}", file=sys.stderr)
    return path


# -------------------------
# Entrypoint
# -------------------------
def main():
    if len(sys.argv) < 2:
        print("Usage: python achecker.py <contract.sol>", file=sys.stderr)
        sys.exit(1)
    path = sys.argv[1]
    results = run_achecker_on_file(path)
    json_path = write_json(results, outdir="data", fname="achecker.json")
    md_path = generate_markdown(results, outdir="data", fname="achecker_report.md")
    print("Done.", file=sys.stderr)


if __name__ == "__main__":
    main()

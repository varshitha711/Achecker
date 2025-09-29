# backend/symbolic_filter.py
from z3 import Int, Solver
import re

def _loc_before(loc_a, loc_b):
    """
    Return True if loc_a (dict with start:{line,col}) is before loc_b.
    If locs are None or missing, be conservative and return False.
    """
    try:
        a = loc_a.get('start')
        b = loc_b.get('start')
        if a is None or b is None:
            return False
        if a['line'] < b['line']:
            return True
        if a['line'] == b['line'] and a['column'] <= b['column']:
            return True
        return False
    except Exception:
        return False

def contains_msg_sender(expr):
    """Return True if expr AST contains msg.sender."""
    if not isinstance(expr, dict):
        return False
    t = expr.get('type')
    if t == 'MemberAccess':
        base = expr.get('expression')
        if base and base.get('type') == 'Identifier' and base.get('name') == 'msg':
            return expr.get('memberName') == 'sender'
    # recursive
    for v in expr.values():
        if isinstance(v, dict) and contains_msg_sender(v):
            return True
        if isinstance(v, list):
            for it in v:
                if isinstance(it, dict) and contains_msg_sender(it):
                    return True
    return False

def contains_state_read(expr, state_var_names):
    """Return True if expr reads one of the contract state variable names."""
    if not isinstance(expr, dict):
        return False
    t = expr.get('type')
    if t == 'Identifier' and expr.get('name') in state_var_names:
        return True
    if t == 'IndexAccess':
        base = expr.get('base')
        if base and base.get('type') == 'Identifier' and base.get('name') in state_var_names:
            return True
    # recursive
    for v in expr.values():
        if isinstance(v, dict) and contains_state_read(v, state_var_names):
            return True
        if isinstance(v, list):
            for it in v:
                if isinstance(it, dict) and contains_state_read(it, state_var_names):
                    return True
    return False

def _extract_condition_from_require(expr):
    """Given a FunctionCall node for require(...), return the first arg (condition) if any."""
    args = expr.get('arguments') or []
    if args:
        return args[0]
    return None

def is_guarded_by_msgsender_state(fn_node, sink_loc, state_var_names):
    """
    Search statements in fn_node that occur before sink_loc and check if any if/require
    condition contains both msg.sender and a state var read. If yes, we consider the sink guarded.
    This is a conservative, lexical check (not full path-sensitivity).
    """
    body = fn_node.get('body') or {}
    stmts = []
    if isinstance(body, dict) and body.get('type') == 'Block':
        stmts = body.get('statements', [])

    for stmt in stmts:
        if not isinstance(stmt, dict):
            continue
        # only consider checks that are lexically before sink
        stmt_loc = stmt.get('loc') or {}
        if sink_loc and not _loc_before(stmt_loc, sink_loc):
            # this statement appears after the sink — skip
            continue

        stype = stmt.get('type')
        # IfStatement: check condition
        if stype == 'IfStatement':
            cond = stmt.get('condition')
            if cond and contains_msg_sender(cond) and contains_state_read(cond, state_var_names):
                return True

        # require(...) as ExpressionStatement -> FunctionCall
        if stype == 'ExpressionStatement':
            expr = stmt.get('expression')
            if expr and expr.get('type') == 'FunctionCall':
                call = expr.get('expression')
                if call and call.get('type') == 'Identifier' and call.get('name') == 'require':
                    cond = _extract_condition_from_require(expr)
                    if cond and contains_msg_sender(cond) and contains_state_read(cond, state_var_names):
                        return True

    # also check function modifiers (quick heuristic)
    modifiers = fn_node.get('modifiers') or []
    for m in modifiers:
        # pattern like {"type": "ModifierInvocation", "name": {"type":"Identifier","name":"onlyOwner"}}
        name = None
        if isinstance(m, dict):
            if m.get('type') == 'ModifierInvocation':
                name_node = m.get('name')
                if isinstance(name_node, dict) and name_node.get('type') == 'Identifier':
                    name = name_node.get('name')
                elif isinstance(name_node, str):
                    name = name_node
        if name:
            # common convention "onlyOwner" indicates an owner guard; conservative accept it
            if re.search(r'owner', name, re.IGNORECASE):
                return True

    return False

def msg_value_constraint_feasible(constraints):
    """
    Very small Z3 check for msg.value numeric constraints.
    constraints: list of tuples like ('ge','msg.value',1000) or ('lt','msg.value',50)
    Returns True if constraints are satisfiable.
    """
    if not constraints:
        return True
    mv = Int('msg_value')
    s = Solver()
    for (op, lhs, rhs) in constraints:
        try:
            rhs_int = int(rhs)
        except Exception:
            # non-integer RHS: cannot decide -> assume feasible
            return True
        if lhs != 'msg.value':
            continue
        if op in ('ge', '>='):
            s.add(mv >= rhs_int)
        elif op in ('gt', '>'):
            s.add(mv > rhs_int)
        elif op in ('le', '<=', 'leq'):
            s.add(mv <= rhs_int)
        elif op in ('lt', '<'):
            s.add(mv < rhs_int)
        elif op in ('eq', '=='):
            s.add(mv == rhs_int)
    return s.check().r.name == 'sat'

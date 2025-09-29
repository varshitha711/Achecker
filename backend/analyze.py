# backend/analyze.py
import sys, json, os
from solidity_parser import parser
from accesscheck import find_access_checks
from taint_engine import analyze_function_for_taint
from symbolic_filter import is_guarded_by_msgsender_state


# ------------------------
# Core Analysis (AccessGuard only)
# ------------------------
def analyze(path):
    ast = parser.parse_file(path)
    report = {"file": path, "contracts": []}

    for contract in ast["children"]:
        if contract.get("type") != "ContractDefinition":
            continue

        cname = contract["name"]
        state_var_names, funcs, findings = [], [], []

        # Collect state vars
        for n in contract.get("subNodes", []):
            if n.get("type") == "StateVariableDeclaration":
                for v in n.get("variables", []):
                    if "name" in v:
                        state_var_names.append(v["name"])

        # Access checks
        checks = find_access_checks(contract)

        # Functions + taint sinks
        for fn in contract.get("subNodes", []):
            if fn.get("type") != "FunctionDefinition":
                continue
            fname = fn.get("name") or "<constructor>"
            funcs.append(fname)

            taint_result = analyze_function_for_taint(fn)
            if taint_result["sinks"]:
                sink_entries = []
                for s in taint_result["sinks"]:
                    sink_loc = s.get("location")
                    guarded = is_guarded_by_msgsender_state(fn, sink_loc, set(state_var_names))
                    confidence = "high (unguarded)" if not guarded else "filtered (guarded by msg.sender)"
                    sink_entries.append({
                        "sink": s.get("sink"),
                        "location": s.get("location"),
                        "guarded": guarded,
                        "confidence": confidence
                    })
                findings.append({
                    "function": fname,
                    "sinks": sink_entries,
                    "tainted_vars": taint_result.get("tainted", [])
                })

        report["contracts"].append({
            "name": cname,
            "state_vars": state_var_names,
            "functions": funcs,
            "access_checks": checks,
            "taint_findings": findings
        })

    return report


# ------------------------
# Markdown Report Generator
# ------------------------
def generate_markdown(report, outfile="report.md"):
    lines = []
    lines.append(f"# AccessGuard Security Report\n")
    lines.append(f"**File analyzed:** `{report['file']}`\n")

    for c in report["contracts"]:
        lines.append(f"## Contract `{c['name']}`\n")
        lines.append(f"### State Variables\n" + (", ".join(c["state_vars"]) or "_None_") + "\n")
        lines.append(f"### Functions\n" + (", ".join(c["functions"]) or "_None_") + "\n")

        # Access controls
        lines.append("### Access Control Checks")
        if c["access_checks"]:
            for ac in c["access_checks"]:
                lines.append(f"- {ac}")
        else:
            lines.append("_No explicit access checks found_")
        lines.append("")

        # Taint sinks
        lines.append("### Access Control Violations (taint sinks)")
        if c["taint_findings"]:
            for f in c["taint_findings"]:
                lines.append(f"- Function `{f['function']}`")
                for s in f["sinks"]:
                    lines.append(f"  - Sink: {s['sink']} @ {s['location']} ({s['confidence']})")
        else:
            lines.append("_No taint-based violations detected_")
        lines.append("")

    os.makedirs("data", exist_ok=True)
    with open(outfile, "w") as f:
        f.write("\n".join(lines))
    print(f"✅ Markdown report written to {outfile}", file=sys.stderr)


# ------------------------
# Entrypoint
# ------------------------
if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python analyze.py <contract.sol>")
        sys.exit(1)

    path = sys.argv[1]
    out = analyze(path)

    # Write JSON report into /data/
    os.makedirs("data", exist_ok=True)
    json_path = os.path.join("data", "flow.json")
    with open(json_path, "w") as f:
        json.dump(out, f, indent=2)
    print(f"✅ JSON report written to {json_path}", file=sys.stderr)

    # Write Markdown report into /data/
    md_path = os.path.join("data", "report.md")
    generate_markdown(out, md_path)

import json
import sys
from datetime import datetime

def json_to_markdown(json_file, md_file):
    with open(json_file, "r") as f:
        data = json.load(f)

    lines = []
    lines.append(f"# Smart Contract Security Report\n")
    lines.append(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    # Handle either one file report or multiple
    contracts_data = data if isinstance(data, list) else [data]

    for report in contracts_data:
        lines.append(f"## File: `{report['file']}`\n")

        for c in report["contracts"]:
            lines.append(f"### Contract: `{c['name']}`\n")
            lines.append(f"**State Variables:** {', '.join(c['state_vars']) or 'None'}\n")
            lines.append(f"**Functions:** {', '.join(c['functions']) or 'None'}\n")

            # Access checks
            lines.append("\n#### Access Control Checks\n")
            if c["access_checks"]:
                for ac in c["access_checks"]:
                    lines.append(f"- Function `{ac['function']}`: {ac['condition']}")
            else:
                lines.append("- No access checks detected")

            # Taint findings
            lines.append("\n#### Taint Analysis Findings\n")
            if c["taint_findings"]:
                for finding in c["taint_findings"]:
                    lines.append(f"- Function `{finding['function']}`:")
                    for s in finding["sinks"]:
                        status = "🟥 **HIGH RISK**" if not s["guarded"] else "🟩 Safe"
                        lines.append(
                            f"  - Sink: `{s['sink']}` at line {s['location']['start']['line']} "
                            f"→ {status} ({s['confidence']})"
                        )
            else:
                lines.append("- No dangerous sinks detected")

            lines.append("\n---\n")

    with open(md_file, "w") as f:
        f.write("\n".join(lines))

    print(f"✅ Report written to {md_file}")

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python report_generator.py <input.json> <output.md>")
        sys.exit(1)
    json_to_markdown(sys.argv[1], sys.argv[2])

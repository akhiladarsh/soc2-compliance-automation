"""
SOC 2 evidence report generator.

Reads JSON evidence files produced by the collectors and
generates a structured HTML report mapped to SOC 2 controls.

Usage:
  python -m reports.generator --evidence evidence/ --output report.html
"""

import argparse
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from collections import defaultdict

log = logging.getLogger(__name__)

# Maps SOC 2 control IDs to human-readable names
CONTROL_NAMES = {
    "CC6.1": "Logical Access - Least Privilege",
    "CC6.2": "Logical Access - User Provisioning",
    "CC6.3": "Logical Access - Multi-Factor Authentication",
    "CC6.6": "Logical Access - Network Controls",
    "CC6.7": "Logical Access - Encryption",
    "CC7.2": "System Operations - Logging and Audit Trails",
    "CC7.3": "System Operations - Monitoring and Alerting",
    "CC8.1": "Change Management - Configuration Tracking",
    "A1.2":  "Availability - Recovery and Backup",
}

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>SOC 2 Compliance Evidence Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
         background: #f8fafc; color: #1e293b; margin: 0; padding: 24px; }}
  .header {{ background: #0f172a; color: #f1f5f9; padding: 32px; border-radius: 10px;
             margin-bottom: 28px; }}
  .header h1 {{ margin: 0 0 8px; font-size: 1.8rem; }}
  .header p {{ margin: 0; color: #94a3b8; font-size: 14px; }}
  .summary {{ display: grid; grid-template-columns: repeat(4, 1fr);
              gap: 16px; margin-bottom: 28px; }}
  .stat {{ background: #fff; border-radius: 8px; padding: 20px;
           border: 1px solid #e2e8f0; text-align: center; }}
  .stat .n {{ font-size: 2.2rem; font-weight: 700; line-height: 1; }}
  .stat .l {{ font-size: 12px; color: #64748b; margin-top: 4px;
              text-transform: uppercase; letter-spacing: .06em; }}
  .n.green {{ color: #16a34a; }} .n.red {{ color: #dc2626; }}
  .n.blue {{ color: #2563eb; }}
  .control-section {{ background: #fff; border: 1px solid #e2e8f0;
                      border-radius: 8px; margin-bottom: 20px; overflow: hidden; }}
  .control-header {{ padding: 16px 20px; background: #f8fafc;
                     border-bottom: 1px solid #e2e8f0;
                     display: flex; align-items: center; gap: 12px; }}
  .control-id {{ font-family: monospace; font-size: 13px; font-weight: 600;
                 color: #2563eb; background: #eff6ff; padding: 3px 8px;
                 border-radius: 4px; }}
  .control-name {{ font-weight: 600; font-size: 15px; }}
  .control-badge {{ margin-left: auto; font-size: 12px; font-weight: 600;
                    padding: 3px 10px; border-radius: 20px; }}
  .badge-pass {{ background: #dcfce7; color: #16a34a; }}
  .badge-fail {{ background: #fee2e2; color: #dc2626; }}
  .badge-mixed {{ background: #fef9c3; color: #a16207; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th {{ padding: 10px 16px; text-align: left; font-size: 11px;
        text-transform: uppercase; letter-spacing: .06em;
        color: #64748b; border-bottom: 1px solid #e2e8f0; }}
  td {{ padding: 10px 16px; font-size: 13px;
        border-bottom: 1px solid #f1f5f9; }}
  tr:last-child td {{ border-bottom: none; }}
  .status-pass {{ color: #16a34a; font-weight: 600; }}
  .status-fail {{ color: #dc2626; font-weight: 600; }}
  .status-info {{ color: #2563eb; font-weight: 600; }}
  .resource {{ font-family: monospace; font-size: 12px; color: #475569; }}
  .footer {{ margin-top: 32px; text-align: center; font-size: 12px; color: #94a3b8; }}
</style>
</head>
<body>
<div class="header">
  <h1>SOC 2 Compliance Evidence Report</h1>
  <p>Generated: {timestamp} | Region: {region} | Total findings: {total}</p>
</div>

<div class="summary">
  <div class="stat"><div class="n blue">{total}</div>
    <div class="l">Total Checks</div></div>
  <div class="stat"><div class="n green">{total_pass}</div>
    <div class="l">Passed</div></div>
  <div class="stat"><div class="n red">{total_fail}</div>
    <div class="l">Failed</div></div>
  <div class="stat"><div class="n {rate_class}">{pass_rate}%</div>
    <div class="l">Pass Rate</div></div>
</div>

{control_sections}

<div class="footer">
  SOC 2 Compliance Automation | github.com/akhiladarsh/soc2-compliance-automation
</div>
</body>
</html>"""

CONTROL_SECTION_TEMPLATE = """
<div class="control-section">
  <div class="control-header">
    <span class="control-id">{control_id}</span>
    <span class="control-name">{control_name}</span>
    <span class="control-badge {badge_class}">{pass_count}/{total_count} passed</span>
  </div>
  <table>
    <thead>
      <tr>
        <th>Status</th>
        <th>Resource</th>
        <th>Detail</th>
      </tr>
    </thead>
    <tbody>
      {rows}
    </tbody>
  </table>
</div>"""

ROW_TEMPLATE = """<tr>
  <td class="status-{status_lower}">{status}</td>
  <td class="resource">{resource}</td>
  <td>{detail}</td>
</tr>"""


def generate(evidence_dir: Path, output_path: Path):
    all_file = evidence_dir / "all-findings.json"
    summary_file = evidence_dir / "summary.json"

    if not all_file.exists():
        raise FileNotFoundError(f"No evidence found at {all_file}. Run collectors first.")

    with open(all_file) as f:
        data = json.load(f)

    findings = data["findings"]
    timestamp = data.get("timestamp", datetime.now(timezone.utc).isoformat())
    region = data.get("region", "unknown")
    total = len(findings)
    total_pass = sum(1 for f in findings if f["status"] == "PASS")
    total_fail = sum(1 for f in findings if f["status"] == "FAIL")
    pass_rate = int(total_pass / total * 100) if total else 0
    rate_class = "green" if pass_rate >= 90 else ("n" if pass_rate >= 70 else "red")

    # Group findings by control
    by_control = defaultdict(list)
    for f in findings:
        by_control[f["control"]].append(f)

    control_sections = []
    for control_id in sorted(by_control.keys()):
        ctrl_findings = by_control[control_id]
        pass_c = sum(1 for f in ctrl_findings if f["status"] == "PASS")
        fail_c = sum(1 for f in ctrl_findings if f["status"] == "FAIL")
        total_c = len(ctrl_findings)
        badge_class = "badge-pass" if fail_c == 0 else (
            "badge-fail" if pass_c == 0 else "badge-mixed"
        )
        rows = "\n".join(
            ROW_TEMPLATE.format(
                status=f["status"],
                status_lower=f["status"].lower(),
                resource=f["resource"],
                detail=f["detail"]
            )
            for f in ctrl_findings
        )
        control_sections.append(CONTROL_SECTION_TEMPLATE.format(
            control_id=control_id,
            control_name=CONTROL_NAMES.get(control_id, control_id),
            badge_class=badge_class,
            pass_count=pass_c,
            total_count=total_c,
            rows=rows
        ))

    html = HTML_TEMPLATE.format(
        timestamp=timestamp,
        region=region,
        total=total,
        total_pass=total_pass,
        total_fail=total_fail,
        pass_rate=pass_rate,
        rate_class=rate_class,
        control_sections="\n".join(control_sections)
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w") as f:
        f.write(html)

    log.info("Report written to %s", output_path)
    print(f"\nReport: {output_path}")
    print(f"Pass rate: {pass_rate}% ({total_pass}/{total})")


def main():
    parser = argparse.ArgumentParser(description="SOC 2 report generator")
    parser.add_argument("--evidence", default="evidence", help="Evidence directory")
    parser.add_argument("--output", default="report.html", help="Output HTML file")
    args = parser.parse_args()
    generate(Path(args.evidence), Path(args.output))


if __name__ == "__main__":
    main()

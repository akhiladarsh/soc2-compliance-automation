"""
Evidence collection runner.

Runs all collectors in sequence, aggregates findings,
writes JSON evidence files, and prints a summary.

Usage:
  python -m collectors.run --output evidence/
  python -m collectors.run --output evidence/ --region us-west-2
  python -m collectors.run --controls cc6,cc7  # Run subset only
"""

import argparse
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import boto3

from collectors.iam import IAMCollector
from collectors.cloudtrail import CloudTrailCollector
from collectors.vpc import VPCCollector
from collectors.kms import KMSCollector
from collectors.config import ConfigCollector

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s"
)
log = logging.getLogger("runner")


COLLECTORS = {
    "iam":         (IAMCollector,         "CC6.1 / CC6.2 / CC6.3"),
    "cloudtrail":  (CloudTrailCollector,  "CC7.2"),
    "vpc":         (VPCCollector,         "CC6.6"),
    "kms":         (KMSCollector,         "CC6.7"),
    "config":      (ConfigCollector,      "CC8.1"),
}


def run(output_dir: Path, region: str, selected: list[str]) -> dict:
    session = boto3.Session(region_name=region)
    timestamp = datetime.now(timezone.utc).isoformat()
    all_findings = []
    summary = {"timestamp": timestamp, "region": region, "collectors": {}}

    output_dir.mkdir(parents=True, exist_ok=True)

    for name, (CollectorClass, controls) in COLLECTORS.items():
        if selected and name not in selected:
            continue

        log.info("Running %s collector (%s)", name, controls)
        try:
            collector = CollectorClass(session=session)
            findings = collector.collect()
            serialised = collector.to_dict(findings)
        except Exception as e:
            log.error("Collector %s failed: %s", name, e)
            summary["collectors"][name] = {"status": "ERROR", "error": str(e)}
            continue

        pass_count = sum(1 for f in findings if f.status == "PASS")
        fail_count = sum(1 for f in findings if f.status == "FAIL")
        total = len(findings)

        summary["collectors"][name] = {
            "controls": controls,
            "total": total,
            "pass": pass_count,
            "fail": fail_count,
            "pass_rate": f"{pass_count/total*100:.0f}%" if total else "N/A"
        }

        # Write per-collector evidence file
        evidence_file = output_dir / f"{name}.json"
        with open(evidence_file, "w") as f:
            json.dump({
                "collector": name,
                "controls": controls,
                "timestamp": timestamp,
                "region": region,
                "findings": serialised
            }, f, indent=2, default=str)

        all_findings.extend(serialised)
        log.info("%s: %d/%d passed", name, pass_count, total)

    # Write combined evidence file
    combined_file = output_dir / "all-findings.json"
    with open(combined_file, "w") as f:
        json.dump({
            "timestamp": timestamp,
            "region": region,
            "total_findings": len(all_findings),
            "findings": all_findings
        }, f, indent=2, default=str)

    # Write summary
    summary_file = output_dir / "summary.json"
    with open(summary_file, "w") as f:
        json.dump(summary, f, indent=2)

    return summary


def print_summary(summary: dict) -> int:
    total_fail = 0
    print("\n" + "="*60)
    print(f"SOC 2 Evidence Collection Summary")
    print(f"Timestamp: {summary['timestamp']}")
    print(f"Region:    {summary['region']}")
    print("="*60)
    for name, data in summary["collectors"].items():
        if data.get("status") == "ERROR":
            print(f"  ERROR  {name}: {data['error']}")
            continue
        icon = "PASS" if data["fail"] == 0 else "FAIL"
        total_fail += data["fail"]
        print(f"  {icon}  {name:15} {data['controls']:20} "
              f"{data['pass']}/{data['total']} passed ({data['pass_rate']})")
    print("="*60)
    print(f"Total failures: {total_fail}")
    return total_fail


def main():
    parser = argparse.ArgumentParser(description="SOC 2 evidence collector")
    parser.add_argument("--output", default="evidence", help="Output directory")
    parser.add_argument("--region", default=os.environ.get("AWS_REGION", "us-east-1"))
    parser.add_argument("--controls", help="Comma-separated list of collectors to run")
    parser.add_argument("--fail-on-findings", action="store_true",
                        help="Exit with code 1 if any FAIL findings")
    args = parser.parse_args()

    selected = [c.strip() for c in args.controls.split(",")] if args.controls else []
    summary = run(Path(args.output), args.region, selected)
    failures = print_summary(summary)

    if args.fail_on_findings and failures > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()

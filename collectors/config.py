"""
AWS Config evidence collector.

Covers SOC 2 control:
  CC8.1  Change management - configuration tracking and compliance

Checks that AWS Config is enabled and pulls compliance
status of all Config rules as audit evidence.
"""

import logging
from dataclasses import dataclass, asdict
from typing import Optional

import boto3
from botocore.exceptions import ClientError

log = logging.getLogger(__name__)


@dataclass
class ConfigFinding:
    control: str
    resource: str
    status: str
    detail: str
    evidence: dict


class ConfigCollector:

    def __init__(self, session: Optional[boto3.Session] = None):
        self.session = session or boto3.Session()
        self.config = self.session.client("config")

    def collect(self) -> list[ConfigFinding]:
        findings = []
        findings.extend(self._check_recorder())
        findings.extend(self._check_rules())
        return findings

    def _check_recorder(self) -> list[ConfigFinding]:
        findings = []
        try:
            recorders = self.config.describe_configuration_recorders()["ConfigurationRecorders"]
            statuses = self.config.describe_configuration_recorder_status()[
                "ConfigurationRecordersStatus"
            ]
        except ClientError as e:
            findings.append(ConfigFinding(
                control="CC8.1",
                resource="config:recorder",
                status="FAIL",
                detail=f"Could not check Config recorder: {e}",
                evidence={}
            ))
            return findings

        if not recorders:
            findings.append(ConfigFinding(
                control="CC8.1",
                resource="config:recorder",
                status="FAIL",
                detail="AWS Config recorder is not configured in this region",
                evidence={}
            ))
            return findings

        for status in statuses:
            is_recording = status.get("recording", False)
            name = status.get("name", "default")
            findings.append(ConfigFinding(
                control="CC8.1",
                resource=f"config:recorder:{name}",
                status="PASS" if is_recording else "FAIL",
                detail=f"Config recorder '{name}' is {'recording' if is_recording else 'NOT recording'}",
                evidence={
                    "recorder_name": name,
                    "recording": is_recording,
                    "last_status": status.get("lastStatus"),
                    "last_start_time": str(status.get("lastStartTime"))
                }
            ))

        return findings

    def _check_rules(self) -> list[ConfigFinding]:
        findings = []
        try:
            paginator = self.config.get_paginator("describe_compliance_by_config_rule")
            for page in paginator.paginate():
                for rule in page["ComplianceByConfigRules"]:
                    rule_name = rule["ConfigRuleName"]
                    compliance = rule["Compliance"]["ComplianceType"]
                    status = "PASS" if compliance == "COMPLIANT" else (
                        "FAIL" if compliance == "NON_COMPLIANT" else "INFO"
                    )
                    findings.append(ConfigFinding(
                        control="CC8.1",
                        resource=f"config:rule:{rule_name}",
                        status=status,
                        detail=f"Config rule '{rule_name}': {compliance}",
                        evidence={
                            "rule_name": rule_name,
                            "compliance_type": compliance,
                        }
                    ))
        except ClientError as e:
            log.warning("Could not list Config rule compliance: %s", e)

        return findings

    def to_dict(self, findings: list[ConfigFinding]) -> list[dict]:
        return [asdict(f) for f in findings]

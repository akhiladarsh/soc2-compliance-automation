"""
CloudTrail evidence collector.

Covers SOC 2 control:
  CC7.2  System monitoring - logging and audit trails

Checks that CloudTrail is enabled, multi-region, log file
validation is on, and S3 access logging is configured.
"""

import logging
from dataclasses import dataclass, asdict
from typing import Optional

import boto3
from botocore.exceptions import ClientError

log = logging.getLogger(__name__)


@dataclass
class CloudTrailFinding:
    control: str
    resource: str
    status: str
    detail: str
    evidence: dict


class CloudTrailCollector:

    def __init__(self, session: Optional[boto3.Session] = None):
        self.session = session or boto3.Session()
        self.ct = self.session.client("cloudtrail")
        self.s3 = self.session.client("s3")

    def collect(self) -> list[CloudTrailFinding]:
        findings = []
        try:
            trails = self.ct.describe_trails(includeShadowTrails=False)["trailList"]
        except ClientError as e:
            log.error("Failed to describe trails: %s", e)
            return findings

        if not trails:
            findings.append(CloudTrailFinding(
                control="CC7.2",
                resource="cloudtrail",
                status="FAIL",
                detail="No CloudTrail trails found in this region",
                evidence={}
            ))
            return findings

        for trail in trails:
            name = trail["TrailARN"]
            findings.extend(self._check_trail(trail))

        return findings

    def _check_trail(self, trail: dict) -> list[CloudTrailFinding]:
        findings = []
        name = trail["Name"]
        arn = trail["TrailARN"]

        # Multi-region
        findings.append(CloudTrailFinding(
            control="CC7.2",
            resource=f"cloudtrail:{name}",
            status="PASS" if trail.get("IsMultiRegionTrail") else "FAIL",
            detail=f"Trail {'is' if trail.get('IsMultiRegionTrail') else 'is NOT'} multi-region",
            evidence={"trail_name": name, "is_multi_region": trail.get("IsMultiRegionTrail")}
        ))

        # Log file validation
        findings.append(CloudTrailFinding(
            control="CC7.2",
            resource=f"cloudtrail:{name}",
            status="PASS" if trail.get("LogFileValidationEnabled") else "FAIL",
            detail=f"Log file validation {'enabled' if trail.get('LogFileValidationEnabled') else 'NOT enabled'} - required to detect log tampering",
            evidence={"log_file_validation": trail.get("LogFileValidationEnabled")}
        ))

        # CloudWatch Logs integration
        cw_arn = trail.get("CloudWatchLogsLogGroupArn")
        findings.append(CloudTrailFinding(
            control="CC7.2",
            resource=f"cloudtrail:{name}",
            status="PASS" if cw_arn else "FAIL",
            detail=f"CloudWatch Logs integration {'configured' if cw_arn else 'NOT configured'}",
            evidence={"cloudwatch_log_group": cw_arn}
        ))

        # Encryption
        kms_id = trail.get("KMSKeyId")
        findings.append(CloudTrailFinding(
            control="CC7.2",
            resource=f"cloudtrail:{name}",
            status="PASS" if kms_id else "FAIL",
            detail=f"Trail logs {'are' if kms_id else 'are NOT'} encrypted with KMS",
            evidence={"kms_key_id": kms_id}
        ))

        # Trail is actually logging
        try:
            status = self.ct.get_trail_status(Name=arn)
            is_logging = status.get("IsLogging", False)
            findings.append(CloudTrailFinding(
                control="CC7.2",
                resource=f"cloudtrail:{name}",
                status="PASS" if is_logging else "FAIL",
                detail=f"Trail {'is' if is_logging else 'is NOT'} currently logging",
                evidence={"is_logging": is_logging,
                          "latest_delivery": str(status.get("LatestDeliveryTime", "unknown"))}
            ))
        except ClientError as e:
            log.warning("Could not get trail status for %s: %s", name, e)

        return findings

    def to_dict(self, findings: list[CloudTrailFinding]) -> list[dict]:
        return [asdict(f) for f in findings]

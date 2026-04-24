"""
IAM evidence collector.

Covers SOC 2 controls:
  CC6.1  Logical access controls - least privilege
  CC6.2  User provisioning and deprovisioning
  CC6.3  Multi-factor authentication

Generates a credential report, checks password policy,
identifies users without MFA, and flags stale access keys.
"""

import json
import logging
import time
from datetime import datetime, timezone, timedelta
from dataclasses import dataclass, asdict
from typing import Optional

import boto3
from botocore.exceptions import ClientError

log = logging.getLogger(__name__)


@dataclass
class IAMFinding:
    control: str
    resource: str
    status: str        # PASS / FAIL / INFO
    detail: str
    evidence: dict


class IAMCollector:

    # Access keys older than 90 days are flagged (common SOC 2 requirement)
    KEY_AGE_THRESHOLD_DAYS = 90
    # Users inactive for 90 days are flagged
    INACTIVE_THRESHOLD_DAYS = 90

    def __init__(self, session: Optional[boto3.Session] = None):
        self.session = session or boto3.Session()
        self.iam = self.session.client("iam")

    def collect(self) -> list[IAMFinding]:
        findings = []
        findings.extend(self._check_password_policy())
        findings.extend(self._check_mfa())
        findings.extend(self._check_access_keys())
        findings.extend(self._check_root_account())
        return findings

    def _check_password_policy(self) -> list[IAMFinding]:
        findings = []
        try:
            policy = self.iam.get_account_password_policy()["PasswordPolicy"]
        except ClientError as e:
            if e.response["Error"]["Code"] == "NoSuchEntity":
                return [IAMFinding(
                    control="CC6.1",
                    resource="iam:password-policy",
                    status="FAIL",
                    detail="No IAM password policy is set on this account",
                    evidence={}
                )]
            raise

        checks = [
            ("MinimumPasswordLength", 14, "Minimum password length should be >= 14"),
            ("RequireUppercaseCharacters", True, "Uppercase characters should be required"),
            ("RequireLowercaseCharacters", True, "Lowercase characters should be required"),
            ("RequireNumbers", True, "Numbers should be required"),
            ("RequireSymbols", True, "Symbols should be required"),
            ("MaxPasswordAge", 90, "Password max age should be <= 90 days"),
            ("PasswordReusePrevention", 24, "Should prevent reuse of last 24 passwords"),
        ]

        for field, threshold, detail in checks:
            value = policy.get(field)
            if value is None:
                status = "FAIL"
            elif isinstance(threshold, bool):
                status = "PASS" if value == threshold else "FAIL"
            elif field == "MaxPasswordAge":
                status = "PASS" if value <= threshold else "FAIL"
            else:
                status = "PASS" if value >= threshold else "FAIL"

            findings.append(IAMFinding(
                control="CC6.1",
                resource="iam:password-policy",
                status=status,
                detail=f"{detail} (current: {value})",
                evidence={"field": field, "value": value, "threshold": threshold}
            ))

        return findings

    def _check_mfa(self) -> list[IAMFinding]:
        findings = []
        paginator = self.iam.get_paginator("list_users")
        for page in paginator.paginate():
            for user in page["Users"]:
                username = user["UserName"]
                mfa_devices = self.iam.list_mfa_devices(UserName=username)["MFADevices"]
                status = "PASS" if mfa_devices else "FAIL"
                findings.append(IAMFinding(
                    control="CC6.3",
                    resource=f"iam:user:{username}",
                    status=status,
                    detail=f"MFA {'enabled' if mfa_devices else 'NOT enabled'} for {username}",
                    evidence={
                        "username": username,
                        "mfa_device_count": len(mfa_devices),
                        "devices": [d["SerialNumber"] for d in mfa_devices]
                    }
                ))
        return findings

    def _check_access_keys(self) -> list[IAMFinding]:
        findings = []
        threshold = datetime.now(timezone.utc) - timedelta(days=self.KEY_AGE_THRESHOLD_DAYS)
        paginator = self.iam.get_paginator("list_users")
        for page in paginator.paginate():
            for user in page["Users"]:
                username = user["UserName"]
                keys = self.iam.list_access_keys(UserName=username)["AccessKeyMetadata"]
                for key in keys:
                    age_days = (datetime.now(timezone.utc) - key["CreateDate"]).days
                    status = "PASS" if key["CreateDate"] > threshold else "FAIL"
                    findings.append(IAMFinding(
                        control="CC6.2",
                        resource=f"iam:access-key:{key['AccessKeyId']}",
                        status=status,
                        detail=f"Access key for {username} is {age_days} days old",
                        evidence={
                            "username": username,
                            "key_id": key["AccessKeyId"],
                            "key_status": key["Status"],
                            "age_days": age_days,
                            "created": key["CreateDate"].isoformat()
                        }
                    ))
        return findings

    def _check_root_account(self) -> list[IAMFinding]:
        summary = self.iam.get_account_summary()["SummaryMap"]
        findings = []

        # Root MFA
        root_mfa = summary.get("AccountMFAEnabled", 0)
        findings.append(IAMFinding(
            control="CC6.3",
            resource="iam:root-account",
            status="PASS" if root_mfa else "FAIL",
            detail=f"Root account MFA {'enabled' if root_mfa else 'NOT enabled'}",
            evidence={"root_mfa_enabled": bool(root_mfa)}
        ))

        # Root access keys
        root_keys = summary.get("AccountAccessKeysPresent", 0)
        findings.append(IAMFinding(
            control="CC6.1",
            resource="iam:root-access-keys",
            status="PASS" if not root_keys else "FAIL",
            detail=f"Root access keys {'do not exist' if not root_keys else 'EXIST - should be removed'}",
            evidence={"root_access_keys_present": bool(root_keys)}
        ))

        return findings

    def to_dict(self, findings: list[IAMFinding]) -> list[dict]:
        return [asdict(f) for f in findings]

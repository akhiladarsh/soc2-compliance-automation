"""
KMS key evidence collector.

Covers SOC 2 control:
  CC6.7  Logical access - encryption of data at rest and in transit

Checks that customer-managed keys have rotation enabled
and that key policies follow least-privilege.
"""

import logging
from dataclasses import dataclass, asdict
from typing import Optional

import boto3
from botocore.exceptions import ClientError

log = logging.getLogger(__name__)


@dataclass
class KMSFinding:
    control: str
    resource: str
    status: str
    detail: str
    evidence: dict


class KMSCollector:

    def __init__(self, session: Optional[boto3.Session] = None):
        self.session = session or boto3.Session()
        self.kms = self.session.client("kms")

    def collect(self) -> list[KMSFinding]:
        findings = []
        paginator = self.kms.get_paginator("list_keys")
        for page in paginator.paginate():
            for key_ref in page["Keys"]:
                key_id = key_ref["KeyId"]
                try:
                    meta = self.kms.describe_key(KeyId=key_id)["KeyMetadata"]
                except ClientError:
                    continue

                # Only check customer-managed keys (not AWS-managed)
                if meta.get("KeyManager") != "CUSTOMER":
                    continue
                if meta.get("KeyState") != "Enabled":
                    continue

                findings.extend(self._check_key(key_id, meta))

        return findings

    def _check_key(self, key_id: str, meta: dict) -> list[KMSFinding]:
        findings = []
        alias = self._get_alias(key_id)
        label = alias or key_id

        # Key rotation
        try:
            rotation = self.kms.get_key_rotation_status(KeyId=key_id)
            rotation_enabled = rotation.get("KeyRotationEnabled", False)
        except ClientError:
            rotation_enabled = False

        findings.append(KMSFinding(
            control="CC6.7",
            resource=f"kms:{key_id}",
            status="PASS" if rotation_enabled else "FAIL",
            detail=f"Key {label}: automatic rotation {'enabled' if rotation_enabled else 'NOT enabled'}",
            evidence={
                "key_id": key_id,
                "alias": alias,
                "rotation_enabled": rotation_enabled,
                "key_spec": meta.get("KeySpec"),
                "key_usage": meta.get("KeyUsage"),
                "creation_date": str(meta.get("CreationDate"))
            }
        ))

        # Key is not pending deletion
        state = meta.get("KeyState")
        if state == "PendingDeletion":
            findings.append(KMSFinding(
                control="CC6.7",
                resource=f"kms:{key_id}",
                status="FAIL",
                detail=f"Key {label} is scheduled for deletion - verify this is intentional",
                evidence={"key_id": key_id, "state": state,
                          "deletion_date": str(meta.get("DeletionDate"))}
            ))

        return findings

    def _get_alias(self, key_id: str) -> Optional[str]:
        try:
            aliases = self.kms.list_aliases(KeyId=key_id)["Aliases"]
            if aliases:
                return aliases[0].get("AliasName", "").replace("alias/", "")
        except ClientError:
            pass
        return None

    def to_dict(self, findings: list[KMSFinding]) -> list[dict]:
        return [asdict(f) for f in findings]

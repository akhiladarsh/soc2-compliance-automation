"""
VPC and network evidence collector.

Covers SOC 2 control:
  CC6.6  Logical access - network controls and segmentation

Checks security group hygiene, VPC flow logs, and
unrestricted ingress rules that would fail a SOC 2 audit.
"""

import logging
from dataclasses import dataclass, asdict
from typing import Optional

import boto3

log = logging.getLogger(__name__)


@dataclass
class VPCFinding:
    control: str
    resource: str
    status: str
    detail: str
    evidence: dict


class VPCCollector:

    # Ports that must never be open to 0.0.0.0/0 or ::/0
    RESTRICTED_PORTS = [22, 3389, 5432, 3306, 1433, 27017, 6379, 9200]

    def __init__(self, session: Optional[boto3.Session] = None):
        self.session = session or boto3.Session()
        self.ec2 = self.session.client("ec2")

    def collect(self) -> list[VPCFinding]:
        findings = []
        findings.extend(self._check_security_groups())
        findings.extend(self._check_flow_logs())
        findings.extend(self._check_default_vpc())
        return findings

    def _check_security_groups(self) -> list[VPCFinding]:
        findings = []
        paginator = self.ec2.get_paginator("describe_security_groups")
        for page in paginator.paginate():
            for sg in page["SecurityGroups"]:
                sg_id = sg["GroupId"]
                sg_name = sg.get("GroupName", sg_id)
                for perm in sg.get("IpPermissions", []):
                    from_port = perm.get("FromPort", 0)
                    to_port = perm.get("ToPort", 65535)
                    for cidr in perm.get("IpRanges", []):
                        if cidr.get("CidrIp") in ("0.0.0.0/0", "::/0"):
                            for restricted in self.RESTRICTED_PORTS:
                                if from_port <= restricted <= to_port:
                                    findings.append(VPCFinding(
                                        control="CC6.6",
                                        resource=f"ec2:security-group:{sg_id}",
                                        status="FAIL",
                                        detail=f"SG {sg_name} allows port {restricted} from 0.0.0.0/0",
                                        evidence={
                                            "sg_id": sg_id,
                                            "sg_name": sg_name,
                                            "port": restricted,
                                            "cidr": cidr.get("CidrIp")
                                        }
                                    ))
                    # Check for all-traffic open
                    if not perm.get("FromPort") and not perm.get("ToPort"):
                        for cidr in perm.get("IpRanges", []):
                            if cidr.get("CidrIp") == "0.0.0.0/0":
                                findings.append(VPCFinding(
                                    control="CC6.6",
                                    resource=f"ec2:security-group:{sg_id}",
                                    status="FAIL",
                                    detail=f"SG {sg_name} allows ALL traffic from 0.0.0.0/0",
                                    evidence={"sg_id": sg_id, "sg_name": sg_name}
                                ))
        if not findings:
            findings.append(VPCFinding(
                control="CC6.6",
                resource="ec2:security-groups",
                status="PASS",
                detail="No security groups found with unrestricted access to sensitive ports",
                evidence={}
            ))
        return findings

    def _check_flow_logs(self) -> list[VPCFinding]:
        findings = []
        vpcs = self.ec2.describe_vpcs()["Vpcs"]
        for vpc in vpcs:
            vpc_id = vpc["VpcId"]
            flow_logs = self.ec2.describe_flow_logs(
                Filters=[{"Name": "resource-id", "Values": [vpc_id]}]
            )["FlowLogs"]
            active = [fl for fl in flow_logs if fl.get("FlowLogStatus") == "ACTIVE"]
            findings.append(VPCFinding(
                control="CC6.6",
                resource=f"ec2:vpc:{vpc_id}",
                status="PASS" if active else "FAIL",
                detail=f"VPC {vpc_id} {'has' if active else 'does NOT have'} active flow logs",
                evidence={
                    "vpc_id": vpc_id,
                    "flow_log_count": len(active),
                    "destinations": [fl.get("LogDestination") for fl in active]
                }
            ))
        return findings

    def _check_default_vpc(self) -> list[VPCFinding]:
        findings = []
        vpcs = self.ec2.describe_vpcs(
            Filters=[{"Name": "isDefault", "Values": ["true"]}]
        )["Vpcs"]
        for vpc in vpcs:
            findings.append(VPCFinding(
                control="CC6.6",
                resource=f"ec2:vpc:{vpc['VpcId']}",
                status="FAIL",
                detail=f"Default VPC {vpc['VpcId']} exists and should be deleted if unused",
                evidence={"vpc_id": vpc["VpcId"], "is_default": True}
            ))
        if not findings:
            findings.append(VPCFinding(
                control="CC6.6",
                resource="ec2:default-vpc",
                status="PASS",
                detail="No default VPCs found",
                evidence={}
            ))
        return findings

    def to_dict(self, findings: list[VPCFinding]) -> list[dict]:
        return [asdict(f) for f in findings]

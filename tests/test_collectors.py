"""
Unit tests for SOC 2 evidence collectors.
Uses moto to mock AWS API calls - no real AWS account needed.

Run: pytest tests/ -v
"""

import json
import pytest
from unittest.mock import patch, MagicMock
from collectors.iam import IAMCollector
from collectors.vpc import VPCCollector


class TestIAMCollector:

    def test_no_password_policy_returns_fail(self):
        from botocore.exceptions import ClientError
        mock_iam = MagicMock()
        mock_iam.get_account_password_policy.side_effect = ClientError(
            {"Error": {"Code": "NoSuchEntity", "Message": "No policy"}}, "GetAccountPasswordPolicy"
        )
        mock_iam.get_account_summary.return_value = {
            "SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}
        }
        mock_iam.get_paginator.return_value.paginate.return_value = [{"Users": []}]

        collector = IAMCollector()
        collector.iam = mock_iam
        findings = collector._check_password_policy()

        assert any(f.status == "FAIL" for f in findings)
        assert any("No IAM password policy" in f.detail for f in findings)

    def test_strong_password_policy_passes(self):
        mock_iam = MagicMock()
        mock_iam.get_account_password_policy.return_value = {
            "PasswordPolicy": {
                "MinimumPasswordLength": 14,
                "RequireUppercaseCharacters": True,
                "RequireLowercaseCharacters": True,
                "RequireNumbers": True,
                "RequireSymbols": True,
                "MaxPasswordAge": 90,
                "PasswordReusePrevention": 24,
            }
        }
        collector = IAMCollector()
        collector.iam = mock_iam
        findings = collector._check_password_policy()

        fail_findings = [f for f in findings if f.status == "FAIL"]
        assert len(fail_findings) == 0

    def test_user_without_mfa_fails(self):
        mock_iam = MagicMock()
        mock_iam.get_paginator.return_value.paginate.return_value = [
            {"Users": [{"UserName": "alice"}]}
        ]
        mock_iam.list_mfa_devices.return_value = {"MFADevices": []}

        collector = IAMCollector()
        collector.iam = mock_iam
        findings = collector._check_mfa()

        assert any(f.status == "FAIL" and "alice" in f.detail for f in findings)

    def test_user_with_mfa_passes(self):
        mock_iam = MagicMock()
        mock_iam.get_paginator.return_value.paginate.return_value = [
            {"Users": [{"UserName": "bob"}]}
        ]
        mock_iam.list_mfa_devices.return_value = {
            "MFADevices": [{"SerialNumber": "arn:aws:iam::123:mfa/bob"}]
        }

        collector = IAMCollector()
        collector.iam = mock_iam
        findings = collector._check_mfa()

        assert any(f.status == "PASS" and "bob" in f.detail for f in findings)

    def test_root_without_mfa_fails(self):
        mock_iam = MagicMock()
        mock_iam.get_account_summary.return_value = {
            "SummaryMap": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 0}
        }
        collector = IAMCollector()
        collector.iam = mock_iam
        findings = collector._check_root_account()

        mfa_findings = [f for f in findings if "MFA" in f.detail]
        assert any(f.status == "FAIL" for f in mfa_findings)

    def test_root_access_keys_present_fails(self):
        mock_iam = MagicMock()
        mock_iam.get_account_summary.return_value = {
            "SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 1}
        }
        collector = IAMCollector()
        collector.iam = mock_iam
        findings = collector._check_root_account()

        key_findings = [f for f in findings if "access keys" in f.detail.lower()]
        assert any(f.status == "FAIL" for f in key_findings)


class TestVPCCollector:

    def test_port_22_open_to_world_fails(self):
        mock_ec2 = MagicMock()
        mock_ec2.get_paginator.return_value.paginate.return_value = [{
            "SecurityGroups": [{
                "GroupId": "sg-123",
                "GroupName": "test-sg",
                "IpPermissions": [{
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpProtocol": "tcp",
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    "Ipv6Ranges": []
                }]
            }]
        }]
        collector = VPCCollector()
        collector.ec2 = mock_ec2
        findings = collector._check_security_groups()

        assert any(f.status == "FAIL" and "22" in f.detail for f in findings)

    def test_no_flow_logs_fails(self):
        mock_ec2 = MagicMock()
        mock_ec2.describe_vpcs.return_value = {"Vpcs": [{"VpcId": "vpc-abc"}]}
        mock_ec2.describe_flow_logs.return_value = {"FlowLogs": []}

        collector = VPCCollector()
        collector.ec2 = mock_ec2
        findings = collector._check_flow_logs()

        assert any(f.status == "FAIL" and "vpc-abc" in f.detail for f in findings)

    def test_default_vpc_present_fails(self):
        mock_ec2 = MagicMock()
        mock_ec2.describe_vpcs.return_value = {"Vpcs": [{"VpcId": "vpc-default"}]}

        collector = VPCCollector()
        collector.ec2 = mock_ec2
        findings = collector._check_default_vpc()

        assert any(f.status == "FAIL" for f in findings)

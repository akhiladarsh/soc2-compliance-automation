# SOC 2 Controls Mapping

Maps each SOC 2 Trust Service Criteria control to the collector that
produces evidence for it.

## CC6 - Logical and Physical Access Controls

| Control | Name | Collector | Checks |
|---|---|---|---|
| CC6.1 | Logical access - least privilege | `collectors/iam.py` | Password policy strength, no root access keys |
| CC6.2 | User provisioning and deprovisioning | `collectors/iam.py` | Access key age (>90 days flagged) |
| CC6.3 | Multi-factor authentication | `collectors/iam.py` | MFA status per user, root MFA |
| CC6.6 | Network controls and segmentation | `collectors/vpc.py` | Open security groups, VPC flow logs, default VPC |
| CC6.7 | Encryption of data at rest | `collectors/kms.py` | KMS key rotation, pending deletion |

## CC7 - System Operations

| Control | Name | Collector | Checks |
|---|---|---|---|
| CC7.2 | Logging and audit trails | `collectors/cloudtrail.py` | Trail enabled, multi-region, log validation, KMS encryption, CloudWatch integration |

## CC8 - Change Management

| Control | Name | Collector | Checks |
|---|---|---|---|
| CC8.1 | Configuration tracking | `collectors/config.py` | Config recorder active, Config rule compliance |

## What auditors look for

SOC 2 Type II auditors need evidence that controls were operating
across the entire audit period (typically 6-12 months), not just
on audit day.

Running this pipeline daily produces a dated evidence file for
every day. The S3 bucket becomes the evidence repository.
When auditors ask "show me that MFA was enforced on 15 March,"
you pull `s3://bucket/evidence/2025-03-15/iam.json`.

## Controls not yet automated

The following controls require manual evidence or paid tooling:

| Control | Manual evidence required |
|---|---|
| CC6.4 | Physical access controls (datacenter badge logs) |
| CC6.5 | Identification and authentication (SSO provider logs) |
| CC9.1 | Vendor risk management (contracts, reviews) |
| PI1.x | Processing integrity (application-level audit logs) |

For a full SOC 2 Type II audit, combine this automated evidence
with manual evidence for the controls above.

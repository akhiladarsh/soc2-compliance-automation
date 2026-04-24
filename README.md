# SOC 2 Compliance Automation

Automated evidence collection and reporting pipeline for SOC 2 Type II audits. Python collectors pull evidence from AWS services daily. A report generator maps findings to SOC 2 controls and produces audit-ready output. What used to take weeks of manual evidence gathering runs in minutes.

![CI](https://github.com/akhiladarsh/soc2-compliance-automation/actions/workflows/collect.yml/badge.svg)

## What this does

SOC 2 Type II auditors need evidence that your controls were operating consistently over a period (usually 6-12 months). That evidence comes from logs, configuration exports, access reviews, and policy documents. Collecting it manually means:

- Exporting IAM credential reports
- Downloading CloudTrail logs
- Screenshotting AWS Config compliance dashboards
- Manually checking that MFA is on, password policies are set, encryption is enabled

This project automates all of it. Collectors run on a schedule, store evidence in S3, and a report generator produces a structured HTML report mapped to specific SOC 2 Trust Service Criteria controls.

## SOC 2 controls covered

| Control | Category | Collector |
|---|---|---|
| CC6.1 | Logical access - IAM least privilege | `collectors/iam.py` |
| CC6.2 | Logical access - user provisioning | `collectors/iam.py` |
| CC6.3 | Logical access - MFA | `collectors/iam.py` |
| CC6.6 | Logical access - network controls | `collectors/vpc.py` |
| CC6.7 | Logical access - encryption | `collectors/kms.py` |
| CC7.2 | System monitoring - logging | `collectors/cloudtrail.py` |
| CC7.3 | System monitoring - alerting | `collectors/cloudwatch.py` |
| CC8.1 | Change management - configuration | `collectors/config.py` |
| A1.2 | Availability - backup | `collectors/backup.py` |

## Repository layout

```
collectors/               One Python module per AWS service
  iam.py                  IAM credential report, password policy, MFA status
  cloudtrail.py           Trail config, log validation, S3 access
  vpc.py                  Security groups, NACLs, flow logs
  kms.py                  Key rotation, key policies
  config.py               AWS Config rules and compliance status
  cloudwatch.py           Alarms, log groups, metric filters
  backup.py               Backup plans and recovery point age

controls/                 SOC 2 control definitions
  cc6.py                  CC6.x Logical and Physical Access Controls
  cc7.py                  CC7.x System Operations
  cc8.py                  CC8.x Change Management
  a1.py                   A1.x Availability

reports/
  generator.py            Builds HTML report from evidence
  templates/              Jinja2 HTML templates

.github/workflows/
  collect.yml             Daily evidence collection
  report.yml              On-demand report generation

docs/
  controls-mapping.md     Full control to collector mapping
```

## Running locally

```bash
pip install -r requirements.txt

# Configure AWS credentials
export AWS_PROFILE=your-profile
export AWS_REGION=us-east-1

# Run all collectors
python -m collectors.run --output evidence/

# Generate report
python -m reports.generator --evidence evidence/ --output report.html

# Open report
open report.html
```

## Deploying the scheduled pipeline

```bash
# Set your S3 bucket for evidence storage
export TF_VAR_evidence_bucket=your-soc2-evidence-bucket

# The GitHub Actions workflow runs daily at 01:00 UTC
# Evidence is stored in S3 at: s3://bucket/evidence/YYYY-MM-DD/
# Reports are generated weekly and stored at: s3://bucket/reports/
```

## Author

Akhil Adarsh Suryapagula. Senior Platform Engineer, 8 years AWS. Open to Cloud Security and DevSecOps roles in Germany, Netherlands, Ireland, Sweden, and remote.

- [akhiladarsh.com](https://akhiladarsh.com)
- [linkedin.com/in/akhiladarsh](https://linkedin.com/in/akhiladarsh)

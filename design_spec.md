# Design Spec: s3-bucket-policy-validator

## Product Intent
Validate S3 bucket policies for common misconfigurations and dangerous public access patterns.

## Target User
- Cloud security engineer reviewing bucket policies
- Developer validating policy JSON before deployment

## V1 Outcome
Accept bucket policy JSON and flag common risky statements with clear explanations.

## Inputs
- Bucket policy JSON
- Optional validation profile

## Outputs
- Findings report
- Pass/fail summary

## Non-Goals
- Live AWS account scanning
- IAM graph analysis
- Full cloud posture management

## Acceptance Criteria
- Flags public wildcard and risky principal patterns
- Explains findings in plain language
- Supports local validation only

## As built (2026-11-24)
- Built: bucket policy JSON input; findings report as text or JSON (`--format json`) with a severity and remediation per finding; pass/fail through the exit code (0 no findings, 1 findings, 2 unreadable or not JSON); local validation only.
- Not built: the **optional validation profile** input. There is no profile or config option; the set of checks and their severities are fixed in `validator.py`. Listed in `backlog.md` as unscheduled.
- The "pass/fail summary" is the count line (`N finding(s):` or `No findings`) plus the exit code, not a separate summary section.
- Risky principal patterns: `*`, `{"AWS": "*"}` (also in a list), and Allow statements written with `NotPrincipal` are reported as public. Remaining gaps are in [issues.md](issues.md).

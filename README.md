# s3-bucket-policy-validator

`s3-bucket-policy-validator` reads an S3 bucket policy in JSON and reports statements that make a bucket public or grant broad access. It gives each finding a severity and a fix, and it can print the findings as JSON for a review or a pipeline.

Public buckets are usually made by one statement that nobody read closely. A check before the policy is applied catches it.

## Safe Public Boundary

Reads one local policy file and prints findings. It makes no AWS call, reads no bucket, and changes no policy. A policy names accounts and roles, so keep copies of real policies inside your organisation.

## Install

```bash
pip install .
# or, for development
pip install -e ".[dev]"
```

Requires Python 3.11 or later (`requires-python = ">=3.11"`). Standard library only, no runtime dependencies. The test suite has been run on Python 3.11, 3.12, and 3.13 (see [validation.md](validation.md)).

## Usage

```bash
s3-bucket-policy-validator validate --policy bucket-policy.json
s3-bucket-policy-validator validate --policy bucket-policy.json --format json
```

Demo, from the project folder:

```bash
s3-bucket-policy-validator validate --policy examples/public-read.json     # examples/expected-public-read.txt
s3-bucket-policy-validator validate --policy examples/broad-admin.json     # examples/expected-broad-admin.txt
s3-bucket-policy-validator validate --policy examples/private-with-tls.json   # no findings, exit 0
```

## Checks

| Code | Severity | When |
| --- | --- | --- |
| `public-principal` | high | An Allow statement whose principal is `*`, or `{"AWS": "*"}`, or that uses `NotPrincipal` (which grants access to everyone not named), with no Condition. |
| `conditional-public` | medium | The same public principal, limited only by a Condition. Confirm the condition is what you intend. |
| `wildcard-action` | high | An Allow statement with the action `*` or `s3:*` (any letter case). |
| `no-tls-enforcement` | medium | A public or wildcard Allow is not covered by a TLS Deny: a Deny with principal `*` and an `aws:SecureTransport` false condition whose actions and resources include all of that Allow's. |
| `invalid-effect` | error | `Effect` is not `Allow` or `Deny`. |
| `invalid-statement` | error | A statement, or the policy itself, is not a JSON object. |
| `missing-statement` | error | The policy has no `Statement` key (for example a misspelled `Statements`), or it is empty or null, so there is nothing to check. |

Each finding has a fix in its output. Text output is one count line plus one plain line per finding, with no colour codes, so it reads cleanly in CI logs. In JSON, each finding has `code`, `severity`, `statement`, `message`, and `remediation`. The statement number is 0 for a whole-policy finding.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No findings. |
| 1 | At least one finding. |
| 2 | The file cannot be read or is not JSON (including JSON nested too deeply to parse). |

## Limits

- The checks read the policy document only. The bucket's public-access block settings, object ACLs, and access points are not read, so a public bucket can still be public through them.
- Conditions are not evaluated. A `conditional-public` finding asks for a person to check the condition.
- The TLS check looks for a Deny whose Condition has a `Bool` or `BoolIfExists` operator with the key `aws:SecureTransport` (any letter case) set to `false` (string, JSON boolean, or in a list). A deny written another way, such as `"aws:SecureTransport": "true"` under a `Null` or negated operator, is reported as missing.
- Each public or wildcard Allow needs one such Deny that covers it: principal `*` (or `{"AWS": "*"}`), an `Action` list whose patterns (`*` and `?` wildcards, any letter case) match every action of the Allow, and a `Resource` list whose patterns match every resource of the Allow. A statement with no `Resource` is read as `*`. A Deny written with `NotAction`, `NotResource`, or `NotPrincipal` does not count. The match is on the patterns as written, so `arn:aws:s3:::b/*` in the Deny covers `arn:aws:s3:::b/reports/*` in the Allow, but a Deny listing `s3:GetObject` does not cover an Allow of `s3:Get*`.
- Only `*` and `s3:*` count as wildcard actions. A prefix such as `s3:Get*` is not flagged.
- `NotAction` and `NotResource` on an Allow are not read: the statement is still checked for a public principal and wildcard action. Other top-level keys are not checked, so a policy that has a `Statement` list and also a misspelled extra key is checked on `Statement` alone.

## License

MIT. See [LICENSE](LICENSE).

## Non-goals

- Changing a bucket policy, or reading one from AWS.
- Checking IAM policies on roles or users.

## Development

Run these from the project folder (`security-auth-governance/s3-bucket-policy-validator` in the monorepo), in a project virtualenv:

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -q
ruff check src tests
ruff format --check src tests
```

`pyproject.toml` declares `s3_bucket_policy_validator` as first-party for ruff's import sorting, so lint gives the same result from the project folder or from a parent folder.

See [validation.md](validation.md) for the executed evidence, [issues.md](issues.md) for known defects, and [backlog.md](backlog.md) for planned work.

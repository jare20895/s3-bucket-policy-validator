# Validation

The first run below used Python 3.12, pytest 8, and ruff 0.5 on Linux; later sections record their own versions, and the release run on 2026-12-03 used Python 3.13.18, pytest 9.2.0, and ruff 0.17.6 (with 3.11.3 and 3.12.3 also passing). The installed `s3-bucket-policy-validator` command was run from a fresh virtualenv. No AWS call was made.

## Commands Run

```bash
pytest -q                                              # 11 tests (first run; see the release section for the current 33)
ruff check src tests
validate on examples/public-read.json (exit 1), broad-admin.json (exit 1), private-with-tls.json (exit 0)
pip install . into a fresh virtualenv; the installed report on public-read.json diffed against the golden
```

## Output Produced

- `pytest -q` (first run): `11 passed`. Covers: a public principal and a wildcard action, with the TLS warning; the public principal in the `{"AWS": "*"}` form; a condition making a public principal medium; a private policy with a TLS deny having no findings; an effect that is not Allow or Deny, and a non-object statement, as errors; a policy that is not an object; remediation text on every finding; the CLI exit codes and JSON output; and the three examples giving their documented codes.
- `ruff check src tests`: `All checks passed!` Formatting only.
- `public-read.json`: a high public-principal finding on statement 1, and a medium TLS warning at policy level. Exit 1.
- `broad-admin.json`: a high wildcard-action finding and the TLS warning. Exit 1.
- `private-with-tls.json`: no findings. Exit 0.
- The installed command matched the public-read golden.

## Bugs found during validation

- **The public principal in the object form was missed.** The original check compared the principal to the text `*` only, so `{"AWS": "*"}` passed. The check now looks inside the object and inside lists.
- **A policy-level finding printed as "statement 0".** It now prints `policy`.
- **The original test expected two findings.** The new TLS warning adds a third for the same policy. The test was rewritten to expect the three codes, and the reason is recorded here.

## Why the output is correct

- In `public-read.json`, statement 1 has `"Principal": "*"` and no condition, so it is a high public-principal finding. There is no TLS-only deny, so the policy-level warning is present.
- In `broad-admin.json`, the action is `s3:*`, which is a wildcard, and the principal is a single account root, so it is a wildcard finding, not a public one.
- In `private-with-tls.json`, the principal is a role ARN and the deny covers non-TLS requests, so nothing is flagged.

## Not Verified

- Real bucket configurations, including public-access block settings.

## Overlapping conditions and CI output (2026-11-24)

Run in a project virtualenv (`python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"`), Python 3.13.

```text
$ .venv/bin/pytest -q
17 passed in 0.17s
$ ruff check src tests
All checks passed!
$ ruff format --check src tests
5 files already formatted
```

New tests:

- Two overlapping public Allow statements for `s3:GetObject`, one with a source-IP Condition and one without: `conditional-public` on statement 1 and `public-principal` on statement 2.
- One public statement with `IpAddress` and `StringEquals` conditions and `s3:*`: `conditional-public` and `wildcard-action`.
- A TLS deny whose `Bool` block also holds `aws:ViaAWSService`, next to a `StringNotEquals`: still counts as TLS enforcement.
- A Deny with `aws:SecureTransport: "true"` and `aws:ViaAWSService: "false"`: **not** TLS enforcement.
- `Bool` with a JSON `false`, and `BoolIfExists` with a lower-case key: both count.
- Text output of `broad-admin.json`: a count line and one `- [` line per finding, no ANSI codes, empty stderr.

Bug found: the TLS check was a text match on the Condition, so the `"true"`/`"false"` deny above suppressed the `no-tls-enforcement` warning. The check now reads the operator and the key's value (`_denies_plain_http`).

CI log check (installed command, stdout redirected to a file):

| Policy | Exit | Lines | Widest line |
| --- | --- | --- | --- |
| `broad-admin.json` | 1 | 3 | 156 |
| `private-with-tls.json` | 0 | 1 | 11 |
| `public-read.json` | 1 | 3 | 187 |

All three outputs matched `examples/expected-*.txt` at the time. The release section below has the current widths after the TLS fix text changed.

## Python versions and documented edge cases (2026-11-24)

Each run in a fresh virtualenv with `pip install -e ".[dev]"`, from the project folder:

```text
Python 3.11.18: 17 passed
Python 3.12.3:  17 passed
Python 3.13.18: 17 passed
```

Lint: `ruff check src tests` and `ruff format --check src tests` pass from the project folder (ruff 0.16.9). Run from the parent folder as `ruff check s3-bucket-policy-validator/src s3-bucket-policy-validator/tests`, ruff reports `I001` on `tests/test_validator.py`, because it no longer resolves the package as first-party. The README now says to run ruff from the project folder.

Behaviour confirmed with the installed command and recorded as open issues in [issues.md](issues.md); no code was changed:

- An Allow with `NotPrincipal` and `s3:GetObject`: `No findings`, exit 0.
- A policy with no `Statement` key (or `Statements`): `No findings`, exit 0.
- A public `s3:GetObject` Allow plus a TLS deny on `s3:PutObject` for a different bucket: only `public-principal`; no `no-tls-enforcement`.

All three were fixed before release; see the next section.

## Release fixes (2026-12-03)

Every run used a scratch copy of the project, so no build output was left in the project folder. The release command, `python3 -m venv .venv && . .venv/bin/activate && pip install -q -e ".[dev]" && pytest -q && ruff check src tests`, with Python 3.13.18, pytest 9.2.0, and ruff 0.17.6:

```text
$ pytest -q
.................................                                        [100%]
33 passed in 0.47s
$ ruff check src tests
All checks passed!
$ ruff format --check src tests
5 files already formatted
```

Other interpreters, each in a fresh virtualenv with `pip install -e ".[dev]"`:

```text
Python 3.11.3:  33 passed   (virtualenv made with uv 0.11.32; this python3.11 has no ensurepip)
Python 3.12.3:  33 passed
Python 3.13.18: 33 passed
```

Lint from the parent folder (`ruff check run/src run/tests`) now also prints `All checks passed!`, because `pyproject.toml` declares `s3_bucket_policy_validator` as first-party.

Bugs reproduced with the installed command, then fixed with a regression test each:

| Input | Before | After |
| --- | --- | --- |
| Allow with `NotPrincipal` (one account root) and `s3:GetObject` | `No findings`, exit 0 | `public-principal` and `no-tls-enforcement`, exit 1 |
| `{"Version": "2012-10-17"}`, or the statements under `Statements` | `No findings`, exit 0 | `missing-statement` (error), exit 1 |
| Public `s3:GetObject` Allow on `b/*` plus a TLS deny on `s3:PutObject` for `other-bucket/*` | `public-principal` only | `public-principal` and `no-tls-enforcement` |
| Account-root Allow with `"Action": "S3:*"` | `No findings`, exit 0 | `wildcard-action` and `no-tls-enforcement` |
| A file of 100,000 nested `[` | Python traceback, exit 1 | `cannot read deep.json as JSON: maximum recursion depth exceeded ...` on stderr, exit 2 |

New tests (16, 33 in all): `NotPrincipal` Allow with and without a Condition; `NotPrincipal` on a Deny and `NotPrincipal: "*"` are not public; four policies without a usable `Statement` (missing, empty, null, misspelled); TLS denies on another bucket, another action, or one role do not count; TLS denies covering the Allow's actions and resources by pattern do count; a second exposed Allow outside the deny still warns; a hostile `*a*a*...b` Resource pattern against a 5,000-character resource returns at once; `S3:*` in either case; deeply nested JSON exits 2 with no traceback; the CLI prints a missing `Statement` as `[error] policy` with exit 1; and the text output of the three examples equals `examples/expected-*.txt`.

The `no-tls-enforcement` fix text now says the Deny needs principal `*` and must cover the actions and resources of every public or wildcard Allow, so `expected-public-read.txt` and `expected-broad-admin.txt` were regenerated with the installed command. CI log shape, installed command, stdout redirected:

| Policy | Exit | Lines | Widest line |
| --- | --- | --- | --- |
| `broad-admin.json` | 1 | 3 | 238 |
| `private-with-tls.json` | 0 | 1 | 11 |
| `public-read.json` | 1 | 3 | 238 |

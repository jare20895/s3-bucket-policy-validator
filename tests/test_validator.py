from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from s3_bucket_policy_validator import validate_policy

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
SRC = str(Path(__file__).resolve().parents[1] / "src")
TLS_DENY = {
    "Effect": "Deny",
    "Principal": "*",
    "Action": "s3:*",
    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
}


def codes(policy: object) -> list[str]:
    return [f.code for f in validate_policy(policy)]


def test_a_public_principal_and_a_wildcard_action_are_flagged_with_the_tls_warning() -> (
    None
):
    policy = {
        "Statement": [
            {"Effect": "Allow", "Principal": "*", "Action": ["s3:GetObject"]},
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::1:root"},
                "Action": "s3:*",
            },
        ]
    }
    assert codes(policy) == [
        "public-principal",
        "wildcard-action",
        "no-tls-enforcement",
    ]


def test_the_public_principal_is_found_in_the_aws_object_form_too() -> None:
    policy = {
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "s3:GetObject"},
            TLS_DENY,
        ]
    }
    assert codes(policy) == ["public-principal"]


def test_a_condition_makes_a_public_principal_medium_not_high() -> None:
    policy = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
            },
            TLS_DENY,
        ]
    }
    findings = validate_policy(policy)
    assert [(f.code, f.severity) for f in findings] == [
        ("conditional-public", "medium")
    ]


def test_a_private_policy_with_a_tls_deny_has_no_findings() -> None:
    policy = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::123456789012:role/app"},
                "Action": ["s3:GetObject"],
            },
            TLS_DENY,
        ]
    }
    assert codes(policy) == []


def test_an_effect_that_is_not_allow_or_deny_and_a_non_object_statement_are_errors() -> (
    None
):
    assert codes(
        {"Statement": [{"Effect": "allow", "Principal": "x", "Action": "s3:GetObject"}]}
    ) == ["invalid-effect"]
    assert codes({"Statement": ["oops"]}) == ["invalid-statement"]


def test_a_policy_that_is_not_an_object_is_an_error() -> None:
    assert codes([1, 2]) == ["invalid-statement"]


def test_every_finding_has_remediation_text() -> None:
    for finding in validate_policy(
        {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*"}]}
    ):
        assert finding.remediation


def test_the_cli_exit_codes_and_the_json_output() -> None:
    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "s3_bucket_policy_validator", *args],
            capture_output=True,
            text=True,
            check=False,
            env={"PYTHONPATH": SRC},
        )

    assert (
        run("validate", "--policy", str(EXAMPLES / "private-with-tls.json")).returncode
        == 0
    )
    public = run(
        "validate", "--policy", str(EXAMPLES / "public-read.json"), "--format", "json"
    )
    assert public.returncode == 1
    assert [f["code"] for f in json.loads(public.stdout)["findings"]] == [
        "public-principal",
        "no-tls-enforcement",
    ]
    assert run("validate", "--policy", str(EXAMPLES / "missing.json")).returncode == 2


@pytest.mark.parametrize(
    "name", ["public-read.json", "broad-admin.json", "private-with-tls.json"]
)
def test_the_example_policies_give_their_documented_results(name: str) -> None:
    expected = {
        "public-read.json": ["public-principal", "no-tls-enforcement"],
        "broad-admin.json": ["wildcard-action", "no-tls-enforcement"],
        "private-with-tls.json": [],
    }
    policy = json.loads((EXAMPLES / name).read_text(encoding="utf-8"))
    assert codes(policy) == expected[name]


def test_overlapping_public_statements_are_each_reported_once() -> None:
    # Two Allow statements grant the same object to everyone: one limited by a
    # source-IP Condition, one with none. The unconditional one must stay high even
    # though an overlapping statement carries a Condition.
    policy = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Condition": {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}},
            },
            {"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": "s3:GetObject"},
            TLS_DENY,
        ]
    }
    findings = validate_policy(policy)
    assert [(f.code, f.statement) for f in findings] == [
        ("conditional-public", 1),
        ("public-principal", 2),
    ]


def test_a_public_wildcard_statement_with_several_conditions_gives_both_findings() -> (
    None
):
    policy = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": ["s3:GetObject", "s3:*"],
                "Condition": {
                    "IpAddress": {"aws:SourceIp": "10.0.0.0/8"},
                    "StringEquals": {"aws:SourceVpce": "vpce-1a2b3c4d"},
                },
            },
            TLS_DENY,
        ]
    }
    assert codes(policy) == ["conditional-public", "wildcard-action"]


def test_a_tls_deny_combined_with_other_condition_keys_still_counts() -> None:
    deny = {
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Condition": {
            "Bool": {"aws:SecureTransport": ["false"], "aws:ViaAWSService": "false"},
            "StringNotEquals": {"aws:SourceVpce": "vpce-1a2b3c4d"},
        },
    }
    allow = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}
    assert codes({"Statement": [allow, deny]}) == ["public-principal"]


def test_a_deny_on_a_different_false_key_is_not_tls_enforcement() -> None:
    # The old text match counted any Deny mentioning SecureTransport and "false".
    deny = {
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Condition": {
            "Bool": {"aws:SecureTransport": "true", "aws:ViaAWSService": "false"}
        },
    }
    allow = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}
    assert codes({"Statement": [allow, deny]}) == [
        "public-principal",
        "no-tls-enforcement",
    ]


def test_tls_deny_accepts_a_json_boolean_and_bool_if_exists() -> None:
    allow = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}
    for condition in (
        {"Bool": {"aws:SecureTransport": False}},
        {"BoolIfExists": {"aws:securetransport": "false"}},
    ):
        deny = {
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:*",
            "Condition": condition,
        }
        assert codes({"Statement": [allow, deny]}) == ["public-principal"]


def test_text_output_is_one_line_per_finding_with_no_ansi_codes() -> None:
    # CI logs: a count line, then one plain line per finding, nothing else.
    policy = EXAMPLES / "broad-admin.json"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "s3_bucket_policy_validator",
            "validate",
            "--policy",
            str(policy),
        ],
        capture_output=True,
        text=True,
        check=False,
        env={"PYTHONPATH": SRC},
    )
    lines = result.stdout.splitlines()
    assert lines[0] == "2 finding(s):"
    assert len(lines) == 3
    assert all(line.startswith("- [") for line in lines[1:])
    assert "\x1b[" not in result.stdout
    assert result.stderr == ""


def _run_cli(policy: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "s3_bucket_policy_validator",
            "validate",
            "--policy",
            str(policy),
        ],
        capture_output=True,
        text=True,
        check=False,
        env={"PYTHONPATH": SRC},
    )


def test_an_allow_with_not_principal_is_reported_as_public() -> None:
    allow = {
        "Effect": "Allow",
        "NotPrincipal": {"AWS": "arn:aws:iam::111122223333:root"},
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::b/*",
    }
    findings = validate_policy({"Statement": [allow]})
    assert [(f.code, f.statement) for f in findings] == [
        ("public-principal", 1),
        ("no-tls-enforcement", 0),
    ]
    assert "NotPrincipal" in findings[0].message
    conditional = {**allow, "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}}
    assert codes({"Statement": [conditional, TLS_DENY]}) == ["conditional-public"]


def test_not_principal_on_a_deny_or_excluding_everyone_is_not_public() -> None:
    deny = {**TLS_DENY, "NotPrincipal": {"AWS": "arn:aws:iam::1:root"}}
    deny.pop("Principal")
    private = {
        "Effect": "Allow",
        "Principal": {"AWS": "arn:aws:iam::1:role/app"},
        "Action": "s3:GetObject",
    }
    assert codes({"Statement": [private, deny]}) == []
    nobody = {"Effect": "Allow", "NotPrincipal": "*", "Action": "s3:GetObject"}
    assert codes({"Statement": [nobody]}) == []


@pytest.mark.parametrize(
    "policy",
    [
        {"Version": "2012-10-17"},
        {"Version": "2012-10-17", "Statement": []},
        {"Version": "2012-10-17", "Statement": None},
        {
            "Version": "2012-10-17",
            "Statements": [
                {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}
            ],
        },
    ],
)
def test_a_policy_without_a_statement_list_is_an_error(policy: dict) -> None:
    findings = validate_policy(policy)
    assert [(f.code, f.severity, f.statement) for f in findings] == [
        ("missing-statement", "error", 0)
    ]


def test_a_tls_deny_on_another_bucket_or_action_does_not_silence_the_warning() -> None:
    allow = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::b/*",
    }
    other_bucket = {**TLS_DENY, "Resource": "arn:aws:s3:::other-bucket/*"}
    put_only = {**TLS_DENY, "Action": "s3:PutObject", "Resource": "arn:aws:s3:::b/*"}
    one_role = {**TLS_DENY, "Principal": {"AWS": "arn:aws:iam::1:role/x"}}
    for deny in (other_bucket, put_only, one_role):
        assert codes({"Statement": [allow, deny]}) == [
            "public-principal",
            "no-tls-enforcement",
        ]


def test_a_tls_deny_covering_the_allowed_actions_and_resources_counts() -> None:
    allow = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": ["s3:GetObject", "s3:ListBucket"],
        "Resource": ["arn:aws:s3:::b", "arn:aws:s3:::b/reports/*"],
    }
    for deny in (
        {**TLS_DENY, "Resource": ["arn:aws:s3:::b", "arn:aws:s3:::b/*"]},
        {**TLS_DENY, "Action": "S3:*", "Resource": "arn:aws:s3:::b*"},
        {
            **TLS_DENY,
            "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": "arn:aws:s3:::*",
        },
    ):
        assert codes({"Statement": [allow, deny]}) == ["public-principal"]


def test_a_second_exposed_allow_outside_the_tls_deny_still_warns() -> None:
    covered = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::b/*",
    }
    uncovered = {**covered, "Resource": "arn:aws:s3:::c/*"}
    deny = {**TLS_DENY, "Resource": "arn:aws:s3:::b/*"}
    assert codes({"Statement": [covered, uncovered, deny]}) == [
        "public-principal",
        "public-principal",
        "no-tls-enforcement",
    ]


def test_hostile_wildcard_patterns_do_not_hang() -> None:
    allow = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::" + "a" * 5000,
    }
    deny = {**TLS_DENY, "Resource": "*a" * 500 + "b"}
    assert codes({"Statement": [allow, deny]}) == [
        "public-principal",
        "no-tls-enforcement",
    ]


def test_the_wildcard_action_match_ignores_letter_case() -> None:
    allow = {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::1:root"}}
    for action in ("S3:*", ["s3:GetObject", "S3:*"]):
        assert codes({"Statement": [{**allow, "Action": action}, TLS_DENY]}) == [
            "wildcard-action"
        ]


def test_deeply_nested_json_exits_2_without_a_traceback(tmp_path: Path) -> None:
    policy = tmp_path / "deep.json"
    policy.write_text("[" * 100_000 + "]" * 100_000, encoding="utf-8")
    result = _run_cli(policy)
    assert result.returncode == 2
    assert "Traceback" not in result.stderr
    assert result.stderr.startswith("s3-bucket-policy-validator: cannot read deep.json")


def test_the_cli_reports_a_missing_statement_with_exit_1(tmp_path: Path) -> None:
    policy = tmp_path / "typo.json"
    policy.write_text(
        json.dumps({"Statements": [{"Effect": "Allow", "Principal": "*"}]}),
        encoding="utf-8",
    )
    result = _run_cli(policy)
    assert result.returncode == 1
    assert result.stdout.splitlines()[1].startswith("- [error] policy:")


@pytest.mark.parametrize(
    ("policy", "golden"),
    [
        ("public-read.json", "expected-public-read.txt"),
        ("broad-admin.json", "expected-broad-admin.txt"),
        ("private-with-tls.json", "expected-private.txt"),
    ],
)
def test_the_text_output_matches_the_committed_examples(
    policy: str, golden: str
) -> None:
    result = _run_cli(EXAMPLES / policy)
    assert result.stdout == (EXAMPLES / golden).read_text(encoding="utf-8")

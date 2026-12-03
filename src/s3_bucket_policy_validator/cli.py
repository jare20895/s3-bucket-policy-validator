"""Command-line entry point: `s3-bucket-policy-validator validate --policy FILE [--format text|json]`.

Exit: 0 no findings, 1 findings, 2 the file cannot be read or is not JSON.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .validator import validate_policy


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="s3-bucket-policy-validator",
        description="Check an S3 bucket policy for public and overly broad access.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    validate = subparsers.add_parser(
        "validate", help="validate a bucket policy JSON file"
    )
    validate.add_argument(
        "--policy", required=True, type=Path, help="path to the policy JSON file"
    )
    validate.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        policy = json.loads(args.policy.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        print(
            f"s3-bucket-policy-validator: cannot read {args.policy.name} as JSON: {exc}",
            file=sys.stderr,
        )
        return 2
    findings = validate_policy(policy)
    if args.format == "json":
        print(
            json.dumps(
                {"findings": [f.to_dict() for f in findings]}, indent=2, sort_keys=True
            )
        )
    elif findings:
        print(f"{len(findings)} finding(s):")
        for finding in findings:
            print(f"- {finding}")
    else:
        print("No findings")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())

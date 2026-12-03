"""Static checks for an S3 bucket policy document. Reads JSON only; nothing is fetched or changed."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

REMEDIATION = {
    "public-principal": "Name the account, role, or user that needs access in Principal, or add a Condition that restricts it.",
    "wildcard-action": "List only the actions the principal needs, such as s3:GetObject, instead of s3:* or *.",
    "conditional-public": "Confirm the Condition limits access as intended (for example a source IP range or VPC endpoint) and document it.",
    "no-tls-enforcement": "Add a Deny statement with Principal * for requests where aws:SecureTransport is false, covering the actions and resources of every public or wildcard Allow.",
    "invalid-effect": "Effect must be Allow or Deny.",
    "invalid-statement": "Each statement must be a JSON object.",
    "missing-statement": "Put the statements in a non-empty list under the key Statement (check the spelling).",
}
SEVERITY = {
    "public-principal": "high",
    "wildcard-action": "high",
    "conditional-public": "medium",
    "no-tls-enforcement": "medium",
    "invalid-effect": "error",
    "invalid-statement": "error",
    "missing-statement": "error",
}

PUBLIC_MESSAGES = {
    ("Principal", False): "public principal can access the bucket with no Condition",
    ("Principal", True): "public principal is limited only by a Condition",
    ("NotPrincipal", False): (
        "Allow with NotPrincipal grants access to everyone not named, with no Condition"
    ),
    ("NotPrincipal", True): (
        "Allow with NotPrincipal grants access to everyone not named,"
        " limited only by a Condition"
    ),
}


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    statement: int
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def __str__(self) -> str:
        where = f"statement {self.statement}" if self.statement else "policy"
        return f"[{self.severity}] {where}: {self.message} (fix: {self.remediation})"


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _public(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return any(
            value == "*" or (isinstance(value, list) and "*" in value)
            for value in principal.values()
        )
    return False


def _wildcard_action(action: Any) -> bool:
    # IAM action names are case-insensitive, so S3:* is the same grant as s3:*.
    return str(action).lower() in ("*", "s3:*")


def _pattern_covers(pattern: Any, value: Any, *, ignore_case: bool) -> bool:
    """True when an IAM-style pattern (`*` and `?` wildcards) matches value.

    Two-pointer matching, O(len(pattern) * len(value)) at worst, with no regex.
    """
    pattern, value = str(pattern), str(value)
    if ignore_case:
        pattern, value = pattern.lower(), value.lower()
    p = v = 0
    star, mark = -1, 0
    while v < len(value):
        if p < len(pattern) and pattern[p] in ("?", value[v]):
            p += 1
            v += 1
        elif p < len(pattern) and pattern[p] == "*":
            star, mark = p, v
            p += 1
        elif star != -1:
            p = star + 1
            mark += 1
            v = mark
        else:
            return False
    return all(ch == "*" for ch in pattern[p:])


def _covered(values: list[Any], patterns: list[Any], *, ignore_case: bool) -> bool:
    return all(
        any(_pattern_covers(p, v, ignore_case=ignore_case) for p in patterns)
        for v in values
    )


def _resources(statement: dict[str, Any]) -> list[Any]:
    # A statement with neither Resource nor NotResource is treated as covering "*".
    if "Resource" in statement:
        return _as_list(statement["Resource"])
    return [] if "NotResource" in statement else ["*"]


def _denies_plain_http(condition: Any) -> bool:
    """True when a Deny Condition matches requests where aws:SecureTransport is false.

    Looks inside each condition operator (Bool, BoolIfExists, ...) for the key, compared
    case-insensitively, with the value false, "false", or a list holding either.
    """
    if not isinstance(condition, dict):
        return False
    for operator, keys in condition.items():
        if not isinstance(keys, dict) or not str(operator).startswith("Bool"):
            continue
        for key, value in keys.items():
            if str(key).lower() != "aws:securetransport":
                continue
            if any(str(v).lower() == "false" for v in _as_list(value)):
                return True
    return False


def _finding(code: str, index: int, message: str) -> Finding:
    return Finding(code, SEVERITY[code], index, message, REMEDIATION[code])


def _tls_deny_covers(deny: dict[str, Any], allow: dict[str, Any]) -> bool:
    """True when a TLS Deny applies to every principal, action and resource of allow."""
    if not _public(deny.get("Principal")) or "NotPrincipal" in deny:
        return False
    deny_actions = _as_list(deny.get("Action"))
    allow_actions = _as_list(allow.get("Action")) or ["*"]
    if not deny_actions or not _covered(allow_actions, deny_actions, ignore_case=True):
        return False
    deny_resources = _resources(deny)
    allow_resources = _resources(allow) or ["*"]
    return bool(deny_resources) and _covered(
        allow_resources, deny_resources, ignore_case=False
    )


def _public_grant(statement: dict[str, Any]) -> bool:
    if _public(statement.get("Principal")):
        return True
    # Allow + NotPrincipal grants access to everyone except the principals named.
    if "NotPrincipal" in statement:
        return not _public(statement["NotPrincipal"])
    return False


def validate_policy(policy: Any) -> list[Finding]:
    if not isinstance(policy, dict):
        return [_finding("invalid-statement", 0, "the policy must be a JSON object")]
    statements = _as_list(policy.get("Statement"))
    if not statements:
        return [
            _finding(
                "missing-statement",
                0,
                "the policy has no Statement list, so there is nothing to check",
            )
        ]
    findings: list[Finding] = []
    exposed_allows: list[dict[str, Any]] = []
    tls_denies: list[dict[str, Any]] = []
    for index, statement in enumerate(statements, start=1):
        if not isinstance(statement, dict):
            findings.append(
                _finding("invalid-statement", index, "statement is not an object")
            )
            continue
        effect = statement.get("Effect")
        if effect not in ("Allow", "Deny"):
            findings.append(_finding("invalid-effect", index, f"Effect is {effect!r}"))
            continue
        if effect == "Deny":
            if _denies_plain_http(statement.get("Condition")):
                tls_denies.append(statement)
            continue
        actions = _as_list(statement.get("Action"))
        exposed = False
        if _public_grant(statement):
            exposed = True
            form = (
                "Principal" if _public(statement.get("Principal")) else "NotPrincipal"
            )
            conditional = bool(statement.get("Condition"))
            code = "conditional-public" if conditional else "public-principal"
            findings.append(_finding(code, index, PUBLIC_MESSAGES[form, conditional]))
        if any(_wildcard_action(action) for action in actions):
            exposed = True
            findings.append(
                _finding(
                    "wildcard-action", index, "wildcard action grants broad permissions"
                )
            )
        if exposed:
            exposed_allows.append(statement)
    if any(
        not any(_tls_deny_covers(deny, allow) for deny in tls_denies)
        for allow in exposed_allows
    ):
        findings.append(
            _finding(
                "no-tls-enforcement",
                0,
                "no statement denies requests that are not sent over TLS",
            )
        )
    return findings

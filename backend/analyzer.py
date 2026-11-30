"""Read-only IAM policy analysis engine.

The engine is deliberately provider-aware (AWS IAM JSON today) but has no AWS
credentials and performs no mutations. It returns plain dictionaries so the
same logic can power Streamlit, FastAPI, tests, and future exporters.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any


SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}

SENSITIVE_ACTIONS: dict[str, dict[str, Any]] = {
    "iam:PassRole": {
        "label": "Pass role to a service",
        "severity": "High",
        "score": 22,
        "guidance": "Scope PassRole to the exact role ARNs and services that need it; pair it with iam:PassedToService where possible.",
    },
    "iam:CreateAccessKey": {
        "label": "Create long-lived access keys",
        "severity": "High",
        "score": 20,
        "guidance": "Prefer short-lived federation or workload identities. If keys are unavoidable, restrict the target identity and rotate them.",
    },
    "iam:AttachUserPolicy": {
        "label": "Attach policy to a user",
        "severity": "Critical",
        "score": 28,
        "guidance": "Remove direct policy attachment permissions from day-to-day identities; use a tightly controlled break-glass workflow.",
    },
    "iam:AttachRolePolicy": {
        "label": "Attach policy to a role",
        "severity": "Critical",
        "score": 28,
        "guidance": "Limit who can attach policies and which role resources can be targeted. Monitor every change.",
    },
    "iam:PutUserPolicy": {
        "label": "Create inline user policies",
        "severity": "Critical",
        "score": 28,
        "guidance": "Avoid inline policy authoring for operational users; use reviewed, version-controlled managed policies.",
    },
    "iam:PutRolePolicy": {
        "label": "Create inline role policies",
        "severity": "Critical",
        "score": 28,
        "guidance": "Restrict inline role policy changes to a controlled deployment identity and exact role ARNs.",
    },
    "iam:CreatePolicyVersion": {
        "label": "Create policy versions",
        "severity": "High",
        "score": 20,
        "guidance": "Restrict policy version creation to your IAM deployment pipeline and prevent unreviewed default-version changes.",
    },
    "iam:SetDefaultPolicyVersion": {
        "label": "Set default policy versions",
        "severity": "High",
        "score": 20,
        "guidance": "Require approval and alerting before a new policy version becomes active.",
    },
    "iam:CreateLoginProfile": {
        "label": "Create console login profiles",
        "severity": "High",
        "score": 18,
        "guidance": "Use centralized SSO instead of creating passwords for IAM users.",
    },
    "secretsmanager:GetSecretValue": {
        "label": "Read secret values",
        "severity": "High",
        "score": 18,
        "guidance": "Limit access to named secret ARNs and add secret-resource conditions where supported.",
    },
    "ssm:GetParameter": {
        "label": "Read parameter values",
        "severity": "Medium",
        "score": 12,
        "guidance": "Scope parameter reads to the exact application path and separate SecureString access from metadata access.",
    },
    "kms:Decrypt": {
        "label": "Decrypt ciphertext",
        "severity": "High",
        "score": 18,
        "guidance": "Scope decrypt permissions to specific KMS key ARNs and enforce encryption-context conditions.",
    },
    "sts:AssumeRole": {
        "label": "Assume another role",
        "severity": "Medium",
        "score": 14,
        "guidance": "Limit role assumption to named role ARNs and require external IDs or session tags for third-party access.",
    },
    "lambda:CreateFunction": {
        "label": "Create Lambda functions",
        "severity": "High",
        "score": 18,
        "guidance": "Pair function creation with a narrow iam:PassRole permission and restrict deployment artifacts and VPC settings.",
    },
    "cloudformation:CreateStack": {
        "label": "Create CloudFormation stacks",
        "severity": "High",
        "score": 20,
        "guidance": "Use stack policies, change sets, approved templates, and a dedicated deployment role.",
    },
    "ssm:SendCommand": {
        "label": "Run commands on managed instances",
        "severity": "High",
        "score": 20,
        "guidance": "Restrict document names and instance tags; log and approve command execution.",
    },
    "ec2:AuthorizeSecurityGroupIngress": {
        "label": "Open security-group ingress",
        "severity": "High",
        "score": 18,
        "guidance": "Limit security-group mutations to a network automation role and require approved CIDR ranges.",
    },
    "route53:ChangeResourceRecordSets": {
        "label": "Change DNS records",
        "severity": "High",
        "score": 18,
        "guidance": "Scope changes to named hosted-zone ARNs and require a controlled DNS deployment workflow.",
    },
}

COMBINATION_RULES = [
    {
        "id": "privilege-escalation-passrole",
        "title": "PassRole enables service-based privilege escalation",
        "description": "The policy can pass an IAM role to a service while also creating or executing a service workload. If the passed role is powerful, this can become an escalation path.",
        "severity": "Critical",
        "score": 35,
        "actions": {"iam:passrole", "lambda:createfunction", "cloudformation:createstack", "ec2:runinstances", "ecs:run task", "ecs:runtask", "glue:createdevendpoint", "ssm:sendcommand"},
        "guidance": "Separate iam:PassRole from workload creation, scope it to exact role ARNs, and add iam:PassedToService conditions.",
    },
    {
        "id": "policy-version-takeover",
        "title": "Policy version changes can alter effective permissions",
        "description": "The identity can create or activate a policy version, which may replace a reviewed permission set with a broader one.",
        "severity": "Critical",
        "score": 32,
        "actions": {"iam:createpolicyversion", "iam:setdefaultpolicyversion"},
        "guidance": "Move policy lifecycle operations to a guarded CI/CD role and require review plus CloudTrail alerting.",
    },
    {
        "id": "broad-data-read",
        "title": "Broad data access on wildcard resources",
        "description": "A data-reading action is granted against every resource, increasing blast radius if credentials are exposed.",
        "severity": "High",
        "score": 25,
        "actions": {"s3:getobject", "s3:listbucket", "secretsmanager:getsecretvalue", "kms:decrypt", "ssm:getparameter", "dynamodb:scan", "dynamodb:getitem"},
        "guidance": "Replace * with named bucket, secret, key, parameter, or table ARNs and separate metadata from data access.",
    },
]


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


def _normalise_action(action: str) -> str:
    return action.strip().lower()


def _contains_wildcard(value: str) -> bool:
    return "*" in value or "?" in value


def _action_matches(action: str, pattern: str) -> bool:
    return fnmatch.fnmatchcase(_normalise_action(action), _normalise_action(pattern))


def _severity_down(severity: str) -> str:
    levels = ["Info", "Low", "Medium", "High", "Critical"]
    index = levels.index(severity)
    return levels[max(0, index - 1)]


def _resource_scope(resources: list[str]) -> str:
    if not resources:
        return "Not specified"
    if any(resource == "*" for resource in resources):
        return "All resources (*)"
    if any(_contains_wildcard(resource) for resource in resources):
        return "Pattern / wildcard resources"
    return "Named resources"


def _action_scope(actions: list[str]) -> str:
    if not actions:
        return "Not specified"
    if any(action.strip() == "*" for action in actions):
        return "All actions (*)"
    if any(_contains_wildcard(action) for action in actions):
        return "Pattern / wildcard actions"
    return "Named actions"


def _parse_policy(policy: dict[str, Any]) -> list[dict[str, Any]]:
    raw_statements = policy.get("Statement", [])
    if isinstance(raw_statements, dict):
        raw_statements = [raw_statements]
    if not isinstance(raw_statements, list):
        raise ValueError("Statement must be an object or an array")
    return [statement for statement in raw_statements if isinstance(statement, dict)]


def _new_finding(
    *,
    finding_id: str,
    title: str,
    description: str,
    severity: str,
    score: int,
    guidance: str,
    statement_index: int | None = None,
    actions: list[str] | None = None,
    resources: list[str] | None = None,
    condition: bool = False,
    category: str = "Policy hygiene",
) -> dict[str, Any]:
    adjusted_severity = _severity_down(severity) if condition and severity != "Info" else severity
    return {
        "id": finding_id,
        "title": title,
        "description": description,
        "severity": adjusted_severity,
        "base_severity": severity,
        "score": max(1, score - (5 if condition else 0)),
        "guidance": guidance,
        "statement_index": statement_index,
        "actions": actions or [],
        "resources": resources or [],
        "condition_present": condition,
        "category": category,
    }


def analyze_policy(policy: dict[str, Any], source_name: str = "Imported policy") -> dict[str, Any]:
    """Analyze one IAM policy and return a serializable report."""

    if not isinstance(policy, dict):
        raise ValueError("Policy must be a JSON object")
    statements = _parse_policy(policy)
    if not statements:
        raise ValueError("Policy must contain at least one Statement")

    findings: list[dict[str, Any]] = []
    normalized_statements: list[dict[str, Any]] = []
    all_allow_actions: list[str] = []
    all_allow_resources: list[str] = []
    allow_statement_indexes: list[int] = []
    explicit_deny_count = 0

    for index, statement in enumerate(statements, start=1):
        effect = str(statement.get("Effect", "Allow")).strip().title()
        actions = _as_list(statement.get("Action", statement.get("NotAction")))
        resources = _as_list(statement.get("Resource", statement.get("NotResource")))
        condition = bool(statement.get("Condition"))
        normalized = {
            "index": index,
            "sid": statement.get("Sid", f"Statement{index}"),
            "effect": effect,
            "actions": actions,
            "resources": resources,
            "action_scope": _action_scope(actions),
            "resource_scope": _resource_scope(resources),
            "condition_present": condition,
            "principal": statement.get("Principal"),
        }
        normalized_statements.append(normalized)

        if effect.lower() == "deny":
            explicit_deny_count += 1
            continue
        if effect.lower() != "allow":
            findings.append(_new_finding(
                finding_id=f"statement-{index}-unknown-effect",
                title="Statement has an unrecognized effect",
                description=f"The statement effect '{effect}' is not a standard Allow or Deny value.",
                severity="Low",
                score=4,
                guidance="Use only the IAM effects Allow or Deny and validate the policy before deployment.",
                statement_index=index,
                actions=actions,
                resources=resources,
                condition=condition,
                category="Validity",
            ))
            continue

        allow_statement_indexes.append(index)
        all_allow_actions.extend(actions)
        all_allow_resources.extend(resources)

        wildcard_actions = [action for action in actions if _contains_wildcard(action)]
        if wildcard_actions:
            exact_all = any(action.strip() == "*" for action in wildcard_actions)
            service_wildcard = any(action.strip().endswith(":*") for action in wildcard_actions)
            base_severity = "Critical" if exact_all else ("High" if service_wildcard else "Medium")
            base_score = 34 if exact_all else (30 if service_wildcard else 14)
            findings.append(_new_finding(
                finding_id=f"statement-{index}-wildcard-action",
                title="Wildcard action expands the permission boundary",
                description=f"This Allow statement grants {', '.join(wildcard_actions)}. Wildcards make future API additions available without a policy review.",
                severity=base_severity,
                score=base_score,
                guidance="Replace wildcard actions with the smallest reviewed action set. Keep administrative actions in a separate, monitored role.",
                statement_index=index,
                actions=wildcard_actions,
                resources=resources,
                condition=condition,
                category="Wildcard access",
            ))

        wildcard_resources = [resource for resource in resources if _contains_wildcard(resource)]
        if wildcard_resources:
            # A named ARN prefix ending in /* is materially safer than a
            # global Resource: *. It still deserves review, but should not be
            # scored as an unrestricted blast radius.
            exact_global_resource = any(resource.strip() == "*" for resource in wildcard_resources)
            wildcard_resource_severity = (
                "Critical" if exact_global_resource and any(action.strip() == "*" for action in actions)
                else ("High" if exact_global_resource else "Medium")
            )
            findings.append(_new_finding(
                finding_id=f"statement-{index}-wildcard-resource",
                title="Wildcard resource expands the blast radius",
                description=f"This Allow statement targets {', '.join(wildcard_resources)}. A compromised identity could act outside one application or environment boundary.",
                severity=wildcard_resource_severity,
                score=30 if wildcard_resource_severity == "Critical" else (20 if wildcard_resource_severity == "High" else 8),
                guidance="Replace Resource '*' or broad ARN patterns with named resource ARNs. Use tags or conditions only as an additional guardrail.",
                statement_index=index,
                actions=actions,
                resources=wildcard_resources,
                condition=condition,
                category="Wildcard access",
            ))

        for action in actions:
            for sensitive_action, metadata in SENSITIVE_ACTIONS.items():
                if _action_matches(action, sensitive_action):
                    findings.append(_new_finding(
                        finding_id=f"statement-{index}-sensitive-{re.sub(r'[^a-z0-9]+', '-', sensitive_action.lower()).strip('-')}",
                        title=metadata["label"],
                        description=f"The statement includes {action}, which can materially change identity, secret, compute, network, or data access.",
                        severity=metadata["severity"],
                        score=metadata["score"],
                        guidance=metadata["guidance"],
                        statement_index=index,
                        actions=[action],
                        resources=resources,
                        condition=condition,
                        category="Sensitive privilege",
                    ))
                    break

    normalized_action_set = {_normalise_action(action) for action in all_allow_actions}
    for rule in COMBINATION_RULES:
        if rule["id"] == "broad-data-read" and not any(resource.strip() == "*" for resource in all_allow_resources):
            # Named data resources are not a broad data-read combination even
            # when the policy contains multiple different data services.
            continue
        matched_actions = sorted(action for action in rule["actions"] if action in normalized_action_set)
        if len(matched_actions) < 2:
            continue
        findings.append(_new_finding(
            finding_id=rule["id"],
            title=rule["title"],
            description=rule["description"],
            severity=rule["severity"],
            score=rule["score"],
            guidance=rule["guidance"],
            actions=matched_actions,
            resources=all_allow_resources,
            category="Privilege combination",
        ))

    # A single report should not become unreadable when a policy has repeated
    # actions across many statements. Keep the highest-risk copy of each rule.
    deduplicated: dict[str, dict[str, Any]] = {}
    for finding in findings:
        existing = deduplicated.get(finding["id"])
        if existing is None or finding["score"] > existing["score"]:
            deduplicated[finding["id"]] = finding
    findings = sorted(
        deduplicated.values(),
        key=lambda item: (-SEVERITY_ORDER[item["severity"]], -item["score"], item["title"]),
    )

    score = min(100, sum(finding["score"] for finding in findings))
    risk_level = "Critical" if score >= 75 else ("High" if score >= 50 else ("Moderate" if score >= 25 else "Low"))
    severity_counts = Counter(finding["severity"] for finding in findings)
    action_counts = Counter(_normalise_action(action) for action in all_allow_actions)

    top_actions = [
        {"action": action, "count": count}
        for action, count in action_counts.most_common(8)
    ]
    remediation = []
    seen_guidance = set()
    for finding in findings:
        if finding["guidance"] not in seen_guidance:
            remediation.append(finding["guidance"])
            seen_guidance.add(finding["guidance"])
        if len(remediation) == 6:
            break

    serialized_policy = json.dumps(policy, sort_keys=True, separators=(",", ":"))
    return {
        "report_version": "1.0",
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "source_name": source_name,
        "policy_hash": hashlib.sha256(serialized_policy.encode("utf-8")).hexdigest(),
        "policy_version": policy.get("Version"),
        "risk_score": score,
        "risk_level": risk_level,
        "summary": {
            "statement_count": len(statements),
            "allow_statement_count": len(allow_statement_indexes),
            "deny_statement_count": explicit_deny_count,
            "finding_count": len(findings),
            "wildcard_action_count": sum(1 for action in all_allow_actions if _contains_wildcard(action)),
            "wildcard_resource_count": sum(1 for resource in all_allow_resources if _contains_wildcard(resource)),
            "sensitive_action_count": sum(1 for finding in findings if finding["category"] == "Sensitive privilege"),
            "combination_count": sum(1 for finding in findings if finding["category"] == "Privilege combination"),
            "condition_count": sum(1 for statement in normalized_statements if statement["condition_present"]),
        },
        "severity_counts": {
            "Critical": severity_counts.get("Critical", 0),
            "High": severity_counts.get("High", 0),
            "Medium": severity_counts.get("Medium", 0),
            "Low": severity_counts.get("Low", 0),
            "Info": severity_counts.get("Info", 0),
        },
        "top_actions": top_actions,
        "remediation": remediation,
        "findings": findings,
        "statements": normalized_statements,
        "policy": policy,
    }


def load_policy_json(raw_text: str) -> dict[str, Any]:
    """Parse and validate JSON text with a user-friendly error."""

    try:
        policy = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}") from exc
    if not isinstance(policy, dict):
        raise ValueError("The top-level JSON value must be an object")
    return policy


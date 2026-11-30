"""Optional, read-only AWS IAM policy retrieval."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import unquote


def retrieve_policy(policy_arn: str, version_id: str | None = None) -> tuple[dict[str, Any], str]:
    """Retrieve a managed policy using ambient boto3 credentials.

    This function only calls GetPolicy and GetPolicyVersion. It never creates,
    updates, or deletes IAM resources. boto3 stays optional for local/demo use.
    """

    try:
        import boto3
    except ImportError as exc:  # pragma: no cover - only hit when boto3 omitted
        raise RuntimeError("AWS retrieval requires boto3. Install requirements.txt first.") from exc

    if not policy_arn.startswith("arn:"):
        raise ValueError("policy_arn must be a valid IAM policy ARN")
    client = boto3.client("iam")
    policy_metadata = client.get_policy(PolicyArn=policy_arn)["Policy"]
    selected_version = version_id or policy_metadata["DefaultVersionId"]
    policy_version = client.get_policy_version(PolicyArn=policy_arn, VersionId=selected_version)["PolicyVersion"]
    document = json.loads(unquote(policy_version["Document"]))
    return document, f"{policy_metadata.get('PolicyName', policy_arn)} ({selected_version})"


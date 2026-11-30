import json
from pathlib import Path

import pytest

from backend.analyzer import analyze_policy, load_policy_json


ROOT = Path(__file__).parents[1]


def sample(name: str) -> dict:
    return json.loads((ROOT / "samples" / name).read_text(encoding="utf-8"))


def test_overly_permissive_policy_is_critical():
    report = analyze_policy(sample("overly_permissive_policy.json"), "test")
    assert report["risk_level"] == "Critical"
    assert report["risk_score"] == 100
    assert report["summary"]["wildcard_action_count"] == 1
    assert report["summary"]["wildcard_resource_count"] == 2
    assert any(finding["id"] == "statement-1-wildcard-action" for finding in report["findings"])


def test_privilege_escalation_combination_is_detected():
    report = analyze_policy(sample("privilege_escalation.json"), "test")
    finding_ids = {finding["id"] for finding in report["findings"]}
    assert "privilege-escalation-passrole" in finding_ids
    assert "policy-version-takeover" in finding_ids


def test_explicit_deny_is_not_flagged_as_allow_risk():
    report = analyze_policy(sample("least_privilege_policy.json"), "test")
    assert report["summary"]["deny_statement_count"] == 1
    assert report["summary"]["wildcard_action_count"] == 0
    assert report["summary"]["wildcard_resource_count"] == 2
    assert not any(finding["statement_index"] == 3 for finding in report["findings"])
    assert report["risk_level"] == "Low"


def test_condition_reduces_statement_finding_severity():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:RequestedRegion": "ap-south-1"}},
        }],
    }
    report = analyze_policy(policy, "condition-test")
    wildcard_resource = next(finding for finding in report["findings"] if finding["id"] == "statement-1-wildcard-resource")
    assert wildcard_resource["condition_present"] is True
    assert wildcard_resource["severity"] == "Medium"


def test_invalid_json_has_actionable_error():
    with pytest.raises(ValueError, match="Invalid JSON"):
        load_policy_json('{"Statement": [}')


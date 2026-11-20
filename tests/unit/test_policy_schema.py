"""Unit tests for Pydantic v2 policy schema and loader."""

import pytest
from zenith.core.exceptions import PolicyLoadError
from zenith.core.types import Decision
from zenith.policies.loader import PolicyLoader
from zenith.policies.schema import ZenithPolicy


def test_valid_policy_parsing():
    yaml_text = """
version: "1.0"
policy_id: "test-policy"
default_action: "BLOCK"

tools:
  test_tool:
    mode: "deterministic"
    tier1:
      rules:
        - id: "rule-1"
          condition: "args.x > 10"
          action: "ALLOW"
          on_violation: "BLOCK"
          message: "x must be > 10"
"""
    policy = PolicyLoader.load_from_yaml_string(yaml_text)
    assert policy.policy_id == "test-policy"
    assert policy.default_action == Decision.BLOCK
    assert "test_tool" in policy.tools
    tool = policy.tools["test_tool"]
    assert tool.tier1 is not None
    assert len(tool.tier1.rules) == 1
    assert tool.tier1.rules[0].id == "rule-1"


def test_invalid_policy_unknown_field_rejected():
    yaml_text = """
version: "1.0"
policy_id: "test-policy"
default_action: "BLOCK"
malicious_unregistered_key: "danger"
"""
    with pytest.raises(PolicyLoadError):
        PolicyLoader.load_from_yaml_string(yaml_text)


def test_invalid_yaml_syntax():
    with pytest.raises(PolicyLoadError):
        PolicyLoader.load_from_yaml_string("foo: [bar: unclosed")

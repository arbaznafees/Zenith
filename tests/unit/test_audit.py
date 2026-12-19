"""Unit tests for Structured JSONL Audit Logger and sensitive data redaction."""

import json
import os
import tempfile
from pathlib import Path
import pytest
from zenith.core.audit import AuditLogger, redact_sensitive_values
from zenith.core.engine import PolicyEngine
from zenith.core.types import Decision, RiskLevel
from zenith.policies.loader import PolicyLoader


def test_redact_sensitive_values():
    raw_args = {
        "user": "alice",
        "api_key": "sk-1234567890abcdef",
        "password": "SuperSecretPassword123!",
        "token": "bearer_xyz",
        "nested": {
            "credit_card": "4111222233334444",
            "normal_field": "hello",
        },
        "item_list": [
            {"auth_token": "secret_token"},
            {"public_id": 99},
        ],
    }

    sanitized = redact_sensitive_values(raw_args)

    # Normal fields must remain plain text
    assert sanitized["user"] == "alice"
    assert sanitized["nested"]["normal_field"] == "hello"
    assert sanitized["item_list"][1]["public_id"] == 99

    # Sensitive fields must be replaced with [REDACTED] (unkeyed) or [REDACTED:hmac=...] (keyed)
    assert sanitized["api_key"] == "[REDACTED]"
    assert "sk-1234" not in sanitized["api_key"]
    assert sanitized["password"] == "[REDACTED]"
    assert sanitized["nested"]["credit_card"] == "[REDACTED]"
    assert sanitized["item_list"][0]["auth_token"] == "[REDACTED]"

    keyed = redact_sensitive_values(raw_args, key="test-key")
    assert keyed["api_key"].startswith("[REDACTED:hmac=")


def test_audit_logger_writes_jsonl():
    with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as tmp:
        log_path = tmp.name

    try:
        logger = AuditLogger(log_path=log_path)
        logger.log(
            decision=Decision.ALLOW,
            tool_name="test_tool",
            args={"amount": 100, "secret_key": "my-secret"},
            reason="Rule matched",
            risk_level=RiskLevel.LOW,
            latency_us=24.5,
            rule_id="rule_1",
            task_id="task_abc",
        )

        with open(log_path, "r", encoding="utf-8") as f:
            lines = [json.loads(line) for line in f if line.strip()]

        assert len(lines) == 1
        entry = lines[0]
        assert entry["decision"] == "ALLOW"
        assert entry["tool_name"] == "test_tool"
        assert entry["rule_id"] == "rule_1"
        assert entry["task_id"] == "task_abc"
        assert entry["latency_us"] == 24.5
        assert entry["args"]["amount"] == 100
        assert entry["args"]["secret_key"] == "[REDACTED]"
        assert "timestamp" in entry
        assert "event_id" in entry
    finally:
        logger.close()
        if os.path.exists(log_path):
            os.remove(log_path)


def test_engine_automatically_emits_audit_logs():
    with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as tmp:
        log_path = tmp.name

    try:
        policy_yaml = f"""
version: "1.0"
policy_id: "audit-engine-test"
default_action: "BLOCK"
audit_log: "{log_path.replace(chr(92), '/')}"

tools:
  payout:
    mode: "deterministic"
    tier1:
      rules:
        - id: "limit-amount"
          condition: "args.amount <= 500"
          action: "ALLOW"
          on_violation: "BLOCK"
"""
        policy = PolicyLoader.load_from_yaml_string(policy_yaml)
        engine = PolicyEngine(policy)

        # 1. ALLOW call
        res1 = engine.evaluate("payout", {"amount": 200, "password": "pass"})
        assert res1.decision == Decision.ALLOW

        # 2. BLOCK call
        res2 = engine.evaluate("payout", {"amount": 800})
        assert res2.decision == Decision.BLOCK

        with open(log_path, "r", encoding="utf-8") as f:
            lines = [json.loads(line) for line in f if line.strip()]

        assert len(lines) == 2
        assert lines[0]["decision"] == "ALLOW"
        assert lines[0]["args"]["password"] == "[REDACTED]"
        assert lines[1]["decision"] == "BLOCK"
        assert lines[1]["latency_us"] > 0
    finally:
        engine.audit_logger.close()
        if os.path.exists(log_path):
            os.remove(log_path)

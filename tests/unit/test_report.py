"""Unit tests for Zenith multi-agent activity & security report generator."""

import json
import os
import tempfile
from datetime import datetime, timezone
import pytest

from zenith.cli.report import generate_html_report
from zenith.core.audit import AuditLogger
from zenith.core.context import TaskContext
from zenith.core.engine import PolicyEngine
from zenith.core.types import Decision, RiskLevel
from zenith.policies.loader import PolicyLoader
from zenith.policies.schema import ToolPolicy, ZenithPolicy


def test_tool_policy_category_and_value_field():
    """Verify ToolPolicy accepts category and value_field with proper defaults."""
    tp_default = ToolPolicy(mode="deterministic")
    assert tp_default.category == "general"
    assert tp_default.value_field is None

    tp_custom = ToolPolicy(
        mode="deterministic",
        category="payments",
        value_field="amount_cents",
    )
    assert tp_custom.category == "payments"
    assert tp_custom.value_field == "amount_cents"


def test_audit_logger_records_category_and_metric():
    """Verify AuditLogger persists category and numeric metric_value to JSONL."""
    with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as f:
        tmp_path = f.name

    try:
        logger = AuditLogger(log_path=tmp_path)
        entry = logger.log(
            decision=Decision.ALLOW,
            tool_name="transfer_funds",
            args={"amount_cents": 4500, "dest": "acc_123"},
            reason="Within limit",
            risk_level=RiskLevel.LOW,
            latency_us=24.5,
            agent_id="finance-bot-01",
            category="payments",
            metric_value=45.0,
        )
        logger.close()

        assert entry["category"] == "payments"
        assert entry["metric_value"] == 45.0
        assert entry["agent_id"] == "finance-bot-01"

        with open(tmp_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
            assert len(lines) == 1
            data = json.loads(lines[0])
            assert data["category"] == "payments"
            assert data["metric_value"] == 45.0
            assert data["agent_id"] == "finance-bot-01"
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def test_engine_extracts_category_and_metric():
    """Verify PolicyEngine extracts category and metric_value from tool policy & args."""
    with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as f:
        tmp_path = f.name

    policy_yaml = """
version: "1.0"
policy_id: "test-metrics-policy"
default_action: "ALLOW"
audit_log: "{audit_file}"

tools:
  transfer_funds:
    category: "payments"
    value_field: "amount_cents"
    mode: "deterministic"
    tier1:
      rules:
        - id: "allow-all"
          condition: "args.amount_cents > 0"
          action: "ALLOW"
""".replace("{audit_file}", tmp_path.replace("\\", "/"))

    try:
        policy = PolicyLoader.load_from_yaml_string(policy_yaml)
        engine = PolicyEngine(policy)

        with TaskContext(task_id="task_metric", goal="Pay vendor", agent_id="agent-payments"):
            res = engine.evaluate("transfer_funds", {"amount_cents": 7500, "currency": "USD"})

        engine.audit_logger.close()
        assert res.decision == Decision.ALLOW

        with open(tmp_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
            assert len(lines) == 1
            logged = json.loads(lines[0])
            assert logged["category"] == "payments"
            assert logged["metric_value"] == 7500.0
            assert logged["agent_id"] == "agent-payments"
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def test_generate_html_report_category_and_agent_breakdown():
    """Verify report aggregates category summaries, agent fleet table, and metric values."""
    events = [
        {
            "event_id": "e_01",
            "timestamp": "2026-11-23T10:00:00Z",
            "decision": "ALLOW",
            "tool_name": "transfer_funds",
            "category": "payments",
            "metric_value": 250.0,
            "agent_id": "finance-bot",
            "rule_id": "limit-check",
            "reason": "Approved",
            "risk_level": "LOW",
            "latency_us": 19.2,
            "args": {"amount": 250.0},
        },
        {
            "event_id": "e_02",
            "timestamp": "2026-11-23T10:05:00Z",
            "decision": "BLOCK",
            "tool_name": "execute_sql",
            "category": "database",
            "metric_value": None,
            "agent_id": "data-bot",
            "rule_id": "forbid-destructive",
            "reason": "Destructive query blocked",
            "risk_level": "HIGH",
            "latency_us": 14.1,
            "args": {"query": "DROP TABLE users"},
        },
        {
            "event_id": "e_03",
            "timestamp": "2026-11-23T10:10:00Z",
            "decision": "REQUIRE_APPROVAL",
            "tool_name": "transfer_funds",
            "category": "payments",
            "metric_value": 1500.0,
            "agent_id": "finance-bot",
            "rule_id": "high-value-gate",
            "reason": "Escalated to human",
            "risk_level": "HIGH",
            "latency_us": 25.8,
            "args": {"amount": 1500.0},
        },
    ]

    html = generate_html_report(events, title="Multi-Agent EOD Report")

    # Assert title and sections
    assert "Multi-Agent EOD Report" in html
    assert "Multi-Agent Fleet Breakdown" in html
    assert "Activity by Tool Category" in html

    # Assert Category Aggregation
    assert "payments" in html
    assert "database" in html
    assert "$1,750.00" in html  # 250.0 + 1500.0

    # Assert Agent Breakdown Table
    assert "finance-bot" in html
    assert "data-bot" in html
    assert "FLAGGED" in html  # data-bot has a BLOCK

    # Assert Badges
    assert "badge-allow" in html
    assert "badge-block" in html
    assert "badge-approval" in html

    # Zero CDN/external dependencies check
    assert "http://" not in html
    assert "https://" not in html
    assert "<script src=" not in html
    assert "<link rel=\"stylesheet\" href=" not in html


def test_generate_html_report_date_filtering():
    """Verify target_date correctly filters records for a specific day."""
    events = [
        {
            "event_id": "day1_01",
            "timestamp": "2026-11-20T12:00:00Z",
            "decision": "ALLOW",
            "tool_name": "tool_a",
            "agent_id": "agent-yesterday",
            "category": "general",
            "latency_us": 10.0,
            "args": {},
        },
        {
            "event_id": "day2_01",
            "timestamp": "2026-11-23T14:00:00Z",
            "decision": "BLOCK",
            "tool_name": "tool_b",
            "agent_id": "agent-today",
            "category": "payments",
            "metric_value": 500.0,
            "latency_us": 15.0,
            "args": {},
        },
    ]

    # Filter to specific date
    html_filtered = generate_html_report(events, target_date="2026-11-23")
    assert "agent-today" in html_filtered
    assert "agent-yesterday" not in html_filtered
    assert "$500.00" in html_filtered

    # Filter to All
    html_all = generate_html_report(events, target_date=None)
    assert "agent-today" in html_all
    assert "agent-yesterday" in html_all

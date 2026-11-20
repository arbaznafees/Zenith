"""Unit tests for Zenith static HTML security report generator."""

import os
import tempfile
import pytest
from zenith.cli.report import generate_html_report


def test_generate_html_report_content():
    events = [
        {
            "event_id": "e_01",
            "timestamp": "2026-11-20T14:00:00Z",
            "decision": "ALLOW",
            "tool_name": "read_records",
            "rule_id": "allow_read",
            "reason": "Permitted",
            "risk_level": "LOW",
            "latency_us": 18.2,
            "args": {"limit": 10},
        },
        {
            "event_id": "e_02",
            "timestamp": "2026-11-20T14:00:01Z",
            "decision": "BLOCK",
            "tool_name": "execute_sql",
            "rule_id": "forbid_drop",
            "reason": "Destructive query blocked",
            "risk_level": "HIGH",
            "latency_us": 15.6,
            "args": {"query": "DROP TABLE users"},
        },
        {
            "event_id": "e_03",
            "timestamp": "2026-11-20T14:00:05Z",
            "decision": "REQUIRE_APPROVAL",
            "tool_name": "issue_payout",
            "rule_id": "large_amount",
            "reason": "Escalated",
            "risk_level": "HIGH",
            "latency_us": 24.1,
            "args": {"amount": 5000},
        },
    ]

    html = generate_html_report(events, title="Test Report")

    # Assert KPI statistics
    assert "Test Report" in html
    assert "read_records" in html
    assert "execute_sql" in html
    assert "issue_payout" in html
    assert "badge-allow" in html
    assert "badge-block" in html
    assert "badge-require-approval" in html or "badge-approval" in html

    # Assert zero external dependencies
    assert "http://" not in html
    assert "https://" not in html
    assert "<script src=" not in html  # pure inline JS
    assert "<link rel=\"stylesheet\" href=" not in html  # pure inline CSS

"""Unit tests for cryptographic hash-chained audit ledger."""

import json
import os
import tempfile
import pytest

from zenith.core.audit import AuditLogger, GENESIS_HASH, verify_audit_log
from zenith.core.types import Decision, RiskLevel


def test_audit_hash_chain_creation():
    """Verify audit logger generates unbroken cryptographic hash chains."""
    with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as f:
        tmp_log = f.name

    try:
        logger = AuditLogger(log_path=tmp_log)
        e1 = logger.log(
            decision=Decision.ALLOW,
            tool_name="read_file",
            args={"path": "report.txt"},
            reason="Authorized",
            risk_level=RiskLevel.LOW,
            latency_us=15.0,
        )
        e2 = logger.log(
            decision=Decision.BLOCK,
            tool_name="write_file",
            args={"path": "/etc/shadow"},
            reason="Blocked traversal",
            risk_level=RiskLevel.CRITICAL,
            latency_us=18.0,
        )
        e3 = logger.log(
            decision=Decision.REQUIRE_APPROVAL,
            tool_name="transfer_funds",
            args={"amount": 5000},
            reason="High value",
            risk_level=RiskLevel.HIGH,
            latency_us=22.0,
        )
        logger.close()

        # Genesis check
        assert e1["prev_hash"] == GENESIS_HASH
        assert e2["prev_hash"] == e1["entry_hash"]
        assert e3["prev_hash"] == e2["entry_hash"]

        # Verify ledger
        valid, count, err = verify_audit_log(tmp_log)
        assert valid is True
        assert count == 3
        assert err is None
    finally:
        if os.path.exists(tmp_log):
            os.remove(tmp_log)


def test_audit_tampering_detection():
    """Verify tampering (in-place modification, line deletion) is detected."""
    with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as f:
        tmp_log = f.name

    try:
        logger = AuditLogger(log_path=tmp_log)
        for i in range(5):
            logger.log(
                decision=Decision.ALLOW,
                tool_name="tool_call",
                args={"step": i},
                reason="Pass",
                risk_level=RiskLevel.LOW,
                latency_us=10.0,
            )
        logger.close()

        # Tampering case 1: In-place field modification
        with open(tmp_log, "r", encoding="utf-8") as f:
            lines = f.readlines()

        tampered_record = json.loads(lines[2])
        tampered_record["decision"] = "ALLOW_UNAUTHORIZED"  # Altered data
        lines[2] = json.dumps(tampered_record) + "\n"

        with open(tmp_log, "w", encoding="utf-8") as f:
            f.writelines(lines)

        valid, line_num, err = verify_audit_log(tmp_log)
        assert valid is False
        assert line_num == 3
        assert "Data tampering detected" in (err or "")

        # Tampering case 2: Deleting a record from the ledger
        del lines[2]
        with open(tmp_log, "w", encoding="utf-8") as f:
            f.writelines(lines)

        valid_del, line_num_del, err_del = verify_audit_log(tmp_log)
        assert valid_del is False
        assert "Hash chain broken" in (err_del or "")

    finally:
        if os.path.exists(tmp_log):
            os.remove(tmp_log)


def test_hash_chain_continuity_on_file_append():
    """Verify AuditLogger preserves hash-chain continuity when restarted on existing log file."""
    with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as f:
        tmp_log = f.name

    try:
        # Session 1: write 2 entries
        logger1 = AuditLogger(log_path=tmp_log)
        logger1.log(Decision.ALLOW, "tool_1", {}, "OK", RiskLevel.LOW, 12.0)
        e2 = logger1.log(Decision.ALLOW, "tool_2", {}, "OK", RiskLevel.LOW, 14.0)
        logger1.close()

        # Session 2: new logger instance appending to existing file
        logger2 = AuditLogger(log_path=tmp_log)
        e3 = logger2.log(Decision.BLOCK, "tool_3", {}, "Blocked", RiskLevel.HIGH, 16.0)
        logger2.close()

        # e3's prev_hash must link to e2's entry_hash
        assert e3["prev_hash"] == e2["entry_hash"]

        valid, count, err = verify_audit_log(tmp_log)
        assert valid is True
        assert count == 3
        assert err is None
    finally:
        if os.path.exists(tmp_log):
            os.remove(tmp_log)

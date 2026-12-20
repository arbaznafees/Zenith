"""Tests for audit log size-based rotation, cross-segment hash verification, and retention."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from typer.testing import CliRunner

from zenith.cli.main import app
from zenith.core.audit import AuditLogger, verify_audit_log
from zenith.core.engine import PolicyEngine
from zenith.core.export import load_filtered_audit_records
from zenith.core.types import Decision, RiskLevel
from zenith.policies.loader import PolicyLoader


def _write_entries(logger: AuditLogger, count: int, prefix: str = "e") -> None:
    for i in range(count):
        logger.log(
            decision=Decision.ALLOW,
            tool_name="read_file",
            args={"path": f"/tmp/{prefix}_{i}.txt", "payload": "X" * 200},
            reason="ok",
            risk_level=RiskLevel.LOW,
            latency_us=10.0,
            rule_id="r1",
        )


def test_rotation_off_by_default(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path=str(log_path))
    _write_entries(logger, 10)
    logger.close()
    assert list(tmp_path.glob("*.seg*.jsonl")) == []
    ok, count, err = verify_audit_log(log_path)
    assert ok and count == 10, err


def test_rotation_creates_segments_and_verifies_across_boundaries(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path=str(log_path), max_bytes=1200, checkpoint_every=3)
    _write_entries(logger, 20)
    logger.close()

    segs = sorted(tmp_path.glob("audit.seg*.jsonl"))
    assert len(segs) >= 2
    ok, count, err = verify_audit_log(log_path)
    assert ok and count == 20, err

    # Verify boundary continuity explicitly: first entry of seg[1] links to last entry of seg[0],
    # and if active log exists, its first entry links to last entry of last segment.
    seg0_lines = [ln for ln in segs[0].read_text(encoding="utf-8").splitlines() if ln.strip()]
    seg1_lines = [ln for ln in segs[1].read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert json.loads(seg1_lines[0])["prev_hash"] == json.loads(seg0_lines[-1])["entry_hash"]
    if log_path.exists():
        last_seg_lines = [ln for ln in segs[-1].read_text(encoding="utf-8").splitlines() if ln.strip()]
        active_lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if active_lines:
            assert json.loads(active_lines[0])["prev_hash"] == json.loads(last_seg_lines[-1])["entry_hash"]


def test_rotation_env_var_triggers_rotation(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ZENITH_AUDIT_MAX_BYTES", "1000")
    log_path = tmp_path / "env_audit.jsonl"
    logger = AuditLogger(log_path=str(log_path))
    _write_entries(logger, 12)
    logger.close()
    assert len(list(tmp_path.glob("env_audit.seg*.jsonl"))) >= 1
    ok, count, err = verify_audit_log(log_path)
    assert ok and count == 12, err


def test_deleted_middle_segment_detected(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path=str(log_path), max_bytes=900)
    _write_entries(logger, 20)
    logger.close()

    segs = sorted(tmp_path.glob("audit.seg*.jsonl"))
    assert len(segs) >= 3
    segs[1].unlink()
    ok, _, err = verify_audit_log(log_path)
    assert not ok
    assert err is not None


def test_modified_old_segment_detected(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path=str(log_path), max_bytes=900)
    _write_entries(logger, 15)
    logger.close()

    segs = sorted(tmp_path.glob("audit.seg*.jsonl"))
    assert len(segs) >= 2
    lines = segs[0].read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[0])
    rec["reason"] = "tampered"
    lines[0] = json.dumps(rec)
    segs[0].write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, _, err = verify_audit_log(log_path)
    assert not ok
    assert err is not None


def test_truncated_old_segment_detected(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path=str(log_path), max_bytes=900)
    _write_entries(logger, 15)
    logger.close()

    segs = sorted(tmp_path.glob("audit.seg*.jsonl"))
    assert len(segs) >= 2
    lines = [ln for ln in segs[0].read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) >= 2
    segs[0].write_text(lines[0] + "\n", encoding="utf-8")

    ok, _, err = verify_audit_log(log_path)
    assert not ok
    assert err is not None


def test_reordered_segments_detected(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path=str(log_path), max_bytes=900)
    _write_entries(logger, 15)
    logger.close()

    segs = sorted(tmp_path.glob("audit.seg*.jsonl"))
    assert len(segs) >= 2
    tmp_swap = tmp_path / "swap.tmp"
    os.replace(segs[0], tmp_swap)
    os.replace(segs[1], segs[0])
    os.replace(tmp_swap, segs[1])

    ok, _, err = verify_audit_log(log_path)
    assert not ok
    assert err is not None


def test_concurrent_writes_under_rotation(tmp_path: Path) -> None:
    log_path = tmp_path / "conc.jsonl"
    logger = AuditLogger(log_path=str(log_path), max_bytes=1200, checkpoint_every=5)
    errors: list[Exception] = []

    def worker(tid: int) -> None:
        try:
            _write_entries(logger, 10, prefix=f"t{tid}")
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    logger.close()

    assert not errors
    ok, count, err = verify_audit_log(log_path)
    assert ok and count == 40, err


def test_retention_purges_oldest_segments_with_signed_marker(tmp_path: Path) -> None:
    log_path = tmp_path / "ret.jsonl"
    key = "audit-retention-key"
    logger = AuditLogger(log_path=str(log_path), max_bytes=900, max_segments=2, key=key, checkpoint_every=2)
    _write_entries(logger, 25)
    logger.close()

    segs = sorted(tmp_path.glob("ret.seg*.jsonl"))
    assert len(segs) <= 2

    head_data = json.loads((tmp_path / "ret.jsonl.head").read_text(encoding="utf-8"))
    assert "retention" in head_data
    assert head_data["retention"]["purged_segments"] >= 1

    ok, count, err = verify_audit_log(log_path, key=key)
    assert ok and count > 0, err

    # Deleting a retained segment after retention must still fail
    if len(segs) >= 2:
        segs[0].unlink()
        ok_after, _, _ = verify_audit_log(log_path, key=key)
        assert not ok_after


def test_cli_audit_verify_and_export_across_segments(tmp_path: Path) -> None:
    log_path = tmp_path / "cli_rot.jsonl"
    logger = AuditLogger(log_path=str(log_path), max_bytes=1000)
    _write_entries(logger, 15)
    logger.close()

    runner = CliRunner()
    res = runner.invoke(app, ["audit-verify", "--log", str(log_path)])
    assert res.exit_code == 0, res.output

    verified, records = load_filtered_audit_records(log_path, verify=True)
    assert verified is True
    assert len(records) == 15


def test_policy_schema_audit_rotation_fields(tmp_path: Path) -> None:
    log_path = tmp_path / "pol_rot.jsonl"
    pol = PolicyLoader.load_from_dict(
        {
            "policy_id": "rot-pol",
            "default_action": "ALLOW",
            "audit_log": str(log_path),
            "audit_max_bytes": 1000,
            "audit_max_segments": 2,
        }
    )
    eng = PolicyEngine(pol)
    for i in range(15):
        eng.evaluate("note", {"text": f"hello {i} " + ("Z" * 150)})
    eng.audit_logger.close()
    assert len(list(tmp_path.glob("pol_rot.seg*.jsonl"))) == 2
    ok, count, err = verify_audit_log(log_path)
    assert ok and 0 < count < 15, err
    head_data = json.loads((tmp_path / "pol_rot.jsonl.head").read_text(encoding="utf-8"))
    assert head_data["retention"]["purged_count"] + count == 15


def test_rotation_off_skips_segment_scan_on_steady_state_writes(tmp_path: Path, monkeypatch) -> None:
    import zenith.core.audit as audit_mod

    log_path = tmp_path / "steady.jsonl"
    logger = AuditLogger(log_path=str(log_path))
    _write_entries(logger, 1)

    calls = 0
    orig_list = audit_mod._list_rotated_segments

    def counting_list(p: Path):
        nonlocal calls
        calls += 1
        return orig_list(p)

    monkeypatch.setattr(audit_mod, "_list_rotated_segments", counting_list)
    _write_entries(logger, 10, prefix="steady")
    logger.close()
    assert calls == 0

"""Tests for zenith audit-export (CSV, JSON, JSONL, CEF, chain verification, filters, escaping)."""

import csv
import io
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from zenith.cli.main import app
from zenith.core.audit import AuditLogger
from zenith.core.types import Decision, RiskLevel

runner = CliRunner()


def _make_sample_log(tmp_path: Path) -> Path:
    log_path = tmp_path / "audit.jsonl"
    lg = AuditLogger(log_path=str(log_path), checkpoint_every=1)
    lg.log(
        decision=Decision.ALLOW,
        tool_name="read_file",
        args={"path": "README.md"},
        reason="Allowed read",
        risk_level=RiskLevel.LOW,
        latency_us=12.5,
        rule_id="allow-read",
        policy_id="p1",
    )
    lg.log(
        decision=Decision.BLOCK,
        tool_name="execute_sql_query",
        args={"query": "=cmd|'/C calc'!A0", "note": "a|b=c\\d\ne"},
        reason="Blocked =formula | pipe \\ slash\nnewline",
        risk_level=RiskLevel.CRITICAL,
        latency_us=25.0,
        rule_id="builtin-threat-shield",
        policy_id="p1",
    )
    lg.log(
        decision=Decision.REQUIRE_APPROVAL,
        tool_name="payout_vendor",
        args={"amount_cents": 50000},
        reason="Approval needed",
        risk_level=RiskLevel.HIGH,
        latency_us=18.0,
        rule_id="large-payout",
        policy_id="p1",
    )
    lg.close()
    return log_path


@pytest.mark.parametrize("fmt", ["csv", "json", "jsonl", "cef"])
def test_audit_export_formats_roundtrip(tmp_path: Path, fmt: str) -> None:
    log_path = _make_sample_log(tmp_path)
    out_file = tmp_path / f"export.{fmt}"
    res = runner.invoke(app, ["audit-export", str(log_path), "--format", fmt, "--output", str(out_file)])
    assert res.exit_code == 0, res.output
    content = out_file.read_text(encoding="utf-8")

    if fmt == "json":
        parsed = json.loads(content)
        assert parsed["verified"] is True
        assert len(parsed["records"]) == 3
    elif fmt == "jsonl":
        lines = [json.loads(ln) for ln in content.splitlines() if ln.strip()]
        assert len(lines) == 3
        assert all(r["verified"] is True for r in lines)
    elif fmt == "csv":
        rows = list(csv.DictReader(io.StringIO(content)))
        assert len(rows) == 3
        assert {r["tool_name"] for r in rows} == {"read_file", "execute_sql_query", "payout_vendor"}
    elif fmt == "cef":
        lines = [ln for ln in content.splitlines() if ln.strip()]
        assert len(lines) == 3
        assert all(ln.startswith("CEF:0|Zenith|ActionFirewall|") for ln in lines)


def test_audit_export_refuses_tampered_log_and_supports_no_verify(tmp_path: Path) -> None:
    log_path = _make_sample_log(tmp_path)
    lines = log_path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[1])
    rec["decision"] = "ALLOW"  # tamper without updating chain
    lines[1] = json.dumps(rec)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    out_refused = tmp_path / "refused.json"
    res_fail = runner.invoke(app, ["audit-export", str(log_path), "--format", "json", "--output", str(out_refused)])
    assert res_fail.exit_code != 0
    assert not out_refused.exists()

    out_unverified = tmp_path / "unverified.json"
    res_ok = runner.invoke(
        app,
        ["audit-export", str(log_path), "--format", "json", "--no-verify", "--output", str(out_unverified)],
    )
    assert res_ok.exit_code == 0, res_ok.output
    data = json.loads(out_unverified.read_text(encoding="utf-8"))
    assert data["verified"] is False
    assert len(data["records"]) == 3


def test_audit_export_filters_and_force_overwrite(tmp_path: Path) -> None:
    log_path = _make_sample_log(tmp_path)
    out_file = tmp_path / "filtered.jsonl"

    res = runner.invoke(
        app,
        [
            "audit-export",
            str(log_path),
            "--format",
            "jsonl",
            "--decision",
            "BLOCK",
            "--tool",
            "execute_sql_query",
            "--since",
            "2020-01-01T00:00:00+00:00",
            "--until",
            "2099-01-01T00:00:00+00:00",
            "--output",
            str(out_file),
        ],
    )
    assert res.exit_code == 0, res.output
    recs = [json.loads(ln) for ln in out_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(recs) == 1 and recs[0]["tool_name"] == "execute_sql_query"

    # Refuses overwrite without --force
    res_no_force = runner.invoke(app, ["audit-export", str(log_path), "--format", "jsonl", "--output", str(out_file)])
    assert res_no_force.exit_code != 0

    res_force = runner.invoke(
        app, ["audit-export", str(log_path), "--format", "jsonl", "--output", str(out_file), "--force"]
    )
    assert res_force.exit_code == 0


def test_audit_export_csv_formula_and_cef_escaping_and_empty_log(tmp_path: Path) -> None:
    log_path = _make_sample_log(tmp_path)

    # CSV formula injection neutralization
    csv_out = tmp_path / "out.csv"
    res_csv = runner.invoke(app, ["audit-export", str(log_path), "--format", "csv", "--output", str(csv_out)])
    assert res_csv.exit_code == 0
    rows = list(csv.DictReader(io.StringIO(csv_out.read_text(encoding="utf-8"))))
    sql_row = next(r for r in rows if r["tool_name"] == "execute_sql_query")
    # args JSON or reason starting with =/+/-/@ must be neutralized
    assert sql_row["reason"].startswith("Blocked ")
    # Also check direct formula cell in args_summary / args
    lg2_path = tmp_path / "formula.jsonl"
    lg2 = AuditLogger(log_path=str(lg2_path), checkpoint_every=1)
    for prefix in ("=1+1", "+1+1", "-1+1", "@SUM(1,1)"):
        lg2.log(
            decision=Decision.BLOCK,
            tool_name=prefix,
            args={"x": prefix},
            reason=prefix,
            risk_level=RiskLevel.HIGH,
            latency_us=1.0,
        )
    lg2.close()
    csv2 = tmp_path / "formula.csv"
    assert runner.invoke(app, ["audit-export", str(lg2_path), "--format", "csv", "--output", str(csv2)]).exit_code == 0
    rows2 = list(csv.DictReader(io.StringIO(csv2.read_text(encoding="utf-8"))))
    for r in rows2:
        assert r["tool_name"].startswith("'")
        assert r["reason"].startswith("'")

    # CEF escaping
    cef_out = tmp_path / "out.cef"
    res_cef = runner.invoke(app, ["audit-export", str(log_path), "--format", "cef", "--output", str(cef_out)])
    assert res_cef.exit_code == 0
    cef_lines = cef_out.read_text(encoding="utf-8").splitlines()
    assert len(cef_lines) == 3  # newlines inside reason must be escaped so 1 event = 1 line
    assert "\\=" in cef_lines[1] and "\\\\" in cef_lines[1] and "\\n" in cef_lines[1]

    # Empty log works
    empty_log = tmp_path / "empty.jsonl"
    empty_log.write_text("", encoding="utf-8")
    empty_out = tmp_path / "empty.json"
    res_empty = runner.invoke(app, ["audit-export", str(empty_log), "--format", "json", "--output", str(empty_out)])
    assert res_empty.exit_code == 0
    assert json.loads(empty_out.read_text(encoding="utf-8"))["records"] == []

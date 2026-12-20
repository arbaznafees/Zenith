"""Audit log export utilities (CSV, JSON, JSONL, CEF) with chain verification and escaping.

Security properties enforced:
- Verifies hash chain and `.head` checkpoint before exporting unless explicitly bypassed (`verify=False`).
- Exports only the already-redacted audit records; never re-reads raw secrets.
- Neutralizes CSV formula injection (`=`, `+`, `-`, `@` prefixed with `'`).
- Escapes CEF header (`\\`, `|`) and extension (`\\`, `=`, newlines) fields per the CEF specification.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from zenith import __version__
from zenith.core.audit import list_audit_segments, verify_audit_log

_FORMULA_PREFIXES = ("=", "+", "-", "@")
_CSV_COLUMNS: Tuple[str, ...] = (
    "timestamp",
    "event_id",
    "decision",
    "mode",
    "would_block",
    "would_have",
    "tool_name",
    "rule_id",
    "risk_level",
    "latency_us",
    "policy_id",
    "agent_id",
    "task_id",
    "reason",
    "args",
    "verified",
)


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def neutralize_csv_cell(value: Any) -> str:
    """Prefix leading formula characters (=, +, -, @) with an apostrophe to neutralize spreadsheet formulas."""
    text = "" if value is None else str(value)
    if text.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


def _escape_cef_header(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _escape_cef_ext(value: Any) -> str:
    text = "" if value is None else str(value)
    return (
        text.replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
    )


def _severity_for_risk(risk_level: str) -> int:
    mapping = {"LOW": 2, "MEDIUM": 5, "HIGH": 8, "CRITICAL": 10}
    return mapping.get(risk_level.upper(), 5)


def load_filtered_audit_records(
    log_path: Union[str, Path],
    *,
    verify: bool = True,
    since: Optional[str] = None,
    until: Optional[str] = None,
    decision: Optional[str] = None,
    tool: Optional[str] = None,
) -> Tuple[bool, List[Dict[str, Any]]]:
    """Verify (optional) and load filtered audit records from a JSONL ledger."""
    path = Path(log_path)
    if not path.exists():
        raise FileNotFoundError(f"Audit log not found: {path}")

    verified = True
    if verify:
        ok, _, err = verify_audit_log(path)
        if not ok:
            raise ValueError(f"Audit log verification failed: {err}")
    else:
        verified = False

    since_dt = _parse_iso(since) if since else None
    until_dt = _parse_iso(until) if until else None
    decision_norm = decision.strip().upper() if decision else None

    records: List[Dict[str, Any]] = []
    for _, seg_path in list_audit_segments(path):
        with open(seg_path, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if not s:
                    continue
                rec = json.loads(s)
                if not isinstance(rec, dict):
                    continue
                if decision_norm and str(rec.get("decision", "")).upper() != decision_norm:
                    continue
                if tool and str(rec.get("tool_name", "")) != tool:
                    continue
                if since_dt or until_dt:
                    raw_ts = rec.get("timestamp")
                    if not isinstance(raw_ts, str):
                        continue
                    rec_dt = _parse_iso(raw_ts)
                    if since_dt and rec_dt < since_dt:
                        continue
                    if until_dt and rec_dt > until_dt:
                        continue
                records.append(rec)

    return verified, records


def render_audit_export(records: Sequence[Dict[str, Any]], fmt: str, verified: bool) -> str:
    """Render audit records into csv, json, jsonl, or cef format."""
    fmt_norm = fmt.strip().lower()
    if fmt_norm == "json":
        return json.dumps({"verified": verified, "records": list(records)}, indent=2, default=str) + "\n"

    if fmt_norm == "jsonl":
        lines = []
        for rec in records:
            out_rec = dict(rec)
            out_rec["verified"] = verified
            lines.append(json.dumps(out_rec, default=str))
        return ("\n".join(lines) + "\n") if lines else ""

    if fmt_norm == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=list(_CSV_COLUMNS), lineterminator="\n")
        writer.writeheader()
        for rec in records:
            row = {
                "timestamp": neutralize_csv_cell(rec.get("timestamp", "")),
                "event_id": neutralize_csv_cell(rec.get("event_id", "")),
                "decision": neutralize_csv_cell(rec.get("decision", "")),
                "mode": neutralize_csv_cell(rec.get("mode", "enforce")),
                "would_block": neutralize_csv_cell(rec.get("would_block", "")),
                "would_have": neutralize_csv_cell(rec.get("would_have", "")),
                "tool_name": neutralize_csv_cell(rec.get("tool_name", "")),
                "rule_id": neutralize_csv_cell(rec.get("rule_id", "")),
                "risk_level": neutralize_csv_cell(rec.get("risk_level", "")),
                "latency_us": neutralize_csv_cell(rec.get("latency_us", "")),
                "policy_id": neutralize_csv_cell(rec.get("policy_id", "")),
                "agent_id": neutralize_csv_cell(rec.get("agent_id", "")),
                "task_id": neutralize_csv_cell(rec.get("task_id", "")),
                "reason": neutralize_csv_cell(rec.get("reason", "")),
                "args": neutralize_csv_cell(json.dumps(rec.get("args", {}), default=str)),
                "verified": "true" if verified else "false",
            }
            writer.writerow(row)
        return buf.getvalue()

    if fmt_norm == "cef":
        cef_lines: List[str] = []
        for rec in records:
            sig_id = _escape_cef_header(str(rec.get("rule_id") or rec.get("decision") or "zenith"))
            name = _escape_cef_header(f"{rec.get('decision', 'UNKNOWN')} {rec.get('tool_name', 'unknown')}")
            sev = _severity_for_risk(str(rec.get("risk_level", "MEDIUM")))
            ext_parts = [
                f"act={_escape_cef_ext(rec.get('decision', ''))}",
                f"cs1Label=toolName cs1={_escape_cef_ext(rec.get('tool_name', ''))}",
                f"cs2Label=ruleId cs2={_escape_cef_ext(rec.get('rule_id') or '')}",
                f"cs3Label=mode cs3={_escape_cef_ext(rec.get('mode', 'enforce'))}",
                f"cs4Label=verified cs4={'true' if verified else 'false'}",
                f"msg={_escape_cef_ext(rec.get('reason', ''))}",
                f"rt={_escape_cef_ext(rec.get('timestamp', ''))}",
            ]
            cef_lines.append(
                f"CEF:0|Zenith|ActionFirewall|{__version__}|{sig_id}|{name}|{sev}|" + " ".join(ext_parts)
            )
        return ("\n".join(cef_lines) + "\n") if cef_lines else ""

    raise ValueError(f"Unsupported export format '{fmt}'. Expected one of: csv, json, jsonl, cef.")

"""Structured JSONL Audit Logger with Cryptographic Hash-Chaining for Zenith."""

import hashlib
import json
import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple, Union

from zenith.core.types import Decision, RiskLevel

DEFAULT_AUDIT_LOG_FILE = "zenith_audit.jsonl"
GENESIS_HASH = "0" * 64

_SENSITIVE_KEY_REGEX = re.compile(
    r"(?i)(password|secret|token|api_?key|auth|card|cvv|ssn|credential|private_?key)"
)

_LOCK = threading.Lock()


def redact_sensitive_values(data: Any) -> Any:
    """Recursively redact sensitive fields by replacing values with truncated SHA-256 fingerprints."""
    if isinstance(data, dict):
        sanitized = {}
        for k, v in data.items():
            if _SENSITIVE_KEY_REGEX.search(str(k)):
                if v is not None:
                    fingerprint = hashlib.sha256(str(v).encode("utf-8")).hexdigest()[:12]
                    sanitized[k] = f"[REDACTED:sha256={fingerprint}]"
                else:
                    sanitized[k] = None
            else:
                sanitized[k] = redact_sensitive_values(v)
        return sanitized
    elif isinstance(data, list):
        return [redact_sensitive_values(item) for item in data]
    return data


class AuditLogger:
    """Thread-safe append-only structured JSONL logger with cryptographic hash-chaining."""

    def __init__(self, log_path: Optional[str] = None, enabled: bool = True):
        raw_path = log_path or os.environ.get("ZENITH_AUDIT_LOG_PATH") or DEFAULT_AUDIT_LOG_FILE
        if raw_path == "disabled" or os.environ.get("ZENITH_AUDIT_LOG_ENABLED") == "false":
            self.enabled = False
        else:
            self.enabled = enabled
        self.log_path = Path(raw_path)
        self._file: Optional[Any] = None
        self._last_hash: str = GENESIS_HASH

    def _resolve_last_hash(self) -> str:
        """Resolve previous entry hash in O(1) time by inspecting the file tail."""
        if not self.enabled or not self.log_path.exists():
            return GENESIS_HASH

        try:
            with open(self.log_path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                if size == 0:
                    return GENESIS_HASH
                read_size = min(4096, size)
                f.seek(size - read_size, os.SEEK_SET)
                chunk = f.read(read_size).decode("utf-8", errors="replace")
                lines = [l.strip() for l in chunk.splitlines() if l.strip()]
                if lines:
                    last_record = json.loads(lines[-1])
                    return last_record.get("entry_hash", GENESIS_HASH)
        except Exception:
            pass
        return GENESIS_HASH

    def _get_file(self) -> Any:
        if self._file is None or self._file.closed:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            self._file = open(self.log_path, "a", encoding="utf-8", buffering=1)  # line-buffered
        return self._file

    def log(
        self,
        decision: Decision,
        tool_name: str,
        args: Dict[str, Any],
        reason: str,
        risk_level: RiskLevel,
        latency_us: float,
        rule_id: Optional[str] = None,
        task_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        user_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        category: Optional[str] = "general",
        metric_value: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Record an evaluation event to the JSONL audit file with tamper-evident hash chaining."""
        if not self.enabled:
            return {}

        event_id = uuid.uuid4().hex
        timestamp_iso = datetime.now(timezone.utc).isoformat()
        sanitized_args = redact_sensitive_values(args)

        with _LOCK:
            # Re-resolve tail hash to maintain chain continuity across multiple tool decorators/processes
            self._last_hash = self._resolve_last_hash()
            prev_hash = self._last_hash

            entry = {
                "event_id": event_id,
                "timestamp": timestamp_iso,
                "decision": decision.value,
                "tool_name": tool_name,
                "category": category or "general",
                "metric_value": metric_value,
                "rule_id": rule_id,
                "reason": reason,
                "risk_level": risk_level.value,
                "latency_us": round(latency_us, 2),
                "task_id": task_id,
                "agent_id": agent_id,
                "user_id": user_id,
                "args": sanitized_args,
                "metadata": metadata or {},
                "prev_hash": prev_hash,
            }

            canonical = json.dumps(entry, sort_keys=True, default=str)
            entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            entry["entry_hash"] = entry_hash
            self._last_hash = entry_hash

            line = json.dumps(entry, default=str)
            f = self._get_file()
            f.write(line + "\n")
            f.flush()

        return entry

    def close(self) -> None:
        """Close open log file handle."""
        with _LOCK:
            if self._file is not None and not self._file.closed:
                try:
                    self._file.close()
                finally:
                    self._file = None


def verify_audit_log(log_path: Union[str, Path]) -> Tuple[bool, int, Optional[str]]:
    """Walk the audit ledger and cryptographically verify entry hashes and chain continuity.
    
    Returns:
        (is_valid, record_count, error_message)
    """
    p = Path(log_path)
    if not p.exists():
        return False, 0, f"Audit log file not found: {p}"

    expected_prev = GENESIS_HASH
    count = 0

    with open(p, "r", encoding="utf-8") as f:
        for idx, line in enumerate(f, start=1):
            line_str = line.strip()
            if not line_str:
                continue

            try:
                record = json.loads(line_str)
            except Exception as e:
                return False, idx, f"JSON parse error at line {idx}: {e}"

            prev_hash = record.get("prev_hash")
            entry_hash = record.get("entry_hash")

            if not prev_hash or not entry_hash:
                return False, idx, f"Record at line {idx} missing cryptographic hash chain fields."

            if prev_hash != expected_prev:
                return (
                    False,
                    idx,
                    f"Hash chain broken at line {idx}: expected prev_hash '{expected_prev[:16]}...', got '{prev_hash[:16]}...'",
                )

            # Recompute canonical hash of record without entry_hash
            record_copy = dict(record)
            record_copy.pop("entry_hash", None)
            canonical = json.dumps(record_copy, sort_keys=True, default=str)
            recomputed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

            if recomputed != entry_hash:
                return (
                    False,
                    idx,
                    f"Data tampering detected at line {idx}: content digest does not match entry_hash.",
                )

            expected_prev = entry_hash
            count += 1

    return True, count, None

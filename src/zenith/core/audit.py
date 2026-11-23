"""Structured JSONL Audit Logger for Zenith runtime security events."""

import hashlib
import json
import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from zenith.core.types import Decision, RiskLevel

# Default audit file path
DEFAULT_AUDIT_LOG_FILE = "zenith_audit.jsonl"

# Regex pattern to identify sensitive argument keys for redaction/fingerprinting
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
    """Thread-safe append-only structured JSONL logger for Zenith security events."""

    def __init__(self, log_path: Optional[str] = None, enabled: bool = True):
        raw_path = log_path or os.environ.get("ZENITH_AUDIT_LOG_PATH") or DEFAULT_AUDIT_LOG_FILE
        if raw_path == "disabled" or os.environ.get("ZENITH_AUDIT_LOG_ENABLED") == "false":
            self.enabled = False
        else:
            self.enabled = enabled
        self.log_path = Path(raw_path)
        self._file: Optional[Any] = None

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
        """Record an evaluation event to the JSONL audit file."""
        if not self.enabled:
            return {}

        event_id = uuid.uuid4().hex
        timestamp_iso = datetime.now(timezone.utc).isoformat()
        sanitized_args = redact_sensitive_values(args)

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
        }

        line = json.dumps(entry, default=str)

        with _LOCK:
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

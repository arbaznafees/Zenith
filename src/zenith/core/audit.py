"""Structured JSONL Audit Logger with Cryptographic Hash-Chaining for Zenith.

Security properties enforced:
- Tamper-evident hash chain (SHA-256) with optional keyed per-entry MAC (`ZENITH_AUDIT_KEY`).
- Streaming verification (constant memory) with signed `.head` checkpoints to detect truncation.
- Cross-platform file locking (`fcntl.flock` / `msvcrt.locking`) for multi-process chain integrity.
- Unbounded reverse-block tail reading so entries > 4 KB never reset the chain to genesis.
- Keyed HMAC-SHA256 redaction (or unkeyed `[REDACTED]`), DLP masking over all strings, and 2 KB truncation.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple, Union

from zenith.core.shields import mask_dlp_secrets
from zenith.core.types import Decision, RiskLevel

DEFAULT_AUDIT_LOG_FILE = "zenith_audit.jsonl"
GENESIS_HASH = "0" * 64
MAX_LOG_STRING_LEN = 2048

_SENSITIVE_KEY_REGEX = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api_?key|auth|authorization|bearer|"
    r"cookie|session|card|cvv|ssn|credential|private_?key|pin|otp|passcode|"
    r"iban|account_?number|aadhaar|pan)"
)

_LOCK = threading.Lock()


def keyed_fingerprint(value: str, key: Optional[str] = None) -> Optional[str]:
    """Return a truncated keyed HMAC-SHA256 fingerprint, or None if no key is configured."""
    audit_key = key if key is not None else os.environ.get("ZENITH_AUDIT_KEY")
    if not audit_key:
        return None
    return hmac.new(audit_key.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()[:12]


def _redact_string(val: str, key: Optional[str], max_str_len: int) -> str:
    masked = mask_dlp_secrets(val, key=key)
    if len(masked) > max_str_len:
        orig_len = len(val)
        fp = keyed_fingerprint(val, key=key)
        suffix = f"...[TRUNCATED:len={orig_len},hmac={fp}]" if fp else f"...[TRUNCATED:len={orig_len}]"
        keep = max(0, max_str_len - len(suffix))
        return masked[:keep] + suffix
    return masked


def redact_sensitive_values(
    data: Any,
    key: Optional[str] = None,
    max_str_len: int = MAX_LOG_STRING_LEN,
) -> Any:
    """Recursively redact sensitive keys, mask DLP secrets in strings, and truncate oversized values."""
    audit_key = key if key is not None else os.environ.get("ZENITH_AUDIT_KEY")
    if isinstance(data, dict):
        sanitized: Dict[str, Any] = {}
        for k, v in data.items():
            if _SENSITIVE_KEY_REGEX.search(str(k)):
                if v is not None:
                    fp = keyed_fingerprint(str(v), key=audit_key)
                    sanitized[k] = f"[REDACTED:hmac={fp}]" if fp else "[REDACTED]"
                else:
                    sanitized[k] = None
            else:
                sanitized[k] = redact_sensitive_values(v, key=audit_key, max_str_len=max_str_len)
        return sanitized
    if isinstance(data, list):
        return [redact_sensitive_values(item, key=audit_key, max_str_len=max_str_len) for item in data]
    if isinstance(data, str):
        return _redact_string(data, audit_key, max_str_len)
    return data


@contextlib.contextmanager
def _file_lock(lock_path: Path) -> Iterator[None]:
    """Acquire an exclusive cross-platform advisory lock on `lock_path`."""
    try:
        f = open(lock_path, "a+b")
    except FileNotFoundError:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        f = open(lock_path, "a+b")
    try:
        if sys.platform == "win32":
            import msvcrt

            deadline = time.monotonic() + 15.0
            while True:
                try:
                    f.seek(0)
                    msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out waiting for audit lock: {lock_path}")
                    time.sleep(0.005)
        else:
            import fcntl

            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            if sys.platform == "win32":
                import msvcrt

                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        f.close()


def _read_last_complete_line(path: Path) -> Optional[str]:
    """Read the last non-empty line from `path` by scanning backwards in 4 KB blocks (no size cap)."""
    if not path.exists():
        return None
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        pos = f.tell()
        if pos == 0:
            return None

        buf = b""
        block_size = 4096
        while pos > 0:
            read_size = min(block_size, pos)
            pos -= read_size
            f.seek(pos, os.SEEK_SET)
            chunk = f.read(read_size)
            buf = chunk + buf
            stripped = buf.rstrip(b"\r\n ")
            if b"\n" in stripped:
                last_nl = stripped.rfind(b"\n")
                return stripped[last_nl + 1 :].decode("utf-8", errors="replace").strip()
        text = buf.strip().decode("utf-8", errors="replace")
        return text or None


def _count_non_empty_lines(path: Path) -> int:
    """Count non-empty lines in `path` using streaming I/O."""
    if not path.exists():
        return 0
    count = 0
    with open(path, "rb") as f:
        for line in f:
            if line.strip():
                count += 1
    return count


def _canonical_entry_hash(entry_without_sig: Dict[str, Any]) -> str:
    canonical = json.dumps(entry_without_sig, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _compute_mac(key: str, payload: str) -> str:
    return hmac.new(key.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def _list_rotated_segments(log_path: Path) -> List[Tuple[int, Path]]:
    """Return rotated segment files for `log_path` sorted by numeric segment index."""
    parent = log_path.parent
    if not parent.exists():
        return []
    seg_re = re.compile(rf"^{re.escape(log_path.stem)}\.seg(\d+){re.escape(log_path.suffix)}$")
    found: List[Tuple[int, Path]] = []
    for entry in parent.iterdir():
        if not entry.is_file():
            continue
        m = seg_re.match(entry.name)
        if m:
            found.append((int(m.group(1)), entry))
    found.sort(key=lambda item: item[0])
    return found


def list_audit_segments(log_path: Union[str, Path]) -> List[Tuple[Optional[int], Path]]:
    """Return all existing audit segments in chronological order, ending with the active log if present."""
    p = Path(log_path)
    segments: List[Tuple[Optional[int], Path]] = [(idx, path) for idx, path in _list_rotated_segments(p)]
    if p.exists():
        segments.append((None, p))
    return segments


class AuditLogger:
    """Thread-safe and process-safe append-only structured JSONL logger with hash-chaining."""

    def __init__(
        self,
        log_path: Optional[str] = None,
        enabled: bool = True,
        checkpoint_every: int = 100,
        anchor_hook: Optional[Callable[[Dict[str, Any]], None]] = None,
        key: Optional[str] = None,
        max_bytes: Optional[int] = None,
        max_segments: Optional[int] = None,
    ):
        raw_path = log_path or os.environ.get("ZENITH_AUDIT_LOG_PATH") or DEFAULT_AUDIT_LOG_FILE
        if raw_path == "disabled" or os.environ.get("ZENITH_AUDIT_LOG_ENABLED") == "false":
            self.enabled = False
        else:
            self.enabled = enabled
        self.log_path = Path(raw_path)
        self.head_path = Path(str(self.log_path) + ".head")
        self.lock_path = Path(str(self.log_path) + ".lock")
        self.checkpoint_every = max(1, checkpoint_every)
        self.anchor_hook = anchor_hook
        self._explicit_key = key

        if max_bytes is not None:
            self.max_bytes: Optional[int] = max_bytes if max_bytes > 0 else None
        else:
            env_max = os.environ.get("ZENITH_AUDIT_MAX_BYTES", "").strip()
            self.max_bytes = int(env_max) if env_max.isdigit() and int(env_max) > 0 else None

        if max_segments is not None:
            self.max_segments: Optional[int] = max_segments if max_segments > 0 else None
        else:
            env_segs = os.environ.get("ZENITH_AUDIT_MAX_SEGMENTS", "").strip()
            self.max_segments = int(env_segs) if env_segs.isdigit() and int(env_segs) > 0 else None

        self._file: Optional[Any] = None
        self._last_hash: str = GENESIS_HASH
        self._cached_size: int = -1
        self._cached_count: int = 0
        self._uncheckpointed: int = 0
        self._retention: Optional[Dict[str, Any]] = None

    def _audit_key(self) -> Optional[str]:
        return self._explicit_key if self._explicit_key is not None else os.environ.get("ZENITH_AUDIT_KEY")

    def _load_existing_retention(self) -> Optional[Dict[str, Any]]:
        if self._retention is not None:
            return self._retention
        if self.head_path.exists():
            try:
                head_data = json.loads(self.head_path.read_text(encoding="utf-8"))
                ret = head_data.get("retention")
                if isinstance(ret, dict):
                    self._retention = ret
                    return ret
            except Exception:
                pass
        return None

    def _sync_tail_under_lock(self) -> Tuple[str, int]:
        """Resolve current tail hash and total record count across segments under the cross-process lock."""
        try:
            active_size = self.log_path.stat().st_size
            active_exists = True
        except FileNotFoundError:
            active_size = 0
            active_exists = False

        if active_exists and active_size > 0 and active_size == self._cached_size and self._cached_size > 0:
            return self._last_hash, self._cached_count

        retention = self._load_existing_retention()
        purged_count = int(retention.get("purged_count", 0)) if retention else 0
        rotated = (
            _list_rotated_segments(self.log_path)
            if (self.max_bytes is not None or not active_exists or active_size == 0 or self._cached_size < 0)
            else []
        )

        tail_hash = GENESIS_HASH
        if active_exists and active_size > 0:
            last_line = _read_last_complete_line(self.log_path)
            if last_line:
                try:
                    tail_hash = str(json.loads(last_line).get("entry_hash", GENESIS_HASH))
                except Exception:
                    tail_hash = GENESIS_HASH
        elif rotated:
            last_line = _read_last_complete_line(rotated[-1][1])
            if last_line:
                try:
                    tail_hash = str(json.loads(last_line).get("entry_hash", GENESIS_HASH))
                except Exception:
                    tail_hash = GENESIS_HASH
        elif retention and isinstance(retention.get("retained_from_hash"), str):
            tail_hash = str(retention["retained_from_hash"])

        total_lines = purged_count
        for _, seg_path in rotated:
            total_lines += _count_non_empty_lines(seg_path)
        if active_exists and active_size > 0:
            total_lines += _count_non_empty_lines(self.log_path)

        self._last_hash = tail_hash
        self._cached_count = total_lines
        self._cached_size = active_size
        return self._last_hash, self._cached_count

    def _maybe_rotate_under_lock(self, total_count: int, head_hash: str, audit_key: Optional[str]) -> None:
        """Rotate the active audit file if it exceeds `max_bytes` and enforce `max_segments` retention."""
        if self.max_bytes is None or self.max_bytes <= 0:
            return
        if self._cached_size < self.max_bytes or not self.log_path.exists():
            return

        if self._file is not None and not self._file.closed:
            try:
                self._file.close()
            finally:
                self._file = None

        rotated = _list_rotated_segments(self.log_path)
        next_idx = (rotated[-1][0] + 1) if rotated else 1
        seg_path = self.log_path.with_name(f"{self.log_path.stem}.seg{next_idx:06d}{self.log_path.suffix}")
        os.replace(self.log_path, seg_path)
        self._cached_size = 0

        if self.max_segments is not None and self.max_segments > 0:
            rotated = _list_rotated_segments(self.log_path)
            if len(rotated) > self.max_segments:
                retention = dict(self._load_existing_retention() or {})
                purged_segments = int(retention.get("purged_segments", 0))
                purged_count = int(retention.get("purged_count", 0))
                retained_from_hash = str(retention.get("retained_from_hash", GENESIS_HASH))

                while len(rotated) > self.max_segments:
                    old_idx, old_path = rotated.pop(0)
                    old_count = _count_non_empty_lines(old_path)
                    old_last = _read_last_complete_line(old_path)
                    if old_last:
                        try:
                            retained_from_hash = str(json.loads(old_last).get("entry_hash", retained_from_hash))
                        except Exception:
                            pass
                    old_path.unlink(missing_ok=True)
                    purged_segments += 1
                    purged_count += old_count
                    retention["purged_up_to_segment"] = old_idx

                retention["purged_segments"] = purged_segments
                retention["purged_count"] = purged_count
                retention["retained_from_hash"] = retained_from_hash
                if rotated:
                    retention["first_retained_segment"] = rotated[0][0]
                self._retention = retention

        self._write_checkpoint_under_lock(total_count, head_hash, audit_key)

    def _write_checkpoint_under_lock(self, count: int, head_hash: str, audit_key: Optional[str]) -> None:
        head_data: Dict[str, Any] = {
            "count": count,
            "head_hash": head_hash,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        retention = self._load_existing_retention()
        if retention is not None:
            head_data["retention"] = retention
        if audit_key:
            canonical = json.dumps(head_data, sort_keys=True, separators=(",", ":"))
            head_data["mac"] = _compute_mac(audit_key, canonical)

        self.head_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = Path(str(self.head_path) + f".{os.getpid()}.{threading.get_ident()}.tmp")
        tmp_path.write_text(json.dumps(head_data, indent=2), encoding="utf-8")
        os.replace(tmp_path, self.head_path)
        self._uncheckpointed = 0

        if self.anchor_hook is not None:
            try:
                self.anchor_hook(dict(head_data))
            except Exception:
                pass

    def _get_file(self) -> Any:
        if self._file is None or self._file.closed:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            self._file = open(self.log_path, "a", encoding="utf-8", buffering=1)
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
        policy_id: Optional[str] = None,
        policy_sha256: Optional[str] = None,
        event_type: str = "tool_evaluation",
        mode: Optional[str] = None,
        would_block: Optional[bool] = None,
        would_have: Optional[str] = None,
        canary: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Record an evaluation event to the JSONL audit file with tamper-evident hash chaining."""
        if not self.enabled:
            return {}

        audit_key = self._audit_key()
        event_id = uuid.uuid4().hex
        timestamp_iso = datetime.now(timezone.utc).isoformat()
        sanitized_args = redact_sensitive_values(args, key=audit_key)
        sanitized_meta = redact_sensitive_values(metadata or {}, key=audit_key)
        sanitized_reason = _redact_string(reason, audit_key, MAX_LOG_STRING_LEN)

        with _LOCK:
            with _file_lock(self.lock_path):
                prev_hash, current_count = self._sync_tail_under_lock()

                entry: Dict[str, Any] = {
                    "event_id": event_id,
                    "event_type": event_type,
                    "timestamp": timestamp_iso,
                    "decision": decision.value,
                    "tool_name": tool_name,
                    "category": category or "general",
                    "metric_value": metric_value,
                    "rule_id": rule_id,
                    "policy_id": policy_id,
                    "policy_sha256": policy_sha256,
                    "reason": sanitized_reason,
                    "risk_level": risk_level.value,
                    "latency_us": round(latency_us, 2),
                    "task_id": task_id,
                    "agent_id": agent_id,
                    "user_id": user_id,
                    "args": sanitized_args,
                    "metadata": sanitized_meta,
                    "mode": mode or "enforce",
                    "prev_hash": prev_hash,
                }
                if would_block is not None:
                    entry["would_block"] = bool(would_block)
                if would_have is not None:
                    entry["would_have"] = would_have
                if canary is not None:
                    entry["canary"] = bool(canary)

                entry_hash = _canonical_entry_hash(entry)
                entry["entry_hash"] = entry_hash
                if audit_key:
                    entry["entry_mac"] = _compute_mac(audit_key, entry_hash)

                line = json.dumps(entry, default=str)
                f = self._get_file()
                f.write(line + "\n")
                f.flush()

                new_count = current_count + 1
                self._last_hash = entry_hash
                self._cached_count = new_count
                self._cached_size = self.log_path.stat().st_size
                self._uncheckpointed += 1

                if self._uncheckpointed >= self.checkpoint_every:
                    self._write_checkpoint_under_lock(new_count, entry_hash, audit_key)
                self._maybe_rotate_under_lock(new_count, entry_hash, audit_key)

        return entry

    def log_approval_outcome(
        self,
        *,
        tool_name: str,
        outcome: str,
        decision: Decision,
        latency_us: float,
        rule_id: Optional[str] = None,
        task_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        policy_id: Optional[str] = None,
        policy_sha256: Optional[str] = None,
        reason: str = "",
    ) -> Dict[str, Any]:
        """Log human-in-the-loop approval resolution (approved / rejected / timed_out)."""
        return self.log(
            decision=decision,
            tool_name=tool_name,
            args={},
            reason=reason or f"Human approval outcome: {outcome}",
            risk_level=RiskLevel.LOW if decision == Decision.ALLOW else RiskLevel.HIGH,
            latency_us=latency_us,
            rule_id=rule_id,
            task_id=task_id,
            agent_id=agent_id,
            metadata={"approval_outcome": outcome},
            policy_id=policy_id,
            policy_sha256=policy_sha256,
            event_type="approval_outcome",
        )

    def close(self) -> None:
        """Flush final checkpoint and close open log file handle."""
        with _LOCK:
            if self.enabled and self.log_path.exists():
                try:
                    with _file_lock(self.lock_path):
                        head_hash, count = self._sync_tail_under_lock()
                        if count > 0 and self._uncheckpointed > 0:
                            self._write_checkpoint_under_lock(count, head_hash, self._audit_key())
                except Exception:
                    pass
            if self._file is not None and not self._file.closed:
                try:
                    self._file.close()
                finally:
                    self._file = None


def verify_audit_log(
    log_path: Union[str, Path],
    head_path: Optional[Union[str, Path]] = None,
    key: Optional[str] = None,
) -> Tuple[bool, int, Optional[str]]:
    """Stream-verify the audit ledger's hash chain across rotated segments, optional MACs, and `.head` checkpoint.

    Returns:
        (is_valid, record_count, error_message)
    """
    p = Path(log_path)
    segments = list_audit_segments(p)
    if not segments:
        return False, 0, f"Audit log file not found: {p}"

    audit_key = key if key is not None else os.environ.get("ZENITH_AUDIT_KEY")
    resolved_head = Path(head_path) if head_path is not None else Path(str(p) + ".head")
    head_data: Optional[Dict[str, Any]] = None
    if resolved_head.exists():
        try:
            head_data = json.loads(resolved_head.read_text(encoding="utf-8"))
        except Exception as e:
            return False, 0, f"Failed to parse checkpoint file {resolved_head}: {e}"

        if audit_key:
            head_mac = head_data.get("mac")
            if not isinstance(head_mac, str):
                return False, 0, "Checkpoint file missing MAC signature."
            head_copy = {k: v for k, v in head_data.items() if k != "mac"}
            canonical_head = json.dumps(head_copy, sort_keys=True, separators=(",", ":"))
            if not hmac.compare_digest(_compute_mac(audit_key, canonical_head), head_mac):
                return False, 0, "Checkpoint file MAC verification failed."

    rotated_indices = [idx for idx, _ in segments if idx is not None]
    retention = head_data.get("retention") if isinstance(head_data, dict) else None
    purged_count = 0
    if isinstance(retention, dict):
        expected_prev = str(retention.get("retained_from_hash", GENESIS_HASH))
        purged_count = int(retention.get("purged_count", 0))
        expected_start_idx = retention.get("first_retained_segment")
        if rotated_indices and isinstance(expected_start_idx, int):
            expected_indices = list(range(expected_start_idx, expected_start_idx + len(rotated_indices)))
            if rotated_indices != expected_indices:
                return (
                    False,
                    0,
                    f"Missing or out-of-order rotated segment(s): expected {expected_indices}, got {rotated_indices}.",
                )
    else:
        expected_prev = GENESIS_HASH
        if rotated_indices:
            expected_indices = list(range(1, 1 + len(rotated_indices)))
            if rotated_indices != expected_indices:
                return (
                    False,
                    0,
                    f"Missing or out-of-order rotated segment(s): expected {expected_indices}, got {rotated_indices}.",
                )

    count = 0
    for seg_idx, seg_path in segments:
        seg_label = seg_path.name if seg_idx is not None else p.name
        with open(seg_path, "r", encoding="utf-8") as f:
            for idx, line in enumerate(f, start=1):
                line_str = line.strip()
                if not line_str:
                    continue

                try:
                    record = json.loads(line_str)
                except Exception as e:
                    return False, count + 1, f"JSON parse error in {seg_label} at line {idx}: {e}"

                prev_hash = record.get("prev_hash")
                entry_hash = record.get("entry_hash")

                if not prev_hash or not entry_hash:
                    return (
                        False,
                        count + 1,
                        f"Record in {seg_label} at line {idx} missing cryptographic hash chain fields.",
                    )

                if prev_hash != expected_prev:
                    return (
                        False,
                        count + 1,
                        f"Hash chain broken in {seg_label} at line {idx}: "
                        f"expected prev_hash '{expected_prev[:16]}...', got '{prev_hash[:16]}...'",
                    )

                record_copy = dict(record)
                record_copy.pop("entry_hash", None)
                entry_mac = record_copy.pop("entry_mac", None)
                recomputed = _canonical_entry_hash(record_copy)

                if not hmac.compare_digest(recomputed, str(entry_hash)):
                    return (
                        False,
                        count + 1,
                        f"Data tampering detected in {seg_label} at line {idx}: "
                        "content digest does not match entry_hash.",
                    )

                if audit_key:
                    if not isinstance(entry_mac, str):
                        return (
                            False,
                            count + 1,
                            f"Missing entry_mac in {seg_label} at line {idx} while audit key verification is enabled.",
                        )
                    expected_mac = _compute_mac(audit_key, str(entry_hash))
                    if not hmac.compare_digest(expected_mac, entry_mac):
                        return (
                            False,
                            count + 1,
                            f"Invalid entry_mac in {seg_label} at line {idx}: record was not signed with audit key.",
                        )

                expected_prev = str(entry_hash)
                count += 1

    total_count = purged_count + count
    if head_data is not None:
        cp_count = head_data.get("count")
        cp_hash = head_data.get("head_hash")
        if isinstance(cp_count, int) and total_count < cp_count:
            return (
                False,
                count,
                f"Log truncation detected: log has {total_count} records, checkpoint requires at least {cp_count}.",
            )
        if isinstance(cp_count, int) and total_count == cp_count and cp_hash != expected_prev:
            return (
                False,
                count,
                "Checkpoint head_hash mismatch: tail of log does not match signed checkpoint.",
            )

    return True, count, None

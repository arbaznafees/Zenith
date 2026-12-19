"""Stateful Velocity and Cumulative Spend Circuit Breakers for Zenith.

Security properties enforced:
- Reserve-then-commit lifecycle prevents rejected or blocked calls from consuming budget
  while preventing concurrent/pending approval calls from bypassing ceilings.
- Scoped tracking (`tool`, `agent`, `user`, `global`) isolated by signed context identity.
- Default storage is in-memory; optional SQLite persistence (`state_path`) survives restarts.
"""

from __future__ import annotations

import sqlite3
import threading
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from zenith.policies.schema import RateLimitConfig


@dataclass
class _WindowEntry:
    res_id: str
    timestamp: float
    value: Optional[float]
    expires_at: Optional[float]  # None once committed


class VelocityCircuitBreaker:
    """Thread-safe sliding-window tracker enforcing invocation rate limits and cumulative financial spend."""

    def __init__(self, state_path: Optional[str] = None) -> None:
        self._entries: Dict[str, List[_WindowEntry]] = defaultdict(list)
        self._res_index: Dict[str, str] = {}  # res_id -> scope_key
        self._lock = threading.Lock()
        self._default_state_path = state_path
        self._initialized_dbs: set[str] = set()

    def _scope_key(
        self,
        tool_name: str,
        config: RateLimitConfig,
        agent_id: Optional[str] = None,
        user_id: Optional[str] = None,
    ) -> str:
        scope = config.scope
        if scope == "global":
            return "global"
        if scope == "agent":
            return f"agent:{tool_name}:{agent_id or 'anonymous'}"
        if scope == "user":
            return f"user:{tool_name}:{user_id or 'anonymous'}"
        return f"tool:{tool_name}"

    def _ensure_db(self, db_path: str) -> sqlite3.Connection:
        conn = sqlite3.connect(db_path, timeout=5.0)
        if db_path not in self._initialized_dbs:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS breaker_events (
                    res_id TEXT PRIMARY KEY,
                    scope_key TEXT NOT NULL,
                    timestamp REAL NOT NULL,
                    value REAL,
                    expires_at REAL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_breaker_scope ON breaker_events(scope_key, timestamp)"
            )
            conn.commit()
            self._initialized_dbs.add(db_path)
        return conn

    def _prune_in_memory(self, key: str, now: float) -> None:
        cutoff_spend = now - 3600.0
        kept: List[_WindowEntry] = []
        for entry in self._entries[key]:
            if entry.timestamp < cutoff_spend:
                self._res_index.pop(entry.res_id, None)
                continue
            if entry.expires_at is not None and entry.expires_at <= now:
                self._res_index.pop(entry.res_id, None)
                continue
            kept.append(entry)
        self._entries[key] = kept

    def reserve(
        self,
        tool_name: str,
        metric_value: Optional[float],
        config: RateLimitConfig,
        *,
        agent_id: Optional[str] = None,
        user_id: Optional[str] = None,
        ttl_seconds: float = 60.0,
    ) -> Tuple[Optional[str], Optional[str]]:
        """Check limits and reserve capacity. Returns (error_message, reservation_id)."""
        now = time.time()
        key = self._scope_key(tool_name, config, agent_id=agent_id, user_id=user_id)
        db_path = config.state_path or self._default_state_path

        with self._lock:
            if db_path:
                return self._reserve_sqlite(db_path, key, tool_name, metric_value, config, now, ttl_seconds)

            self._prune_in_memory(key, now)
            entries = self._entries[key]

            if config.max_calls_per_minute is not None:
                cutoff_calls = now - 60.0
                recent_calls = sum(1 for e in entries if e.timestamp >= cutoff_calls)
                if recent_calls >= config.max_calls_per_minute:
                    return (
                        f"Velocity Circuit Breaker tripped: Tool '{tool_name}' exceeded "
                        f"frequency limit of {config.max_calls_per_minute} calls/min.",
                        None,
                    )

            if config.max_value_per_hour is not None and metric_value is not None:
                current_spend = sum(e.value for e in entries if e.value is not None)
                if current_spend + metric_value > config.max_value_per_hour:
                    return (
                        f"Velocity Circuit Breaker tripped: Tool '{tool_name}' cumulative spend "
                        f"(${current_spend + metric_value:,.2f}) exceeds hourly ceiling of "
                        f"${config.max_value_per_hour:,.2f}.",
                        None,
                    )

            res_id = uuid.uuid4().hex
            entries.append(
                _WindowEntry(
                    res_id=res_id,
                    timestamp=now,
                    value=float(metric_value) if metric_value is not None else None,
                    expires_at=now + max(1.0, ttl_seconds),
                )
            )
            self._res_index[res_id] = key
            return None, res_id

    def _reserve_sqlite(
        self,
        db_path: str,
        key: str,
        tool_name: str,
        metric_value: Optional[float],
        config: RateLimitConfig,
        now: float,
        ttl_seconds: float,
    ) -> Tuple[Optional[str], Optional[str]]:
        conn = self._ensure_db(db_path)
        try:
            conn.execute(
                "DELETE FROM breaker_events WHERE timestamp < ? OR (expires_at IS NOT NULL AND expires_at <= ?)",
                (now - 3600.0, now),
            )
            if config.max_calls_per_minute is not None:
                row = conn.execute(
                    "SELECT COUNT(*) FROM breaker_events WHERE scope_key = ? AND timestamp >= ?",
                    (key, now - 60.0),
                ).fetchone()
                if row and int(row[0]) >= config.max_calls_per_minute:
                    conn.commit()
                    return (
                        f"Velocity Circuit Breaker tripped: Tool '{tool_name}' exceeded "
                        f"frequency limit of {config.max_calls_per_minute} calls/min.",
                        None,
                    )

            if config.max_value_per_hour is not None and metric_value is not None:
                row = conn.execute(
                    "SELECT COALESCE(SUM(value), 0.0) FROM breaker_events WHERE scope_key = ? AND value IS NOT NULL",
                    (key,),
                ).fetchone()
                current_spend = float(row[0]) if row else 0.0
                if current_spend + metric_value > config.max_value_per_hour:
                    conn.commit()
                    return (
                        f"Velocity Circuit Breaker tripped: Tool '{tool_name}' cumulative spend "
                        f"(${current_spend + metric_value:,.2f}) exceeds hourly ceiling of "
                        f"${config.max_value_per_hour:,.2f}.",
                        None,
                    )

            res_id = uuid.uuid4().hex
            conn.execute(
                "INSERT INTO breaker_events (res_id, scope_key, timestamp, value, expires_at) VALUES (?, ?, ?, ?, ?)",
                (
                    res_id,
                    key,
                    now,
                    float(metric_value) if metric_value is not None else None,
                    now + max(1.0, ttl_seconds),
                ),
            )
            conn.commit()
            self._res_index[res_id] = db_path
            return None, res_id
        finally:
            conn.close()

    def finalize(self, reservation_id: Optional[str], approved: Optional[bool]) -> None:
        """Commit (approved=True) or release (approved=False/None) a pending reservation."""
        if not reservation_id:
            return
        with self._lock:
            target = self._res_index.pop(reservation_id, None)
            if target is None:
                return
            if target in self._entries:
                entries = self._entries[target]
                if approved is True:
                    for e in entries:
                        if e.res_id == reservation_id:
                            e.expires_at = None
                            break
                else:
                    self._entries[target] = [e for e in entries if e.res_id != reservation_id]
            else:
                # SQLite-backed reservation
                conn = self._ensure_db(target)
                try:
                    if approved is True:
                        conn.execute(
                            "UPDATE breaker_events SET expires_at = NULL WHERE res_id = ?",
                            (reservation_id,),
                        )
                    else:
                        conn.execute("DELETE FROM breaker_events WHERE res_id = ?", (reservation_id,))
                    conn.commit()
                finally:
                    conn.close()

    def check_and_record(
        self,
        tool_name: str,
        metric_value: Optional[float],
        config: RateLimitConfig,
        *,
        agent_id: Optional[str] = None,
        user_id: Optional[str] = None,
    ) -> Optional[str]:
        """Verify frequency and cumulative spend and immediately commit if within limits."""
        err, res_id = self.reserve(
            tool_name,
            metric_value,
            config,
            agent_id=agent_id,
            user_id=user_id,
        )
        if err:
            return err
        self.finalize(res_id, approved=True)
        return None

    def reset(self) -> None:
        """Reset internal windows (for tests and session restarts)."""
        with self._lock:
            self._entries.clear()
            self._res_index.clear()

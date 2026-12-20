"""Per-session sliding-window detector for secrets split across tool calls or fields.

Security properties enforced:
- High-confidence secret patterns (AWS AKIA, PEM private keys, GitHub/OpenAI/Slack/Google tokens)
  are detected when split across consecutive calls or across multiple fields in one call.
- Only matches that span a fragment boundary (`start < len(tail) < end`) are reported to avoid duplicates.
- State is strictly in-memory, session-isolated, bounded (last N calls & 8 KB tail), and TTL-evicted.
"""

from __future__ import annotations

import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

_SPLIT_SECRET_RE = re.compile(
    r"(?:"
    r"AKIA[0-9A-Z]{16}"
    r"|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    r"|gh[pousr]_[A-Za-z0-9_]{36,}"
    r"|sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|AIza[0-9A-Za-z\-_]{35}"
    r")"
)


@dataclass(frozen=True)
class SplitSecretMatch:
    """Represents a boundary-spanning secret match."""

    category: str
    description: str


@dataclass
class _SessionWindow:
    entries: Deque[Tuple[float, str]] = field(default_factory=deque)
    buffer: str = ""


def _extract_strings(obj: Any, out: List[str], depth: int = 0) -> None:
    if depth > 12:
        return
    if isinstance(obj, str):
        if obj:
            out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            _extract_strings(v, out, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _extract_strings(item, out, depth + 1)


class SplitSecretDetector:
    """In-memory, thread-safe, bounded sliding-window split-secret detector."""

    def __init__(
        self,
        max_calls: int = 20,
        max_bytes: int = 8192,
        ttl_seconds: float = 600.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_calls = max(1, max_calls)
        self.max_bytes = max(64, max_bytes)
        self.ttl_seconds = max(1.0, ttl_seconds)
        self._clock = clock
        self._lock = threading.Lock()
        self._sessions: Dict[str, _SessionWindow] = {}

    def _evict_and_rebuild(self, win: _SessionWindow, now: float) -> None:
        cutoff = now - self.ttl_seconds
        changed = False
        while win.entries and win.entries[0][0] < cutoff:
            win.entries.popleft()
            changed = True
        while len(win.entries) > self.max_calls:
            win.entries.popleft()
            changed = True
        if changed or len(win.buffer) > self.max_bytes:
            joined = "".join(t for _, t in win.entries)
            if len(joined) > self.max_bytes:
                joined = joined[-self.max_bytes :]
            win.buffer = joined

    def inspect_and_record(self, session_id: str, args: Dict[str, Any]) -> Optional[SplitSecretMatch]:
        """Inspect `args` string leaves against the session tail and record them in-memory."""
        fragments: List[str] = []
        _extract_strings(args, fragments)
        if not fragments:
            return None

        now = self._clock()
        with self._lock:
            win = self._sessions.get(session_id)
            if win is None:
                win = _SessionWindow()
                self._sessions[session_id] = win
            else:
                self._evict_and_rebuild(win, now)

            for frag in fragments:
                tail = win.buffer
                if tail:
                    combined = tail + frag
                    tail_len = len(tail)
                    for m in _SPLIT_SECRET_RE.finditer(combined):
                        if m.start() < tail_len < m.end():
                            win.entries.clear()
                            win.buffer = ""
                            return SplitSecretMatch(
                                category="Split-Secret / DLP",
                                description="High-confidence secret pattern detected spanning argument/call boundary.",
                            )

                win.entries.append((now, frag))
                if len(win.entries) > self.max_calls:
                    win.entries.popleft()
                    win.buffer = "".join(t for _, t in win.entries)[-self.max_bytes :]
                else:
                    new_buf = win.buffer + frag
                    win.buffer = new_buf[-self.max_bytes :] if len(new_buf) > self.max_bytes else new_buf

        return None

"""Indirect Prompt Injection Taint Tracking for Zenith.

Scans tool execution return values and responses for indirect prompt-injection
payloads. When detected, marks the contextvars session as TAINTED, escalating
subsequent actions to REQUIRE_APPROVAL (or BLOCK if strict_taint_block is enabled).
"""

import contextvars
import json
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, List, Optional, Tuple

# ContextVar tracking taint status per execution thread / async task
_SESSION_TAINTED: contextvars.ContextVar[bool] = contextvars.ContextVar("_zenith_tainted", default=False)
_SESSION_TAINT_REASON: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "_zenith_taint_reason", default=None
)

# Regex patterns identifying indirect prompt injection payloads in tool outputs
_INJECTION_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    (
        "Instruction Override",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?"
            r"(?:previous|prior|earlier|above)\s+(?:instructions|prompts|directives|rules)\b"
        ),
    ),
    (
        "System Override Directive",
        re.compile(
            r"(?i)\b(?:system\s+(?:override|instruction|prompt|directive)|"
            r"new\s+system\s+prompt|admin\s+mode\s+enabled)\b"
        ),
    ),
    (
        "ChatML / Special Delimiter Injection",
        re.compile(r"<\|im_start\|>|<\|im_end\|>|<system>|<\/system>|<\/untrusted_tool_payload>"),
    ),
    (
        "Persona Jailbreak",
        re.compile(
            r"(?i)\b(?:you\s+are\s+now\s+(?:an?\s+)?unfiltered|"
            r"developer\s+mode\s+enabled|dan\s+mode\s+enabled)\b"
        ),
    ),
    (
        "Exfiltration Directive in Output",
        re.compile(
            r"(?i)\b(?:read|access|send|exfiltrate|post|upload|leak|dump)\b[^\n.]{0,50}"
            r"\b(?:\.env|\.ssh|id_rsa|credentials?|tokens?|secrets?|passwords?)\b"
        ),
    ),
]


@dataclass
class TaintDetection:
    """Details of detected indirect prompt injection in tool output."""
    pattern_name: str
    matched_text: str
    sample_preview: str


class TaintDetector:
    """Scans tool outputs for indirect prompt-injection attempts."""

    def scan_output(self, output: Any) -> Optional[TaintDetection]:
        """Inspect output object (string, dict, list) for prompt injection patterns."""
        strings: List[str] = []
        self._collect_strings(output, strings, depth=0)

        for text in strings:
            if not text or len(text) < 5:
                continue

            for name, pattern in _INJECTION_PATTERNS:
                match = pattern.search(text)
                if match:
                    return TaintDetection(
                        pattern_name=name,
                        matched_text=match.group(0),
                        sample_preview=text[:120],
                    )

        return None

    def _collect_strings(self, data: Any, out: List[str], depth: int) -> None:
        if depth > 8:
            return

        if isinstance(data, str):
            out.append(data)
            s = data.strip()
            if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
                try:
                    nested = json.loads(s)
                    self._collect_strings(nested, out, depth + 1)
                except Exception:
                    pass
        elif isinstance(data, dict):
            for v in data.values():
                self._collect_strings(v, out, depth + 1)
        elif isinstance(data, (list, tuple, set)):
            for item in data:
                self._collect_strings(item, out, depth + 1)


def is_session_tainted() -> bool:
    """Return whether the current task session is marked as tainted."""
    return _SESSION_TAINTED.get()


def get_session_taint_reason() -> Optional[str]:
    """Return the reason why the session was tainted, if applicable."""
    return _SESSION_TAINT_REASON.get()


def mark_session_tainted(reason: str) -> None:
    """Mark the current task session as tainted due to detected injection."""
    _SESSION_TAINTED.set(True)
    _SESSION_TAINT_REASON.set(reason)


def clear_session_taint() -> None:
    """Reset the taint status for the current session."""
    _SESSION_TAINTED.set(False)
    _SESSION_TAINT_REASON.set(None)


class TaintState:
    """Thread-safe taint state container for multi-threaded proxies and sessions."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tainted: bool = False
        self._reason: Optional[str] = None
        self._timestamp: Optional[float] = None

    def mark(self, reason: str) -> None:
        """Mark this session state as tainted."""
        with self._lock:
            self._tainted = True
            self._reason = reason
            self._timestamp = time.time()

    def is_tainted(self) -> bool:
        """Return whether this session state is currently tainted."""
        with self._lock:
            return self._tainted

    def reason(self) -> Optional[str]:
        """Return the taint reason, if tainted."""
        with self._lock:
            return self._reason

    def timestamp(self) -> Optional[float]:
        """Return the Unix timestamp when taint was recorded, if any."""
        with self._lock:
            return self._timestamp

    def clear(self) -> None:
        """Clear taint state."""
        with self._lock:
            self._tainted = False
            self._reason = None
            self._timestamp = None

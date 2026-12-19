"""Out-of-band TTY approval prompt and pluggable Approver protocol for human-in-the-loop escalation.

Security properties enforced:
- Out-of-band I/O via CONIN$/CONOUT$ (Windows) or /dev/tty (POSIX) so MCP JSON-RPC stdio is never corrupted.
- Terminal escape sequences, control chars, CR/LF, and bidi/zero-width characters are stripped.
- Decisive argument fields (amount, destination, etc.) are prioritized and never truncated off.
- Honours `approval.timeout_seconds` and `approval.fallback` (default fail-closed BLOCK).
- Fails closed and logs to stderr when no interactive TTY or custom Approver is available.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import textwrap
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Protocol, Tuple

from zenith.core.evaluator import sanitize_terminal_text
from zenith.core.types import Decision

# Optional mock prompt handler for testing without a real console
_TEST_PROMPT_OVERRIDE: Optional[Callable[[str], bool]] = None

_DECISIVE_FIELDS = (
    "amount",
    "amount_cents",
    "value",
    "total",
    "destination",
    "recipient",
    "to",
    "vendor_id",
    "account",
    "url",
    "target",
    "path",
)


@dataclass
class ApprovalOutcome:
    """Result of an approval prompt request."""

    approved: bool
    outcome: str  # "approved" | "rejected" | "timed_out" | "no_tty"


class Approver(Protocol):
    """Pluggable protocol for human-in-the-loop approval handlers."""

    def request_approval(
        self,
        prompt_message: str,
        *,
        tool_name: str = "unknown",
        rule_id: Optional[str] = None,
        args: Optional[Dict[str, Any]] = None,
        timeout_seconds: int = 60,
    ) -> ApprovalOutcome:
        """Request approval for a gated tool invocation."""
        ...


_DEFAULT_APPROVER: Optional[Approver] = None


def set_default_approver(approver: Optional[Approver]) -> None:
    """Register a custom Approver implementation (e.g., Slack, WebSocket, GUI)."""
    global _DEFAULT_APPROVER
    _DEFAULT_APPROVER = approver


def set_test_prompt_override(handler: Optional[Callable[[str], bool]]) -> None:
    """Set an override handler for automated test suites."""
    global _TEST_PROMPT_OVERRIDE
    _TEST_PROMPT_OVERRIDE = handler


def _args_short_hash(args: Optional[Dict[str, Any]]) -> str:
    canonical = json.dumps(args or {}, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]


def _format_tty_box(
    prompt_message: str,
    timeout_seconds: int,
    *,
    tool_name: str = "unknown",
    rule_id: Optional[str] = None,
    args: Optional[Dict[str, Any]] = None,
) -> str:
    """Format an out-of-band console approval box showing tool, rule, wrapped args, and args hash."""
    term_width = shutil.get_terminal_size((80, 24)).columns
    box_width = max(56, min(term_width - 2, 96))
    inner_width = box_width - 4

    def _box_line(text: str) -> str:
        return f"│ {text:<{inner_width}} │"

    lines: List[str] = [
        f"\n┌─ [ZENITH SENTINEL] HUMAN APPROVAL GATEWAY {'─' * max(1, box_width - 45)}┐",
        _box_line(f"Tool:       {sanitize_terminal_text(tool_name)}"),
        _box_line(f"Rule ID:    {sanitize_terminal_text(rule_id or 'policy-gate')}"),
    ]

    clean_prompt = sanitize_terminal_text(prompt_message)
    for idx, wrapped in enumerate(textwrap.wrap(clean_prompt, width=max(20, inner_width - 12)) or [""]):
        prefix = "Prompt:     " if idx == 0 else "            "
        lines.append(_box_line(f"{prefix}{wrapped}"))

    if args:
        # Order decisive fields first so amount / destination are always visible
        ordered_keys = [k for k in _DECISIVE_FIELDS if k in args] + [
            k for k in args.keys() if k not in _DECISIVE_FIELDS
        ]
        lines.append(_box_line("Arguments:"))
        for k in ordered_keys:
            clean_k = sanitize_terminal_text(str(k))
            raw_v = sanitize_terminal_text(str(args[k]))
            is_decisive = k in _DECISIVE_FIELDS
            if not is_decisive and len(raw_v) > 80:
                raw_v = raw_v[:77] + "..."
            entry_text = f"  {clean_k}: {raw_v}"
            for wrapped in textwrap.wrap(entry_text, width=inner_width) or [entry_text[:inner_width]]:
                lines.append(_box_line(wrapped))

    lines.append(_box_line(f"Args Hash:  {_args_short_hash(args)}"))
    lines.append(_box_line(f"Timeout:    {timeout_seconds}s (Fail-Closed Default)"))
    lines.append(f"└{'─' * (box_width - 2)}┘")
    lines.append("Authorize tool execution? [y/N]: ")
    return "\n".join(lines)


class TTYApprover:
    """Default out-of-band TTY Approver (CONIN$/CONOUT$ on Windows, /dev/tty on POSIX)."""

    def request_approval(
        self,
        prompt_message: str,
        *,
        tool_name: str = "unknown",
        rule_id: Optional[str] = None,
        args: Optional[Dict[str, Any]] = None,
        timeout_seconds: int = 60,
    ) -> ApprovalOutcome:
        if os.environ.get("PYTEST_CURRENT_TEST") or os.environ.get("CI") == "true":
            sys.stderr.write(f"[zenith] Approval required for '{tool_name}' but no interactive TTY; failing closed.\n")
            return ApprovalOutcome(approved=False, outcome="no_tty")

        banner = _format_tty_box(
            prompt_message,
            timeout_seconds,
            tool_name=tool_name,
            rule_id=rule_id,
            args=args,
        )
        if sys.platform == "win32":
            return _prompt_windows(banner, timeout_seconds)
        return _prompt_posix(banner, timeout_seconds)


_TTY_APPROVER = TTYApprover()


def resolve_approval(
    prompt_message: str,
    *,
    timeout_seconds: int = 60,
    fallback: Decision = Decision.BLOCK,
    tool_name: str = "unknown",
    rule_id: Optional[str] = None,
    args: Optional[Dict[str, Any]] = None,
    approver: Optional[Approver] = None,
) -> Tuple[bool, str, float]:
    """Resolve an approval request, honouring timeout and fallback policy.

    Returns:
        (approved, outcome_str, latency_us)
    """
    t0 = time.perf_counter()

    if _TEST_PROMPT_OVERRIDE is not None:
        res = bool(_TEST_PROMPT_OVERRIDE(prompt_message))
        latency_us = (time.perf_counter() - t0) * 1_000_000
        return res, ("approved" if res else "rejected"), latency_us

    active_approver = approver or _DEFAULT_APPROVER or _TTY_APPROVER
    result = active_approver.request_approval(
        prompt_message,
        tool_name=tool_name,
        rule_id=rule_id,
        args=args,
        timeout_seconds=timeout_seconds,
    )
    latency_us = (time.perf_counter() - t0) * 1_000_000

    if result.outcome == "timed_out":
        approved = fallback == Decision.ALLOW
        return approved, "timed_out", latency_us
    if result.outcome == "no_tty":
        return False, "no_tty", latency_us
    return result.approved, result.outcome, latency_us


def prompt_user_approval(
    prompt_message: str,
    timeout_seconds: int = 60,
    *,
    tool_name: str = "unknown",
    rule_id: Optional[str] = None,
    args: Optional[Dict[str, Any]] = None,
    fallback: Decision = Decision.BLOCK,
    approver: Optional[Approver] = None,
) -> bool:
    """Prompt the user out-of-band via CONIN$/CONOUT$ on Windows or /dev/tty on POSIX."""
    approved, _, _ = resolve_approval(
        prompt_message,
        timeout_seconds=timeout_seconds,
        fallback=fallback,
        tool_name=tool_name,
        rule_id=rule_id,
        args=args,
        approver=approver,
    )
    return approved


def _prompt_windows(banner: str, timeout_seconds: int = 60) -> ApprovalOutcome:
    """Read/Write directly via CONIN$ and CONOUT$ console devices on Windows with non-blocking timeout."""
    if sys.platform != "win32":
        return _prompt_posix(banner, timeout_seconds=timeout_seconds)
    try:
        import msvcrt

        with open("CONOUT$", "w", encoding="utf-8") as conout:
            conout.write(banner)
            conout.flush()

        start_time = time.monotonic()
        chars: List[str] = []
        while time.monotonic() - start_time < timeout_seconds:
            if msvcrt.kbhit():
                ch = msvcrt.getwche()
                if ch in ("\r", "\n"):
                    break
                chars.append(ch)
            else:
                time.sleep(0.05)
        else:
            return ApprovalOutcome(approved=False, outcome="timed_out")

        response = "".join(chars).strip().lower()
        ok = response in ("y", "yes")
        return ApprovalOutcome(approved=ok, outcome="approved" if ok else "rejected")
    except Exception:
        sys.stderr.write("[zenith] No interactive Windows console available; failing closed.\n")
        return ApprovalOutcome(approved=False, outcome="no_tty")


def _prompt_posix(banner: str, timeout_seconds: int = 60) -> ApprovalOutcome:
    """Read/Write directly via /dev/tty on Linux/macOS with select timeout."""
    try:
        import select

        with open("/dev/tty", "r+", encoding="utf-8") as tty:
            tty.write(banner)
            tty.flush()
            r, _, _ = select.select([tty], [], [], timeout_seconds)
            if not r:
                return ApprovalOutcome(approved=False, outcome="timed_out")
            response = tty.readline()
            if not response:
                return ApprovalOutcome(approved=False, outcome="rejected")
            ok = response.strip().lower() in ("y", "yes")
            return ApprovalOutcome(approved=ok, outcome="approved" if ok else "rejected")
    except Exception:
        sys.stderr.write("[zenith] No /dev/tty available; failing closed.\n")
        return ApprovalOutcome(approved=False, outcome="no_tty")

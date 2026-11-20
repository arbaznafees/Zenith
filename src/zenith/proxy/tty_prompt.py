"""Out-of-band TTY approval prompt for interactive human-in-the-loop escalation."""

import os
import sys
from typing import Callable, Optional

# Optional mock prompt handler for testing without a real console
_TEST_PROMPT_OVERRIDE: Optional[Callable[[str], bool]] = None


def set_test_prompt_override(handler: Optional[Callable[[str], bool]]) -> None:
    """Set an override handler for automated test suites."""
    global _TEST_PROMPT_OVERRIDE
    _TEST_PROMPT_OVERRIDE = handler


def prompt_user_approval(prompt_message: str, timeout_seconds: int = 60) -> bool:
    """Prompt the user out-of-band via CONIN$/CONOUT$ on Windows or /dev/tty on POSIX.
    
    This guarantees that standard stdin/stdout used by JSON-RPC in MCP or subprocess pipes
    are NEVER corrupted or locked by interactive prompts.
    
    Returns:
        True if the user approved ('y' / 'yes'), False otherwise.
    """
    if _TEST_PROMPT_OVERRIDE is not None:
        return _TEST_PROMPT_OVERRIDE(prompt_message)

    # In automated test environments or non-interactive CI, fail-closed
    if os.environ.get("PYTEST_CURRENT_TEST") or os.environ.get("CI") == "true":
        return False

    if sys.platform == "win32":
        return _prompt_windows(prompt_message)
    else:
        return _prompt_posix(prompt_message)


def _format_tty_box(prompt_message: str, timeout_seconds: int) -> str:
    """Format an enterprise-grade out-of-band console approval box."""
    return (
        f"\n┌─ ⚠️  [ZENITH SENTINEL] HUMAN APPROVAL GATEWAY ─────────────────────┐\n"
        f"│ Action Held:  {prompt_message[:54]:<54} │\n"
        f"│ Status:       Gated by Tier 3 Security Policy                      │\n"
        f"│ Timeout:      {timeout_seconds}s (Fail-Closed Default)                             │\n"
        f"└────────────────────────────────────────────────────────────────────┘\n"
        f"Authorize tool execution? [y/N]: "
    )


def _prompt_windows(prompt_message: str, timeout_seconds: int = 60) -> bool:
    """Read/Write directly via CONIN$ and CONOUT$ console devices on Windows with non-blocking timeout."""
    try:
        import msvcrt
        import time

        banner = _format_tty_box(prompt_message, timeout_seconds)
        with open("CONOUT$", "w", encoding="utf-8") as conout:
            conout.write(banner)
            conout.flush()

        start_time = time.monotonic()
        chars = []
        while time.monotonic() - start_time < timeout_seconds:
            if msvcrt.kbhit():
                ch = msvcrt.getwche()
                if ch in ("\r", "\n"):
                    break
                chars.append(ch)
            else:
                time.sleep(0.05)
        else:
            # Timeout elapsed: fail-closed
            return False

        response = "".join(chars).strip().lower()
        return response in ("y", "yes")
    except Exception:
        # Non-interactive, detached, or headless environment: fail-closed
        return False


def _prompt_posix(prompt_message: str, timeout_seconds: int = 60) -> bool:
    """Read/Write directly via /dev/tty on Linux/macOS with select timeout."""
    try:
        import select

        banner = _format_tty_box(prompt_message, timeout_seconds)
        with open("/dev/tty", "r+", encoding="utf-8") as tty:
            tty.write(banner)
            tty.flush()
            r, _, _ = select.select([tty], [], [], timeout_seconds)
            if not r:
                return False  # Timed out
            response = tty.readline()
            if not response:
                return False
            return response.strip().lower() in ("y", "yes")
    except Exception:
        # Non-interactive / headless environment: fail-closed
        return False

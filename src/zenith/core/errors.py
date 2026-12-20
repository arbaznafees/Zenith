"""User-friendly CLI error formatting with secret redaction."""

from __future__ import annotations

import errno
import os
import re
from typing import Tuple

_SECRET_PATTERNS = (
    re.compile(r"(AKIA[0-9A-Z]{16})"),
    re.compile(r"(sk-[A-Za-z0-9_-]{8,})"),
    re.compile(r"(gh[pousr]_[A-Za-z0-9_]{8,})"),
    re.compile(r"(Bearer\s+[^\s]+)", re.IGNORECASE),
)


class UserConfigError(Exception):
    """Expected configuration or environment error with a clear cause and fix."""

    def __init__(self, cause: str, fix: str) -> None:
        super().__init__(cause)
        self.cause = cause
        self.fix = fix


def is_debug_enabled() -> bool:
    """Return True when full Python tracebacks should be shown on CLI errors."""
    return os.environ.get("ZENITH_DEBUG", "").strip().lower() in ("1", "true", "yes")


def redact_secrets(text: str) -> str:
    """Strip known secret patterns and env secret values from error text."""
    out = text
    for env_key in (
        "ZENITH_UPSTREAM_API_KEY",
        "ZENITH_SIGNING_KEY",
        "ZENITH_AUDIT_KEY",
        "ZENITH_APPROVAL_KEY",
        "ZENITH_CONTEXT_SECRET",
        "GEMINI_API_KEY",
    ):
        val = os.environ.get(env_key, "")
        if len(val) >= 4:
            out = out.replace(val, "[REDACTED]")
    for pat in _SECRET_PATTERNS:
        out = pat.sub("[REDACTED]", out)
    return out


def format_friendly_error(exc: BaseException) -> Tuple[str, str]:
    """Map an exception to a concise (cause, fix) pair without leaking secrets."""
    if isinstance(exc, UserConfigError):
        return redact_secrets(exc.cause), redact_secrets(exc.fix)

    msg = redact_secrets(str(exc) or exc.__class__.__name__)
    low = msg.lower()

    if isinstance(exc, ImportError):
        mod = getattr(exc, "name", "") or ""
        extra = "gateway" if mod in ("fastapi", "uvicorn", "httpx") else ("crypto" if mod == "cryptography" else "all")
        return (
            f"Missing optional dependency ({mod or msg}).",
            f'Install it with: pip install "zenith-ai[{extra}]"',
        )

    if isinstance(exc, FileNotFoundError) or "policy file not found" in low:
        return (
            msg,
            "Run 'zenith init' to create zenith.yaml and privacy.yaml, or pass --policy <path>.",
        )

    if "signature is missing" in low:
        return (
            msg,
            "Sign the policy with 'zenith sign --policy zenith.yaml' or run 'zenith init'.",
        )

    if "signature" in low or "tamper" in low or "verification failed" in low:
        return (
            "Policy signature verification failed (wrong key or modified policy file).",
            "Check ZENITH_SIGNING_KEY / .zenith/keys/public.pem or re-sign with 'zenith sign --policy zenith.yaml'.",
        )

    if "yaml" in low or "scannererror" in low or "parsererror" in low:
        return (
            f"Invalid YAML syntax: {msg}",
            "Fix YAML indentation, colons, or quotes, then run 'zenith doctor'.",
        )

    if "extra_forbidden" in low or "extra inputs are not permitted" in low:
        return (
            f"Unknown or misspelled field in policy configuration: {msg}",
            "Run 'zenith doctor' to see spelling suggestions for unknown policy fields.",
        )

    if isinstance(exc, OSError):
        err_no = getattr(exc, "errno", None)
        if err_no in (errno.EADDRINUSE, 10048, 98) or "address already in use" in low:
            return (
                f"Network port is already in use ({msg}).",
                "Stop the conflicting process or pass --port <other_port>.",
            )
        return (
            f"Filesystem or audit path is not accessible: {msg}",
            "Check directory permissions or update audit_log / output paths in zenith.yaml.",
        )

    return (msg, "Run 'zenith doctor' to diagnose your configuration, or re-run with --debug for a traceback.")

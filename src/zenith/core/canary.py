"""Canary decoy token generation and runtime detection (`zenith.core.canary`).

Security properties enforced:
- Generates non-functional decoy tokens matching AWS (`AKIA...`), GitHub (`ghp_...`), or generic formats.
- Detects registered canary values in raw text and normalized/decoded variants (Base64, URL-encoding, etc.).
- Missing or corrupt canary files fail safe (log a warning and leave the engine operational).
- Audit redaction helper replaces canary values with `[REDACTED:CANARY]`.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import secrets
import string
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Union

from zenith.core.shields import extract_encoded_payloads, normalize_text

DEFAULT_CANARIES_FILE = ".zenith/canaries.json"
_LOGGER = logging.getLogger("zenith.canary")
_UPPER_ALNUM = string.ascii_uppercase + string.digits
_ALNUM = string.ascii_letters + string.digits


def generate_canary_token(token_type: str = "generic") -> str:
    """Generate a non-functional decoy credential matching `token_type` (aws, github, generic)."""
    kind = token_type.strip().lower()
    if kind == "aws":
        # Non-functional decoy: embeds CANARY marker inside 20-char AKIA format
        suffix = "".join(secrets.choice(_UPPER_ALNUM) for _ in range(10))
        return f"AKIA{ 'CANARY' }{suffix}"
    if kind == "github":
        # Non-functional decoy: embeds ZENITHCANARY marker inside ghp_ format
        suffix = "".join(secrets.choice(_ALNUM) for _ in range(24))
        return f"ghp_ZENITHCANARY{suffix}"
    if kind == "generic":
        return f"zn_canary_{secrets.token_hex(12)}"
    raise ValueError(f"Unknown canary type '{token_type}'. Expected one of: aws, github, generic.")


def restrict_canary_file_permissions(path: Path) -> str:
    """Restrict canary file permissions to the current user (best-effort)."""
    if sys.platform == "win32":
        import getpass
        import shutil

        icacls_exe = shutil.which("icacls")
        if icacls_exe is not None:
            try:
                user = os.environ.get("USERNAME") or getpass.getuser()
                res = subprocess.run(
                    [icacls_exe, str(path), "/inheritance:r", "/grant:r", f"{user}:F"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if res.returncode == 0:
                    return "restricted to current user via icacls"
            except Exception:
                pass
        return "Key permissions are best-effort on this OS"

    try:
        os.chmod(path, 0o600)
        return "permissions 0600"
    except OSError:
        return "Key permissions are best-effort on this OS"


def save_canaries(path: Path, new_tokens: List[Dict[str, str]]) -> str:
    """Append `new_tokens` to `path` and restrict file permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    existing: List[Dict[str, str]] = []
    if path.exists():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("canaries"), list):
                existing = [c for c in raw["canaries"] if isinstance(c, dict)]
        except Exception:
            existing = []
    existing.extend(new_tokens)
    path.write_text(json.dumps({"canaries": existing}, indent=2), encoding="utf-8")
    return restrict_canary_file_permissions(path)


class CanaryRegistry:
    """Loads registered canary tokens and detects them across raw and decoded arguments."""

    def __init__(self, canary_file: Optional[Union[str, Path]] = None) -> None:
        raw_path = canary_file or os.environ.get("ZENITH_CANARIES_FILE") or DEFAULT_CANARIES_FILE
        self.path = Path(raw_path)
        self.tokens: Set[str] = set()
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("canaries"), list):
                raise ValueError("Invalid canaries.json structure")
            for item in data["canaries"]:
                if isinstance(item, dict) and isinstance(item.get("value"), str) and item["value"]:
                    self.tokens.add(item["value"])
        except Exception as e:
            _LOGGER.warning("Failed to load canary file %s (%s); canary detection disabled.", self.path, e)
            self.tokens.clear()

    def has_canaries(self) -> bool:
        return bool(self.tokens)

    def inspect_text(self, text: str) -> Optional[str]:
        """Return the matched canary token if `text` (raw or normalized/decoded) contains one."""
        if not self.tokens or not text:
            return None
        for tok in self.tokens:
            if tok in text:
                return tok
        norm = normalize_text(text)
        for tok in self.tokens:
            if tok in norm:
                return tok
        for _, cand in extract_encoded_payloads(norm):
            for tok in self.tokens:
                if tok in cand:
                    return tok
        return None

    def inspect_arguments(self, obj: Any, depth: int = 0) -> Optional[str]:
        """Recursively inspect `obj` for any registered canary token."""
        if not self.tokens or depth > 12:
            return None
        if isinstance(obj, str):
            return self.inspect_text(obj)
        if isinstance(obj, bytes):
            return self.inspect_text(obj.decode("utf-8", errors="replace"))
        if isinstance(obj, dict):
            for v in obj.values():
                hit = self.inspect_arguments(v, depth + 1)
                if hit is not None:
                    return hit
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                hit = self.inspect_arguments(item, depth + 1)
                if hit is not None:
                    return hit
        return None

    def redact_canaries(self, obj: Any, depth: int = 0) -> Any:
        """Replace any raw/encoded canary tokens in `obj` with `[REDACTED:CANARY]`."""
        if not self.tokens or depth > 12:
            return obj
        if isinstance(obj, str):
            out = obj
            for tok in self.tokens:
                out = out.replace(tok, "[REDACTED:CANARY]")
                b64 = base64.b64encode(tok.encode("utf-8")).decode("ascii")
                out = out.replace(b64, "[REDACTED:CANARY]")
                url_enc = urllib.parse.quote(tok, safe="")
                out = out.replace(url_enc, "[REDACTED:CANARY]")
            if self.inspect_text(out) is not None:
                return "[REDACTED:CANARY]"
            return out
        if isinstance(obj, dict):
            return {k: self.redact_canaries(v, depth + 1) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.redact_canaries(v, depth + 1) for v in obj]
        return obj

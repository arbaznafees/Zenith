"""Diagnostic checks for `zenith doctor`."""

from __future__ import annotations

import difflib
import json
import os
import shutil
import stat
import subprocess
import sys
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

import yaml

from zenith.core.audit import verify_audit_log
from zenith.policies.loader import PolicyLoader, verify_policy_signature
from zenith.policies.schema import ToolPolicy, ZenithPolicy

CheckStatus = Literal["PASS", "WARN", "FAIL"]


@dataclass
class DoctorCheck:
    """Single diagnostic check result."""

    name: str
    status: CheckStatus
    message: str
    fix: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _find_unknown_keys(raw_data: Any) -> List[str]:
    if not isinstance(raw_data, dict):
        return []
    warnings: List[str] = []
    valid_top = sorted(ZenithPolicy.model_fields.keys())
    for key in raw_data:
        if key not in ZenithPolicy.model_fields:
            close = difflib.get_close_matches(str(key), valid_top, n=1, cutoff=0.5)
            hint = f" (did you mean '{close[0]}'?)" if close else ""
            warnings.append(f"Unknown top-level key '{key}'{hint}")
    tools = raw_data.get("tools")
    if isinstance(tools, dict):
        valid_tool = sorted(ToolPolicy.model_fields.keys())
        for tool_name, tool_cfg in tools.items():
            if not isinstance(tool_cfg, dict):
                continue
            for key in tool_cfg:
                if key not in ToolPolicy.model_fields:
                    close = difflib.get_close_matches(str(key), valid_tool, n=1, cutoff=0.5)
                    hint = f" (did you mean '{close[0]}'?)" if close else ""
                    warnings.append(f"Unknown key '{key}' in tool '{tool_name}'{hint}")
    return warnings


def run_doctor(
    *,
    policy_path: Path = Path("zenith.yaml"),
    privacy_policy_path: Path = Path("privacy.yaml"),
    check_upstream: bool = False,
) -> List[DoctorCheck]:
    """Run local configuration, dependency, key, and audit diagnostics."""
    checks: List[DoctorCheck] = []

    # 1. Python version
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    if sys.version_info >= (3, 10):
        checks.append(DoctorCheck("python_version", "PASS", f"Python {py_ver}"))
    else:
        checks.append(
            DoctorCheck(
                "python_version",
                "FAIL",
                f"Python {sys.version_info.major}.{sys.version_info.minor} is unsupported.",
                "Upgrade to Python 3.10 or newer.",
            )
        )

    # 2. Optional extras
    missing_by_extra: Dict[str, List[str]] = {}
    extras_map = (
        ("cryptography", "crypto"),
        ("fastapi", "gateway"),
        ("uvicorn", "gateway"),
        ("httpx", "gateway"),
    )
    for mod, extra in extras_map:
        try:
            __import__(mod)
        except ImportError:
            missing_by_extra.setdefault(extra, []).append(mod)
    if missing_by_extra:
        grouped_hints = [
            f'{", ".join(mods)} -> pip install "zenith-ai[{extra}]"'
            for extra, mods in missing_by_extra.items()
        ]
        checks.append(
            DoctorCheck(
                "optional_extras",
                "WARN",
                "Optional dependencies not installed (only needed for the gateway or signed policies).",
                "; ".join(grouped_hints),
            )
        )
    else:
        checks.append(DoctorCheck("optional_extras", "PASS", "Gateway and crypto extras are installed."))

    # 3. Policy file & unknown keys
    loaded_policy: Optional[ZenithPolicy] = None
    raw_yaml: Any = None
    if not policy_path.exists():
        checks.append(
            DoctorCheck(
                "policy_file",
                "FAIL",
                f"Policy file not found: {policy_path}",
                "Run: zenith init",
            )
        )
    else:
        try:
            raw_yaml = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
        except Exception as exc:
            checks.append(
                DoctorCheck(
                    "policy_file",
                    "FAIL",
                    f"Failed to parse YAML in {policy_path}: {exc}",
                    f"Fix YAML syntax in {policy_path}",
                )
            )
        else:
            unknown_msgs = _find_unknown_keys(raw_yaml)
            if unknown_msgs:
                checks.append(
                    DoctorCheck(
                        "unknown_policy_keys",
                        "WARN",
                        "; ".join(unknown_msgs),
                        f"Check spelling against ZenithPolicy schema in {policy_path}",
                    )
                )
            try:
                loaded_policy = PolicyLoader.load_from_dict(raw_yaml) if isinstance(raw_yaml, dict) else None
                if loaded_policy is None:
                    raise ValueError("Policy YAML root must be a mapping.")
                checks.append(DoctorCheck("policy_file", "PASS", f"Loaded valid policy from {policy_path}"))
            except Exception as exc:
                checks.append(
                    DoctorCheck(
                        "policy_file",
                        "FAIL",
                        f"Policy schema invalid in {policy_path}: {exc}",
                        f"Review invalid fields in {policy_path}",
                    )
                )

    # 4. Policy signature
    sig_path = Path(f"{policy_path}.sig")
    pub_env = os.environ.get("ZENITH_PUBLIC_KEY", "").strip()
    local_pub = policy_path.parent / ".zenith" / "keys" / "public.pem"
    used_autodiscovery = (not pub_env) and local_pub.exists()
    require_sig = bool(loaded_policy and loaded_policy.require_signed_policy) or sig_path.exists()
    if require_sig:
        hmac_key = os.environ.get("ZENITH_SIGNING_KEY")
        if not sig_path.exists():
            checks.append(
                DoctorCheck(
                    "policy_signature",
                    "FAIL",
                    f"Policy requires signature but {sig_path} is missing.",
                    f"Run: zenith sign --policy {policy_path}",
                )
            )
        elif verify_policy_signature(
            policy_path,
            key=hmac_key,
            sig_path=str(sig_path),
        ):
            if loaded_policy is not None and loaded_policy.require_signed_policy and used_autodiscovery:
                checks.append(
                    DoctorCheck(
                        "policy_signature",
                        "WARN",
                        "Public key was auto-discovered next to the policy. Anyone who can write this folder "
                        "can replace both. For production, pin the key with ZENITH_PUBLIC_KEY or store it "
                        "outside the repo.",
                        f"Set ZENITH_PUBLIC_KEY=/path/outside/repo/public.pem (verified {sig_path})",
                    )
                )
            else:
                checks.append(DoctorCheck("policy_signature", "PASS", f"Signature verified ({sig_path})"))
        else:
            checks.append(
                DoctorCheck(
                    "policy_signature",
                    "FAIL",
                    f"Signature verification failed for {policy_path}",
                    f"Re-sign with: zenith sign --policy {policy_path}",
                )
            )
    else:
        checks.append(
            DoctorCheck(
                "policy_signature",
                "WARN",
                "Policy is unsigned.",
                f"Run: zenith sign --policy {policy_path}",
            )
        )

    # 5. Key files & permissions
    priv_candidates = [policy_path.parent / ".zenith" / "keys" / "private.pem", Path(".zenith/keys/private.pem")]
    priv_path = next((p for p in priv_candidates if p.exists()), None)
    if priv_path is None:
        checks.append(DoctorCheck("key_permissions", "PASS", "No local private key file found (not required)."))
    elif sys.platform == "win32":
        icacls_exe = shutil.which("icacls")
        if icacls_exe is None:
            checks.append(
                DoctorCheck(
                    "key_permissions",
                    "WARN",
                    "icacls unavailable; private key permissions could not be verified.",
                    f"Restrict ACL on {priv_path} to current user only.",
                )
            )
        else:
            out = subprocess.run([icacls_exe, str(priv_path)], capture_output=True, text=True, check=False).stdout
            if "BUILTIN\\Users" in out or "Everyone" in out:
                checks.append(
                    DoctorCheck(
                        "key_permissions",
                        "WARN",
                        f"Private key {priv_path} is readable by Users/Everyone.",
                        f'Run: icacls "{priv_path}" /inheritance:r /grant:r "%USERNAME%:F"',
                    )
                )
            else:
                checks.append(DoctorCheck("key_permissions", "PASS", f"Private key ACL restricted ({priv_path})"))
    else:
        mode = stat.S_IMODE(priv_path.stat().st_mode)
        if mode & 0o077:
            checks.append(
                DoctorCheck(
                    "key_permissions",
                    "WARN",
                    f"Private key {priv_path} has permissive mode {oct(mode)}.",
                    f"Run: chmod 600 {priv_path}",
                )
            )
        else:
            checks.append(DoctorCheck("key_permissions", "PASS", f"Private key permissions 0600 ({priv_path})"))

    # 6. ZENITH_MODE
    raw_mode = os.environ.get("ZENITH_MODE")
    if raw_mode is None or not raw_mode.strip():
        checks.append(DoctorCheck("zenith_mode", "PASS", "ZENITH_MODE is unset (defaults to enforce)."))
    else:
        norm_mode = raw_mode.strip().lower()
        if norm_mode == "enforce":
            checks.append(DoctorCheck("zenith_mode", "PASS", "ZENITH_MODE=enforce"))
        elif norm_mode == "monitor":
            checks.append(
                DoctorCheck(
                    "zenith_mode",
                    "WARN",
                    "ZENITH_MODE=monitor: violations are logged, NOT blocked.",
                    "Set ZENITH_MODE=enforce before production rollout.",
                )
            )
        else:
            checks.append(
                DoctorCheck(
                    "zenith_mode",
                    "FAIL",
                    f"Invalid ZENITH_MODE value: {raw_mode!r}",
                    "Set ZENITH_MODE=enforce or ZENITH_MODE=monitor.",
                )
            )

    # 7. Audit log path & chain
    audit_log_setting = (loaded_policy.audit_log if loaded_policy is not None else None) or "zenith_audit.jsonl"
    if audit_log_setting.lower() in ("disabled", "none", ""):
        checks.append(DoctorCheck("audit_log", "WARN", "Audit logging is disabled in policy."))
    else:
        audit_path = Path(audit_log_setting)
        parent_dir = audit_path.parent if str(audit_path.parent) else Path(".")
        try:
            parent_dir.mkdir(parents=True, exist_ok=True)
            probe = parent_dir / f".zenith_write_probe_{os.getpid()}"
            probe.write_text("", encoding="utf-8")
            probe.unlink()
        except OSError as exc:
            checks.append(
                DoctorCheck(
                    "audit_log",
                    "FAIL",
                    f"Audit directory '{parent_dir}' is not writable: {exc}",
                    f"Grant write access to '{parent_dir}' or update audit_log in {policy_path}.",
                )
            )
        else:
            if audit_path.exists():
                ok, _count, err = verify_audit_log(audit_path)
                if ok:
                    checks.append(
                        DoctorCheck("audit_log", "PASS", f"Audit log writable and chain verified ({audit_path})")
                    )
                else:
                    checks.append(
                        DoctorCheck(
                            "audit_log",
                            "FAIL",
                            f"Audit log verification failed: {err}",
                            f"Inspect or archive tampered log at {audit_path}.",
                        )
                    )
            else:
                checks.append(DoctorCheck("audit_log", "PASS", f"Audit log directory writable ({parent_dir})"))

    # 8. Approval config
    if loaded_policy is not None and loaded_policy.approval is not None and loaded_policy.approval.mode == "queue":
        has_key = bool(
            os.environ.get("ZENITH_APPROVAL_KEY")
            or os.environ.get("ZENITH_SIGNING_KEY")
            or os.environ.get("ZENITH_AUDIT_KEY")
            or (priv_path is not None)
        )
        appr_dir = Path(loaded_policy.approval.directory)
        dir_ok = True
        try:
            appr_dir.mkdir(parents=True, exist_ok=True)
            probe = appr_dir / f".zenith_appr_probe_{os.getpid()}"
            probe.write_text("", encoding="utf-8")
            probe.unlink()
        except OSError:
            dir_ok = False
        if not has_key:
            checks.append(
                DoctorCheck(
                    "approval_config",
                    "FAIL",
                    "Approval queue mode requires a signing key.",
                    "Set ZENITH_APPROVAL_KEY (or ZENITH_SIGNING_KEY) or run zenith init.",
                )
            )
        elif not dir_ok:
            checks.append(
                DoctorCheck(
                    "approval_config",
                    "FAIL",
                    f"Approval directory '{appr_dir}' is not writable.",
                    "Update approval.directory or fix permissions.",
                )
            )
        else:
            checks.append(DoctorCheck("approval_config", "PASS", f"Approval queue configured ({appr_dir})"))
    else:
        checks.append(DoctorCheck("approval_config", "PASS", "Approval mode: tty"))

    # 9. Canaries file
    canary_path = Path(".zenith/canaries.json")
    if canary_path.exists():
        try:
            json.loads(canary_path.read_text(encoding="utf-8"))
            checks.append(DoctorCheck("canaries_file", "PASS", f"Canaries file readable ({canary_path})"))
        except Exception as exc:
            checks.append(
                DoctorCheck(
                    "canaries_file",
                    "FAIL",
                    f"Canaries file {canary_path} is corrupt: {exc}",
                    f"Fix or regenerate {canary_path} with: zenith canary generate",
                )
            )
    else:
        checks.append(DoctorCheck("canaries_file", "PASS", "No canaries file present (optional)."))

    # 10. Privacy policy
    if privacy_policy_path.exists():
        try:
            from zenith.privacy.policy import PrivacyPolicy

            PrivacyPolicy.from_yaml(privacy_policy_path)
            checks.append(DoctorCheck("privacy_policy", "PASS", f"Loaded privacy policy ({privacy_policy_path})"))
        except Exception as exc:
            checks.append(
                DoctorCheck(
                    "privacy_policy",
                    "FAIL",
                    f"Invalid privacy policy {privacy_policy_path}: {exc}",
                    f"Fix YAML/schema errors in {privacy_policy_path}",
                )
            )
    else:
        checks.append(
            DoctorCheck(
                "privacy_policy",
                "WARN",
                f"Privacy policy not found: {privacy_policy_path}",
                "Run: zenith init (creates privacy.yaml)",
            )
        )

    # 11. Gateway upstream URL
    upstream_url = os.environ.get("ZENITH_UPSTREAM_URL", "https://api.openai.com/v1").strip()
    parsed = urllib.parse.urlsplit(upstream_url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("http", "https") or not host:
        checks.append(
            DoctorCheck(
                "gateway_upstream",
                "FAIL",
                f"Invalid ZENITH_UPSTREAM_URL: {upstream_url!r}",
                "Set ZENITH_UPSTREAM_URL to a valid https:// URL.",
            )
        )
    elif parsed.scheme == "http" and host not in ("localhost", "127.0.0.1", "::1"):
        checks.append(
            DoctorCheck(
                "gateway_upstream",
                "WARN",
                f"ZENITH_UPSTREAM_URL uses plain http:// for non-localhost host '{host}'.",
                "Use https:// in production to protect prompts and API keys in transit.",
            )
        )
    else:
        checks.append(DoctorCheck("gateway_upstream", "PASS", f"Upstream URL configured ({upstream_url})"))

    # 12. Remote MCP configuration (optional, via ZENITH_MCP_REMOTE_URL / ZENITH_MCP_REMOTE_HEADER_ENV)
    remote_url = os.environ.get("ZENITH_MCP_REMOTE_URL", "").strip()
    remote_hdrs = os.environ.get("ZENITH_MCP_REMOTE_HEADER_ENV", "").strip()
    if remote_url:
        from zenith.proxy.mcp_remote import RemoteMCPError, parse_header_env_specs, validate_remote_url

        try:
            validate_remote_url(remote_url, allow_insecure_localhost=False)
            if remote_hdrs:
                parse_header_env_specs([s.strip() for s in remote_hdrs.split(",") if s.strip()])
            checks.append(DoctorCheck("remote_mcp", "PASS", f"Remote MCP URL and headers valid ({remote_url})"))
        except RemoteMCPError as exc:
            checks.append(
                DoctorCheck(
                    "remote_mcp",
                    "FAIL",
                    str(exc),
                    "Set ZENITH_MCP_REMOTE_URL to https://... (no user:pass@) and ensure header env vars are set.",
                )
            )

    # 13. Optional upstream connectivity check (--check-upstream only)
    if check_upstream:
        try:
            req = urllib.request.Request(upstream_url, method="HEAD")
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                checks.append(DoctorCheck("upstream_connectivity", "PASS", f"Upstream reachable (HTTP {resp.status})"))
        except urllib.error.HTTPError as exc:
            checks.append(
                DoctorCheck("upstream_connectivity", "PASS", f"Upstream reachable (HTTP {exc.code})")
            )
        except Exception as exc:
            checks.append(
                DoctorCheck(
                    "upstream_connectivity",
                    "FAIL",
                    f"Cannot reach upstream '{upstream_url}': {exc}",
                    "Check ZENITH_UPSTREAM_URL and network connectivity.",
                )
            )

    return checks

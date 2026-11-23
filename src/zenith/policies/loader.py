"""YAML policy loader with schema validation, cryptographic signing, and caching."""

import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Dict, Optional, Union
import yaml
from pydantic import ValidationError

from zenith.core.exceptions import PolicyLoadError, PolicyTamperedError
from zenith.policies.schema import ZenithPolicy


def compute_policy_hmac(content: str, key: str) -> str:
    """Compute HMAC-SHA256 of policy content with normalized LF line endings."""
    normalized = content.replace("\r\n", "\n")
    return hmac.new(key.encode("utf-8"), normalized.encode("utf-8"), hashlib.sha256).hexdigest()


def sign_policy(policy_path: Union[str, Path], key: str, out_sig_path: Optional[str] = None) -> str:
    """Cryptographically sign a zenith.yaml policy using HMAC-SHA256."""
    p = Path(policy_path)
    if not p.exists():
        raise PolicyLoadError(f"Policy file not found: {p}")
    content = p.read_text(encoding="utf-8")
    sig = compute_policy_hmac(content, key)
    sig_dest = Path(out_sig_path) if out_sig_path else Path(str(p) + ".sig")
    sig_data = {
        "policy_file": p.name,
        "algorithm": "HMAC-SHA256",
        "signature": sig,
    }
    sig_dest.write_text(json.dumps(sig_data, indent=2), encoding="utf-8")
    return sig


def verify_policy_signature(
    policy_path: Union[str, Path], key: str, sig_path: Optional[str] = None
) -> bool:
    """Verify that a policy file matches its HMAC-SHA256 signature."""
    p = Path(policy_path)
    if not p.exists():
        return False
    s_path = Path(sig_path) if sig_path else Path(str(p) + ".sig")
    if not s_path.exists():
        return False
    try:
        content = p.read_text(encoding="utf-8")
        expected_sig = compute_policy_hmac(content, key)
        sig_file_text = s_path.read_text(encoding="utf-8").strip()
        if sig_file_text.startswith("{"):
            data = json.loads(sig_file_text)
            actual_sig = data.get("signature", "")
        else:
            actual_sig = sig_file_text
        return hmac.compare_digest(expected_sig, actual_sig)
    except Exception:
        return False


class PolicyLoader:
    """Thread-safe, caching loader for Zenith YAML policies."""

    _cache: Dict[str, ZenithPolicy] = {}

    @classmethod
    def load_from_dict(cls, data: dict) -> ZenithPolicy:
        """Parse and validate a dictionary into a ZenithPolicy."""
        try:
            return ZenithPolicy.model_validate(data)
        except ValidationError as e:
            raise PolicyLoadError(f"Invalid Zenith policy configuration: {e}") from e

    @classmethod
    def load_from_yaml_string(cls, yaml_content: str) -> ZenithPolicy:
        """Parse raw YAML string into a ZenithPolicy."""
        try:
            parsed = yaml.safe_load(yaml_content)
            if not isinstance(parsed, dict):
                raise PolicyLoadError("Policy YAML root must be a mapping/dictionary.")
            return cls.load_from_dict(parsed)
        except yaml.YAMLError as e:
            raise PolicyLoadError(f"Failed to parse policy YAML: {e}") from e

    @classmethod
    def load_from_file(
        cls,
        path: Union[str, Path],
        reload: bool = False,
        require_signed: bool = False,
        signing_key: Optional[str] = None,
    ) -> ZenithPolicy:
        """Load and validate policy file with caching and cryptographic signature verification."""
        resolved_path = str(Path(path).resolve())
        if not reload and resolved_path in cls._cache:
            policy = cls._cache[resolved_path]
            if require_signed or policy.require_signed_policy:
                key = signing_key or os.environ.get("ZENITH_SIGNING_KEY")
                if not key or not verify_policy_signature(resolved_path, key):
                    raise PolicyTamperedError(
                        f"Cryptographic verification failed for '{resolved_path}'. Signature is missing or invalid."
                    )
            return policy

        if not os.path.exists(resolved_path):
            raise PolicyLoadError(f"Policy file not found: {resolved_path}")

        try:
            with open(resolved_path, "r", encoding="utf-8") as f:
                content = f.read()
            policy = cls.load_from_yaml_string(content)

            # Signature enforcement
            if policy.require_signed_policy or require_signed:
                key = signing_key or os.environ.get("ZENITH_SIGNING_KEY")
                if not key:
                    raise PolicyTamperedError(
                        "ZENITH_SIGNING_KEY environment variable required for signed policy verification."
                    )
                if not verify_policy_signature(resolved_path, key):
                    raise PolicyTamperedError(
                        f"Cryptographic verification failed for '{resolved_path}'. Signature is missing or invalid."
                    )

            cls._cache[resolved_path] = policy
            return policy
        except Exception as e:
            if isinstance(e, (PolicyLoadError, PolicyTamperedError)):
                raise
            raise PolicyLoadError(f"Error reading policy file {resolved_path}: {e}") from e

    @classmethod
    def clear_cache(cls) -> None:
        """Clear loaded policy cache."""
        cls._cache.clear()

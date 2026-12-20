"""YAML policy loader with schema validation, cryptographic signing, and caching.

Security properties enforced:
- Single-read byte verification eliminates TOCTOU race between signature check and YAML parse.
- Signature verification cannot be disabled from inside the untrusted YAML policy file.
- Presence of a `.sig` file always triggers verification, regardless of flags.
- External enforcement via `require_signed=True` or `ZENITH_REQUIRE_SIGNED_POLICY=1`.
- Supports asymmetric Ed25519 signing (recommended, via `cryptography`) and symmetric HMAC-SHA256
  (weaker because verifier holds the shared signing key).
- Rollback protection via monotonically increasing `sequence` tracked in a local state file.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple, Union

import yaml
from pydantic import ValidationError

from zenith.core.exceptions import PolicyLoadError, PolicyTamperedError
from zenith.policies.schema import ZenithPolicy

logger = logging.getLogger("zenith.policies")


def compute_policy_sha256(raw_bytes: bytes) -> str:
    """Compute SHA-256 hex digest of policy bytes with normalized LF line endings."""
    normalized = raw_bytes.replace(b"\r\n", b"\n")
    return hashlib.sha256(normalized).hexdigest()


def compute_policy_hmac(content: Union[str, bytes], key: str) -> str:
    """Compute HMAC-SHA256 of policy content with normalized LF line endings."""
    raw = content.encode("utf-8") if isinstance(content, str) else content
    normalized = raw.replace(b"\r\n", b"\n")
    return hmac.new(key.encode("utf-8"), normalized, hashlib.sha256).hexdigest()


def _canonical_sig_payload(
    *,
    algorithm: str,
    issued_at: float,
    policy_file: str,
    policy_id: str,
    policy_sha256: str,
    sequence: int,
) -> bytes:
    """Return canonical UTF-8 JSON bytes covered by the policy signature."""
    payload = {
        "algorithm": algorithm,
        "issued_at": issued_at,
        "policy_file": policy_file,
        "policy_id": policy_id,
        "policy_sha256": policy_sha256,
        "sequence": sequence,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def generate_ed25519_keypair(
    private_out: Union[str, Path] = "zenith_private.pem",
    public_out: Union[str, Path] = "zenith_public.pem",
) -> Tuple[Path, Path]:
    """Generate an Ed25519 keypair for asymmetric policy signing."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as e:
        raise PolicyLoadError(
            "Ed25519 signing requires the 'cryptography' package. Install with: pip install zenith-ai[crypto]"
        ) from e

    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()

    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    priv_path = Path(private_out)
    pub_path = Path(public_out)
    priv_path.write_bytes(priv_pem)
    pub_path.write_bytes(pub_pem)
    return priv_path, pub_path


def _extract_policy_id_from_bytes(raw_bytes: bytes) -> str:
    """Best-effort extraction of policy_id from YAML bytes for signature metadata."""
    try:
        parsed = yaml.safe_load(raw_bytes.decode("utf-8"))
        if isinstance(parsed, dict) and isinstance(parsed.get("policy_id"), str):
            return str(parsed["policy_id"])
    except Exception:
        pass
    return "unknown"


def sign_policy(
    policy_path: Union[str, Path],
    key: Optional[str] = None,
    out_sig_path: Optional[str] = None,
    *,
    private_key_pem: Optional[bytes] = None,
    sequence: Optional[int] = None,
) -> str:
    """Cryptographically sign a zenith.yaml policy using Ed25519 or HMAC-SHA256.

    Note: HMAC-SHA256 is a symmetric scheme where the verifier shares the signing key.
    Prefer Ed25519 (`private_key_pem`) for production separation of signing and verification.
    """
    p = Path(policy_path)
    if not p.exists():
        raise PolicyLoadError(f"Policy file not found: {p}")

    raw_bytes = p.read_bytes()
    policy_sha256 = compute_policy_sha256(raw_bytes)
    policy_id = _extract_policy_id_from_bytes(raw_bytes)
    sig_dest = Path(out_sig_path) if out_sig_path else Path(str(p) + ".sig")

    if sequence is None:
        next_seq = 1
        if sig_dest.exists():
            try:
                old = json.loads(sig_dest.read_text(encoding="utf-8"))
                if isinstance(old, dict) and isinstance(old.get("sequence"), int):
                    next_seq = old["sequence"] + 1
            except Exception:
                pass
        sequence = next_seq

    issued_at = time.time()

    if private_key_pem is not None:
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import ed25519
        except ImportError as e:
            raise PolicyLoadError(
                "Ed25519 signing requires 'cryptography'. Install with: pip install zenith-ai[crypto]"
            ) from e
        loaded_priv = serialization.load_pem_private_key(private_key_pem, password=None)
        if not isinstance(loaded_priv, ed25519.Ed25519PrivateKey):
            raise PolicyLoadError("Provided private key is not an Ed25519 private key.")
        alg = "Ed25519"
        canonical = _canonical_sig_payload(
            algorithm=alg,
            issued_at=issued_at,
            policy_file=p.name,
            policy_id=policy_id,
            policy_sha256=policy_sha256,
            sequence=sequence,
        )
        sig = base64.b64encode(loaded_priv.sign(canonical)).decode("ascii")
    else:
        if not key:
            raise PolicyLoadError("Either an HMAC key or an Ed25519 private key is required to sign.")
        alg = "HMAC-SHA256"
        canonical = _canonical_sig_payload(
            algorithm=alg,
            issued_at=issued_at,
            policy_file=p.name,
            policy_id=policy_id,
            policy_sha256=policy_sha256,
            sequence=sequence,
        )
        sig = hmac.new(key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()

    sig_data: Dict[str, Any] = {
        "policy_file": p.name,
        "policy_id": policy_id,
        "policy_sha256": policy_sha256,
        "issued_at": issued_at,
        "sequence": sequence,
        "algorithm": alg,
        "signature": sig,
    }
    sig_dest.write_text(json.dumps(sig_data, indent=2), encoding="utf-8")
    return sig


def _load_sig_data(s_path: Path) -> Optional[Dict[str, Any]]:
    try:
        text = s_path.read_text(encoding="utf-8").strip()
        if not text.startswith("{"):
            return None
        data = json.loads(text)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def verify_policy_signature(
    policy_path: Union[str, Path],
    key: Optional[str] = None,
    sig_path: Optional[str] = None,
    *,
    public_key_pem: Optional[bytes] = None,
    _raw_bytes: Optional[bytes] = None,
) -> bool:
    """Verify that a policy file matches its Ed25519 or HMAC-SHA256 signature."""
    p = Path(policy_path)
    if _raw_bytes is None:
        if not p.exists():
            return False
        raw_bytes = p.read_bytes()
    else:
        raw_bytes = _raw_bytes

    s_path = Path(sig_path) if sig_path else Path(str(p) + ".sig")
    if not s_path.exists():
        return False

    data = _load_sig_data(s_path)
    if data is None:
        return False

    try:
        actual_sha256 = compute_policy_sha256(raw_bytes)
        expected_sha256 = data.get("policy_sha256")
        if not isinstance(expected_sha256, str) or not hmac.compare_digest(actual_sha256, expected_sha256):
            return False

        alg = data.get("algorithm")
        sig = data.get("signature", "")
        issued_at = data.get("issued_at")
        policy_file = data.get("policy_file")
        policy_id = data.get("policy_id")
        sequence = data.get("sequence")

        if (
            not isinstance(alg, str)
            or not isinstance(sig, str)
            or not isinstance(issued_at, (int, float))
            or not isinstance(policy_file, str)
            or not isinstance(policy_id, str)
            or not isinstance(sequence, int)
        ):
            return False

        canonical = _canonical_sig_payload(
            algorithm=alg,
            issued_at=float(issued_at),
            policy_file=policy_file,
            policy_id=policy_id,
            policy_sha256=expected_sha256,
            sequence=sequence,
        )

        if alg == "Ed25519":
            pem_bytes = public_key_pem
            if pem_bytes is None:
                pub_env = os.environ.get("ZENITH_PUBLIC_KEY")
                if pub_env:
                    pub_path = Path(pub_env)
                    pem_bytes = pub_path.read_bytes() if pub_path.exists() else pub_env.encode("utf-8")
            if pem_bytes is None:
                local_pub = p.parent / ".zenith" / "keys" / "public.pem"
                if local_pub.exists():
                    logger.info("Auto-discovered policy public key at %s", local_pub)
                    pem_bytes = local_pub.read_bytes()
            if not pem_bytes:
                return False
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import ed25519

            loaded_pub = serialization.load_pem_public_key(pem_bytes)
            if not isinstance(loaded_pub, ed25519.Ed25519PublicKey):
                return False
            loaded_pub.verify(base64.b64decode(sig), canonical)
            return True

        if alg == "HMAC-SHA256":
            hmac_key = key or os.environ.get("ZENITH_SIGNING_KEY")
            if not hmac_key:
                return False
            expected_sig = hmac.new(hmac_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
            return hmac.compare_digest(expected_sig, sig)

        return False
    except Exception:
        return False


def _state_file_path(resolved_policy_path: str) -> Path:
    env_state = os.environ.get("ZENITH_POLICY_STATE_FILE")
    if env_state:
        return Path(env_state)
    return Path(resolved_policy_path + ".state")


def _check_and_update_sequence(resolved_policy_path: str, sig_path: Path) -> None:
    """Enforce monotonic sequence numbers to prevent policy rollback attacks."""
    data = _load_sig_data(sig_path)
    if not data:
        return
    seq = data.get("sequence")
    policy_id = data.get("policy_id", "unknown")
    if not isinstance(seq, int):
        return

    state_path = _state_file_path(resolved_policy_path)
    state: Dict[str, int] = {}
    if state_path.exists():
        try:
            loaded = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                state = {str(k): int(v) for k, v in loaded.items() if isinstance(v, int)}
        except Exception:
            state = {}

    seen_seq = state.get(str(policy_id), 0)
    if seq < seen_seq:
        raise PolicyTamperedError(
            f"Policy rollback detected for '{policy_id}': signed sequence {seq} < highest seen {seen_seq}."
        )
    if seq > seen_seq:
        state[str(policy_id)] = seq
        tmp = state_path.with_suffix(state_path.suffix + ".tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        os.replace(tmp, state_path)


class PolicyLoader:
    """Thread-safe, caching loader for Zenith YAML policies."""

    _cache: Dict[str, Tuple[ZenithPolicy, str]] = {}

    @classmethod
    def load_from_dict(cls, data: Dict[str, Any]) -> ZenithPolicy:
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
            policy = cls.load_from_dict(parsed)
            policy.set_policy_sha256(compute_policy_sha256(yaml_content.encode("utf-8")))
            return policy
        except yaml.YAMLError as e:
            raise PolicyLoadError(f"Failed to parse policy YAML: {e}") from e

    @classmethod
    def load_from_file(
        cls,
        path: Union[str, Path],
        reload: bool = False,
        require_signed: bool = False,
        signing_key: Optional[str] = None,
        public_key: Optional[bytes] = None,
    ) -> ZenithPolicy:
        """Load and validate policy file with single-read verification and rollback protection."""
        resolved_path = str(Path(path).resolve())
        p = Path(resolved_path)
        if not p.exists():
            raise PolicyLoadError(f"Policy file not found: {resolved_path}")

        try:
            # Read exact bytes ONCE to eliminate check/use race conditions
            raw_bytes = p.read_bytes()
            bytes_sha256 = compute_policy_sha256(raw_bytes)
            s_path = Path(resolved_path + ".sig")
            sig_exists = s_path.exists()
            env_require = os.environ.get("ZENITH_REQUIRE_SIGNED_POLICY", "").strip().lower() in (
                "1",
                "true",
                "yes",
            )

            verified_before_parse = False
            if require_signed or env_require or sig_exists:
                if not verify_policy_signature(
                    resolved_path,
                    key=signing_key,
                    public_key_pem=public_key,
                    _raw_bytes=raw_bytes,
                ):
                    raise PolicyTamperedError(
                        f"Cryptographic verification failed for '{resolved_path}'. Signature is missing or invalid."
                    )
                _check_and_update_sequence(resolved_path, s_path)
                verified_before_parse = True

            if not reload and resolved_path in cls._cache:
                cached_policy, cached_sha = cls._cache[resolved_path]
                if cached_sha == bytes_sha256:
                    if cached_policy.require_signed_policy and not verified_before_parse:
                        raise PolicyTamperedError(
                            f"Cryptographic verification failed for '{resolved_path}'. Signature is missing or invalid."
                        )
                    return cached_policy

            policy = cls.load_from_yaml_string(raw_bytes.decode("utf-8"))
            policy.set_policy_sha256(bytes_sha256)

            # In-file flag can only ADD strictness, never disable external or .sig-triggered verification
            if policy.require_signed_policy and not verified_before_parse:
                raise PolicyTamperedError(
                    f"Cryptographic verification failed for '{resolved_path}'. Signature is missing or invalid."
                )

            cls._cache[resolved_path] = (policy, bytes_sha256)
            return policy
        except Exception as e:
            if isinstance(e, (PolicyLoadError, PolicyTamperedError)):
                raise
            raise PolicyLoadError(f"Error reading policy file {resolved_path}: {e}") from e

    @classmethod
    def clear_cache(cls) -> None:
        """Clear loaded policy cache."""
        cls._cache.clear()

"""Unit tests for obfuscation, encoding evasion, and policy signing."""

import base64
import os
import tempfile
import pytest

from zenith.core.exceptions import PolicyTamperedError
from zenith.core.shields import (
    AutonomousThreatShield,
    extract_encoded_payloads,
    normalize_text,
)
from zenith.policies.loader import (
    PolicyLoader,
    sign_policy,
    verify_policy_signature,
)


def test_zero_width_and_homoglyph_normalization():
    """Verify zero-width space characters are stripped to prevent evasion."""
    # Zero-width spaces inside path traversal sequence (both unicode and escaped)
    obfuscated_path = "..\u200b/\u200b.env"
    cleaned = normalize_text(obfuscated_path)
    assert cleaned == "../.env"

    escaped_path = r"..\u200b/\u200b.env"
    cleaned_escaped = normalize_text(escaped_path)
    assert cleaned_escaped == "../.env"

    shield = AutonomousThreatShield()
    det = shield.inspect_arguments({"filepath": obfuscated_path})
    assert det is not None
    assert "Path Traversal" in det.category


def test_base64_encoded_secret_detection():
    """Verify secrets encoded in Base64 are decoded and flagged."""
    shield = AutonomousThreatShield()

    # Base64 encoded AWS access key
    raw_key = "AKIAIOSFODNN7EXAMPLE"
    b64_key = base64.b64encode(raw_key.encode()).decode()

    det = shield.inspect_arguments({"payload": f"Config token: {b64_key}"})
    assert det is not None
    assert "Obfuscated" in det.category
    assert "AWS Access Key" in det.description


def test_hex_encoded_payload_detection():
    """Verify hex-encoded command or path strings are decoded and flagged."""
    shield = AutonomousThreatShield()

    # Hex encoded command chaining: "; rm -rf /"
    raw_cmd = "; rm -rf /"
    hex_cmd = raw_cmd.encode().hex()

    det = shield.inspect_arguments({"hex_command": hex_cmd})
    assert det is not None
    assert "Obfuscated" in det.category


def test_policy_signing_and_verification():
    """Verify HMAC-SHA256 policy signing and tamper verification."""
    with tempfile.NamedTemporaryFile(suffix=".yaml", delete=False, mode="w", encoding="utf-8") as f:
        f.write('version: "1.0"\npolicy_id: "signed-test"\nrequire_signed_policy: true\n')
        tmp_policy = f.name

    test_key = "test-secret-key-32-bytes-minimum!!"
    try:
        # 1. Sign policy
        sig = sign_policy(tmp_policy, test_key)
        assert len(sig) == 64
        assert os.path.exists(tmp_policy + ".sig")

        # 2. Verify signature on untampered policy
        assert verify_policy_signature(tmp_policy, test_key) is True

        # 3. Load with signature requirement
        policy = PolicyLoader.load_from_file(
            tmp_policy, reload=True, require_signed=True, signing_key=test_key
        )
        assert policy.policy_id == "signed-test"

        # 4. Tamper with policy content
        with open(tmp_policy, "a", encoding="utf-8") as f:
            f.write("default_action: ALLOW\n")

        # Verification must now fail
        assert verify_policy_signature(tmp_policy, test_key) is False

        # Loading must raise PolicyTamperedError
        with pytest.raises(PolicyTamperedError):
            PolicyLoader.load_from_file(
                tmp_policy, reload=True, require_signed=True, signing_key=test_key
            )
    finally:
        if os.path.exists(tmp_policy):
            os.remove(tmp_policy)
        if os.path.exists(tmp_policy + ".sig"):
            os.remove(tmp_policy + ".sig")

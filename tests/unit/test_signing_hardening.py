"""Additional unit tests for Task 1.1: Policy signing hardening, Ed25519, and rollback protection."""

import json

import pytest

from zenith.core.exceptions import PolicyTamperedError
from zenith.policies.loader import (
    PolicyLoader,
    generate_ed25519_keypair,
    sign_policy,
    verify_policy_signature,
)


def test_wrong_key_rejected(tmp_path, monkeypatch):
    p = tmp_path / "zenith.yaml"
    p.write_text('version: "1.0"\npolicy_id: "prod"\ntools: {}\n', encoding="utf-8")
    sign_policy(p, "correct-key")
    monkeypatch.setenv("ZENITH_SIGNING_KEY", "wrong-key")
    PolicyLoader.clear_cache()
    assert not verify_policy_signature(p, "wrong-key")
    with pytest.raises(PolicyTamperedError):
        PolicyLoader.load_from_file(p)


def test_crlf_vs_lf_normalized(tmp_path, monkeypatch):
    p = tmp_path / "zenith.yaml"
    p.write_bytes(b'version: "1.0"\npolicy_id: "prod"\ntools: {}\n')
    sign_policy(p, "k1")
    # Convert LF to CRLF on disk
    p.write_bytes(b'version: "1.0"\r\npolicy_id: "prod"\r\ntools: {}\r\n')
    monkeypatch.setenv("ZENITH_SIGNING_KEY", "k1")
    PolicyLoader.clear_cache()
    pol = PolicyLoader.load_from_file(p, require_signed=True)
    assert pol.policy_id == "prod"


def test_missing_sig_fails_when_required(tmp_path):
    p = tmp_path / "zenith.yaml"
    p.write_text('version: "1.0"\npolicy_id: "prod"\ntools: {}\n', encoding="utf-8")
    PolicyLoader.clear_cache()
    with pytest.raises(PolicyTamperedError):
        PolicyLoader.load_from_file(p, require_signed=True)


def test_rollback_protection_rejects_older_sequence(tmp_path, monkeypatch):
    p = tmp_path / "zenith.yaml"
    p.write_text('version: "1.0"\npolicy_id: "prod"\ntools: {}\n', encoding="utf-8")
    sign_policy(p, "k1", sequence=1)
    old_yaml = p.read_bytes()
    old_sig = (tmp_path / "zenith.yaml.sig").read_bytes()

    # Sign and load sequence 2
    p.write_text('version: "1.0"\npolicy_id: "prod"\ndefault_action: "ALLOW"\ntools: {}\n', encoding="utf-8")
    sign_policy(p, "k1", sequence=2)
    monkeypatch.setenv("ZENITH_SIGNING_KEY", "k1")
    PolicyLoader.clear_cache()
    pol2 = PolicyLoader.load_from_file(p, require_signed=True)
    assert pol2.default_action.value == "ALLOW"

    # Attacker restores validly signed sequence 1
    p.write_bytes(old_yaml)
    (tmp_path / "zenith.yaml.sig").write_bytes(old_sig)
    PolicyLoader.clear_cache()
    with pytest.raises(PolicyTamperedError, match="rollback"):
        PolicyLoader.load_from_file(p, require_signed=True)


def test_ed25519_keygen_sign_and_verify(tmp_path):
    priv_path, pub_path = generate_ed25519_keypair(
        tmp_path / "priv.pem",
        tmp_path / "pub.pem",
    )
    p = tmp_path / "zenith.yaml"
    p.write_text('version: "1.0"\npolicy_id: "ed-prod"\ntools: {}\n', encoding="utf-8")
    sign_policy(p, private_key_pem=priv_path.read_bytes())

    sig_data = json.loads((tmp_path / "zenith.yaml.sig").read_text(encoding="utf-8"))
    assert sig_data["algorithm"] == "Ed25519"
    assert verify_policy_signature(p, public_key_pem=pub_path.read_bytes())

    PolicyLoader.clear_cache()
    pol = PolicyLoader.load_from_file(p, require_signed=True, public_key=pub_path.read_bytes())
    assert pol.policy_id == "ed-prod"

    # Tamper with policy
    p.write_text('version: "1.0"\npolicy_id: "ed-prod"\ndefault_action: "ALLOW"\ntools: {}\n', encoding="utf-8")
    PolicyLoader.clear_cache()
    with pytest.raises(PolicyTamperedError):
        PolicyLoader.load_from_file(p, require_signed=True, public_key=pub_path.read_bytes())

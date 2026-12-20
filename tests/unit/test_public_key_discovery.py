"""Tests for public.pem auto-discovery precedence, scoping, logging, and doctor warnings."""

import json
import logging
from pathlib import Path

import pytest
from typer.testing import CliRunner

from zenith.cli.main import app
from zenith.core.exceptions import PolicyTamperedError
from zenith.policies.loader import PolicyLoader, generate_ed25519_keypair, sign_policy, verify_policy_signature

runner = CliRunner()

EXPECTED_WARN = (
    "Public key was auto-discovered next to the policy. Anyone who can write this folder "
    "can replace both. For production, pin the key with ZENITH_PUBLIC_KEY or store it outside the repo."
)


def _write_policy(path: Path, *, require_signed: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f'version: "1.0"\npolicy_id: "disc"\nrequire_signed_policy: {str(require_signed).lower()}\ntools: {{}}\n',
        encoding="utf-8",
    )


def test_explicit_key_wins_over_different_discovered_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pol = tmp_path / "zenith.yaml"
    _write_policy(pol)
    keys_dir = tmp_path / ".zenith" / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv1_p, _pub1_p = generate_ed25519_keypair(keys_dir / "private.pem", keys_dir / "public.pem")
    priv2_p, pub2_p = generate_ed25519_keypair(tmp_path / "other_priv.pem", tmp_path / "other_pub.pem")
    sign_policy(pol, private_key_pem=priv1_p.read_bytes())

    # Explicit API arg (pub2) must win over discovered pub1 and reject
    assert verify_policy_signature(pol, public_key_pem=pub2_p.read_bytes()) is False

    # Explicit ZENITH_PUBLIC_KEY env var (other_pub.pem) must win over discovered pub1 and reject
    monkeypatch.setenv("ZENITH_PUBLIC_KEY", str(pub2_p))
    assert verify_policy_signature(pol) is False

    # And when signed with priv2, ZENITH_PUBLIC_KEY=other_pub.pem verifies even though pub1 is next to policy
    sign_policy(pol, private_key_pem=priv2_p.read_bytes())
    assert verify_policy_signature(pol) is True


def test_no_discovery_in_parent_directories(tmp_path: Path) -> None:
    keys_dir = tmp_path / ".zenith" / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv_p, _pub_p = generate_ed25519_keypair(keys_dir / "private.pem", keys_dir / "public.pem")

    sub = tmp_path / "nested" / "sub"
    pol = sub / "zenith.yaml"
    _write_policy(pol)
    sign_policy(pol, private_key_pem=priv_p.read_bytes())

    assert verify_policy_signature(pol) is False
    PolicyLoader.clear_cache()
    with pytest.raises(PolicyTamperedError):
        PolicyLoader.load_from_file(pol, require_signed=True)


def test_no_discovery_from_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cwd_dir = tmp_path / "cwd_dir"
    keys_dir = cwd_dir / ".zenith" / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv_p, _pub_p = generate_ed25519_keypair(keys_dir / "private.pem", keys_dir / "public.pem")
    monkeypatch.chdir(cwd_dir)

    other_dir = tmp_path / "other_dir"
    pol = other_dir / "zenith.yaml"
    _write_policy(pol)
    sign_policy(pol, private_key_pem=priv_p.read_bytes())

    assert verify_policy_signature(pol) is False


def test_discovered_key_verifies_signed_policy_and_logs_info(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    pol = tmp_path / "zenith.yaml"
    _write_policy(pol)
    keys_dir = tmp_path / ".zenith" / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv_p, _pub_p = generate_ed25519_keypair(keys_dir / "private.pem", keys_dir / "public.pem")
    sign_policy(pol, private_key_pem=priv_p.read_bytes())

    with caplog.at_level(logging.INFO, logger="zenith.policies"):
        assert verify_policy_signature(pol) is True

    info_msgs = [r.message for r in caplog.records if r.levelno == logging.INFO]
    assert any("public.pem" in m for m in info_msgs), info_msgs


def test_wrong_signature_still_rejected_with_discovered_key(tmp_path: Path) -> None:
    pol = tmp_path / "zenith.yaml"
    _write_policy(pol)
    keys_dir = tmp_path / ".zenith" / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv_p, _pub_p = generate_ed25519_keypair(keys_dir / "private.pem", keys_dir / "public.pem")
    sign_policy(pol, private_key_pem=priv_p.read_bytes())
    pol.write_text('version: "1.0"\npolicy_id: "tampered"\nrequire_signed_policy: true\ntools: {}\n', encoding="utf-8")

    assert verify_policy_signature(pol) is False


def test_doctor_warns_only_for_auto_discovered_key_when_require_signed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    pol = tmp_path / "zenith.yaml"
    _write_policy(pol, require_signed=True)
    keys_dir = tmp_path / ".zenith" / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv_p, _pub_p = generate_ed25519_keypair(keys_dir / "private.pem", keys_dir / "public.pem")
    sign_policy(pol, private_key_pem=priv_p.read_bytes())
    (tmp_path / "privacy.yaml").write_text('default_action: "tokenise"\nentities: {}\n', encoding="utf-8")

    res = runner.invoke(app, ["doctor", "--policy", str(pol), "--json"])
    assert res.exit_code == 0, res.output
    checks = {c["name"]: c for c in json.loads(res.output)}
    assert checks["policy_signature"]["status"] == "WARN"
    assert EXPECTED_WARN in checks["policy_signature"]["message"]


def test_doctor_no_warn_when_zenith_public_key_env_is_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    pol = tmp_path / "zenith.yaml"
    _write_policy(pol, require_signed=True)
    keys_dir = tmp_path / ".zenith" / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv_p, _pub_p = generate_ed25519_keypair(keys_dir / "private.pem", keys_dir / "public.pem")
    sign_policy(pol, private_key_pem=priv_p.read_bytes())
    (tmp_path / "privacy.yaml").write_text('default_action: "tokenise"\nentities: {}\n', encoding="utf-8")
    monkeypatch.setenv("ZENITH_PUBLIC_KEY", str(keys_dir / "public.pem"))

    res = runner.invoke(app, ["doctor", "--policy", str(pol), "--json"])
    assert res.exit_code == 0, res.output
    checks = {c["name"]: c for c in json.loads(res.output)}
    assert checks["policy_signature"]["status"] == "PASS"

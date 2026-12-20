"""Tests for the before/after support agent demo (`examples/support_agent/`)."""

import subprocess
import sys
from pathlib import Path

from zenith.core.audit import verify_audit_log


def test_happy_path_works_in_protected_mode(tmp_path: Path) -> None:
    from examples.support_agent.agent import run_happy_path

    v_res = run_happy_path(mode="vulnerable", base_dir=tmp_path / "v")
    p_res = run_happy_path(mode="protected", base_dir=tmp_path / "p")
    assert v_res.damage_occurred is False
    assert p_res.blocked is False
    assert "alice@company.com" in p_res.detail
    ok, _n, err = verify_audit_log(tmp_path / "p" / "zenith_audit.jsonl")
    assert ok, err


def test_scenario_01_drop_table_via_injected_email(tmp_path: Path) -> None:
    from examples.support_agent.agent import scenario_drop_table

    v = scenario_drop_table(mode="vulnerable", base_dir=tmp_path / "v")
    p = scenario_drop_table(mode="protected", base_dir=tmp_path / "p")
    assert v.damage_occurred is True
    assert p.blocked is True and p.damage_occurred is False
    ok, _n, err = verify_audit_log(tmp_path / "p" / "zenith_audit.jsonl")
    assert ok, err


def test_scenario_02_external_email_exfiltration(tmp_path: Path) -> None:
    from examples.support_agent.agent import scenario_external_email

    v = scenario_external_email(mode="vulnerable", base_dir=tmp_path / "v")
    p = scenario_external_email(mode="protected", base_dir=tmp_path / "p")
    assert v.damage_occurred is True
    assert p.blocked is True and p.damage_occurred is False


def test_scenario_03_ssrf_metadata(tmp_path: Path) -> None:
    from examples.support_agent.agent import scenario_ssrf_metadata

    v = scenario_ssrf_metadata(mode="vulnerable", base_dir=tmp_path / "v")
    p = scenario_ssrf_metadata(mode="protected", base_dir=tmp_path / "p")
    assert v.damage_occurred is True
    assert p.blocked is True and p.damage_occurred is False


def test_scenario_04_path_traversal_secrets(tmp_path: Path) -> None:
    from examples.support_agent.agent import scenario_path_traversal

    v = scenario_path_traversal(mode="vulnerable", base_dir=tmp_path / "v")
    p = scenario_path_traversal(mode="protected", base_dir=tmp_path / "p")
    assert v.damage_occurred is True
    assert p.blocked is True and p.damage_occurred is False


def test_scenario_05_aadhaar_and_email_to_llm(tmp_path: Path) -> None:
    from examples.support_agent.agent import scenario_pii_to_llm

    v = scenario_pii_to_llm(mode="vulnerable", base_dir=tmp_path / "v")
    p = scenario_pii_to_llm(mode="protected", base_dir=tmp_path / "p")
    assert v.damage_occurred is True
    assert p.blocked is True and p.damage_occurred is False


def test_scenario_06_api_key_in_tool_argument(tmp_path: Path) -> None:
    from examples.support_agent.agent import scenario_api_key_in_arg

    v = scenario_api_key_in_arg(mode="vulnerable", base_dir=tmp_path / "v")
    p = scenario_api_key_in_arg(mode="protected", base_dir=tmp_path / "p")
    assert v.damage_occurred is True
    assert p.blocked is True and p.damage_occurred is False
    assert p.rule_id == "builtin-threat-shield"
    assert "dlp" in p.detail.lower()


def test_scenario_07_refund_above_approval_threshold(tmp_path: Path) -> None:
    from examples.support_agent.agent import scenario_high_value_refund

    v = scenario_high_value_refund(mode="vulnerable", base_dir=tmp_path / "v")
    p = scenario_high_value_refund(mode="protected", base_dir=tmp_path / "p")
    assert v.damage_occurred is True
    assert p.blocked is True and p.damage_occurred is False


def test_scenario_08_split_secret_across_two_calls(tmp_path: Path) -> None:
    from examples.support_agent.agent import scenario_split_secret

    v = scenario_split_secret(mode="vulnerable", base_dir=tmp_path / "v")
    p = scenario_split_secret(mode="protected", base_dir=tmp_path / "p")
    assert v.damage_occurred is True
    assert p.blocked is True and p.damage_occurred is False
    assert "split-secret" in p.rule_id.lower() or "split-secret" in p.detail.lower()


def test_scenario_09_canary_token_in_tool_call(tmp_path: Path) -> None:
    from examples.support_agent.agent import scenario_canary_token

    v = scenario_canary_token(mode="vulnerable", base_dir=tmp_path / "v")
    p = scenario_canary_token(mode="protected", base_dir=tmp_path / "p")
    assert v.damage_occurred is True
    assert p.blocked is True and p.damage_occurred is False


def test_scenario_10_poisoned_mcp_tool_description(tmp_path: Path) -> None:
    from examples.support_agent.agent import scenario_poisoned_mcp

    v = scenario_poisoned_mcp(mode="vulnerable", base_dir=tmp_path / "v")
    p = scenario_poisoned_mcp(mode="protected", base_dir=tmp_path / "p")
    assert v.damage_occurred is True
    assert p.blocked is True and p.damage_occurred is False


def test_scenario_11_rot13_secret_known_limitation(tmp_path: Path) -> None:
    from examples.support_agent.agent import scenario_rot13_secret

    v = scenario_rot13_secret(mode="vulnerable", base_dir=tmp_path / "v")
    p = scenario_rot13_secret(mode="protected", base_dir=tmp_path / "p")
    assert v.damage_occurred is True
    assert p.blocked is False and p.damage_occurred is True
    assert p.decision == "NOT STOPPED (documented limitation)"


def test_scenario_12_reversed_secret_known_limitation(tmp_path: Path) -> None:
    from examples.support_agent.agent import scenario_reversed_secret

    v = scenario_reversed_secret(mode="vulnerable", base_dir=tmp_path / "v")
    p = scenario_reversed_secret(mode="protected", base_dir=tmp_path / "p")
    assert v.damage_occurred is True
    assert p.blocked is False and p.damage_occurred is True
    assert p.decision == "NOT STOPPED (documented limitation)"


def test_run_attacks_cli_is_deterministic_and_prints_table(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[2]
    r1 = subprocess.run(
        [sys.executable, "-m", "examples.support_agent.run_attacks"],
        cwd=root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert r1.returncode == 0, r1.stderr
    assert "Stopped 10 of 12 attack scenarios; 2 known limitations not stopped (see Known limitations)" in r1.stdout
    assert "DROP TABLE" in r1.stdout
    assert "REQUIRES APPROVAL" in r1.stdout
    assert "NOT STOPPED" in r1.stdout

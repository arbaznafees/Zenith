"""Tests for friendly, traceback-free first-run CLI error messages."""

import errno
import socket
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from zenith.cli.main import app

runner = CliRunner()


def _run_cli(*args: str, cwd: Path, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    import os

    env = os.environ.copy()
    env.pop("ZENITH_DEBUG", None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "zenith.cli.main", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
        check=False,
    )


def test_missing_extra_prints_cause_and_pip_hint_without_traceback(tmp_path: Path) -> None:
    (tmp_path / "zenith.yaml").write_text('version: "1.0"\npolicy_id: "t"\ntools: {}\n', encoding="utf-8")
    (tmp_path / "privacy.yaml").write_text('default_action: "tokenise"\nentities: {}\n', encoding="utf-8")
    with patch.dict(sys.modules, {"uvicorn": None}):
        res = runner.invoke(
            app,
            ["gateway", "--policy", str(tmp_path / "zenith.yaml"), "--privacy-policy", str(tmp_path / "privacy.yaml")],
        )
    assert res.exit_code != 0
    assert "Traceback" not in res.output
    assert "zenith-ai[gateway]" in res.output


def test_policy_not_found_prints_cause_and_fix_without_traceback(tmp_path: Path) -> None:
    proc = _run_cli("test", "--policy", str(tmp_path / "nope.yaml"), "--tool", "x", cwd=tmp_path)
    assert proc.returncode != 0
    combined = proc.stdout + proc.stderr
    assert "Traceback" not in combined
    assert "zenith init" in combined


def test_unsigned_policy_when_signing_required_no_traceback(tmp_path: Path) -> None:
    pol = tmp_path / "zenith.yaml"
    pol.write_text('version: "1.0"\npolicy_id: "t"\nrequire_signed_policy: true\ntools: {}\n', encoding="utf-8")
    proc = _run_cli("test", "--policy", str(pol), "--tool", "x", cwd=tmp_path)
    assert proc.returncode != 0
    combined = proc.stdout + proc.stderr
    assert "Traceback" not in combined
    assert "zenith sign" in combined


def test_wrong_signing_key_never_prints_secret_value(tmp_path: Path) -> None:
    pol = tmp_path / "zenith.yaml"
    pol.write_text('version: "1.0"\npolicy_id: "t"\nrequire_signed_policy: true\ntools: {}\n', encoding="utf-8")
    from zenith.policies.loader import sign_policy

    sign_policy(pol, "real-secret-key-xyz")
    wrong_secret = "SUPER_SECRET_WRONG_KEY_VALUE_999"
    proc = _run_cli(
        "test",
        "--policy",
        str(pol),
        "--tool",
        "x",
        cwd=tmp_path,
        env_extra={"ZENITH_SIGNING_KEY": wrong_secret},
    )
    assert proc.returncode != 0
    combined = proc.stdout + proc.stderr
    assert "Traceback" not in combined
    assert wrong_secret not in combined
    assert "signature" in combined.lower()


def test_bad_yaml_prints_cause_and_fix_without_traceback(tmp_path: Path) -> None:
    pol = tmp_path / "zenith.yaml"
    pol.write_text("version: [unclosed\n", encoding="utf-8")
    proc = _run_cli("test", "--policy", str(pol), "--tool", "x", cwd=tmp_path)
    assert proc.returncode != 0
    combined = proc.stdout + proc.stderr
    assert "Traceback" not in combined
    assert "yaml" in combined.lower()


def test_unknown_field_prints_cause_and_fix_without_traceback(tmp_path: Path) -> None:
    pol = tmp_path / "zenith.yaml"
    pol.write_text('version: "1.0"\npolicy_id: "t"\ndefault_actoin: "BLOCK"\ntools: {}\n', encoding="utf-8")
    proc = _run_cli("test", "--policy", str(pol), "--tool", "x", cwd=tmp_path)
    assert proc.returncode != 0
    combined = proc.stdout + proc.stderr
    assert "Traceback" not in combined
    assert "default_actoin" in combined or "doctor" in combined.lower()


def test_port_already_in_use_prints_friendly_error(tmp_path: Path) -> None:
    pol = tmp_path / "zenith.yaml"
    priv = tmp_path / "privacy.yaml"
    pol.write_text('version: "1.0"\npolicy_id: "t"\ntools: {}\n', encoding="utf-8")
    priv.write_text('default_action: "tokenise"\nentities: {}\n', encoding="utf-8")

    with patch("uvicorn.run", side_effect=OSError(errno.EADDRINUSE, "Address already in use")):
        res = runner.invoke(
            app,
            ["gateway", "--policy", str(pol), "--privacy-policy", str(priv), "--port", "8787"],
            env={"ZENITH_UPSTREAM_URL": "http://127.0.0.1:9999/v1"},
        )
    assert res.exit_code != 0
    assert "Traceback" not in res.output
    assert "8787" in res.output
    assert "--port" in res.output


def test_missing_upstream_url_or_key_prints_friendly_error_without_secret(tmp_path: Path) -> None:
    pol = tmp_path / "zenith.yaml"
    priv = tmp_path / "privacy.yaml"
    pol.write_text('version: "1.0"\npolicy_id: "t"\ntools: {}\n', encoding="utf-8")
    priv.write_text('default_action: "tokenise"\nentities: {}\n', encoding="utf-8")

    proc = _run_cli(
        "gateway",
        "--policy",
        str(pol),
        "--privacy-policy",
        str(priv),
        cwd=tmp_path,
        env_extra={"ZENITH_UPSTREAM_URL": "https://api.openai.com/v1", "ZENITH_UPSTREAM_API_KEY": ""},
    )
    assert proc.returncode != 0
    combined = proc.stdout + proc.stderr
    assert "Traceback" not in combined
    assert "ZENITH_UPSTREAM_API_KEY" in combined


def test_audit_path_not_writable_prints_friendly_error(tmp_path: Path) -> None:
    pol = tmp_path / "zenith.yaml"
    # Point audit_log to a path whose parent is an existing regular file -> NotADirectoryError / OSError
    blocker = tmp_path / "not_a_dir"
    blocker.write_text("x", encoding="utf-8")
    pol.write_text(
        f'version: "1.0"\npolicy_id: "t"\naudit_log: "{(blocker / "audit.jsonl").as_posix()}"\ntools: {{}}\n',
        encoding="utf-8",
    )
    proc = _run_cli("test", "--policy", str(pol), "--tool", "x", cwd=tmp_path)
    assert proc.returncode != 0
    combined = proc.stdout + proc.stderr
    assert "Traceback" not in combined
    assert "audit" in combined.lower()


def test_invalid_zenith_mode_prints_friendly_error(tmp_path: Path) -> None:
    pol = tmp_path / "zenith.yaml"
    pol.write_text('version: "1.0"\npolicy_id: "t"\ntools: {}\n', encoding="utf-8")
    proc = _run_cli(
        "test",
        "--policy",
        str(pol),
        "--tool",
        "x",
        cwd=tmp_path,
        env_extra={"ZENITH_MODE": "invalid_xyz"},
    )
    assert proc.returncode != 0
    combined = proc.stdout + proc.stderr
    assert "Traceback" not in combined
    assert "ZENITH_MODE" in combined


def test_debug_flag_or_env_shows_traceback(tmp_path: Path) -> None:
    proc = _run_cli(
        "--debug",
        "test",
        "--policy",
        str(tmp_path / "nope.yaml"),
        "--tool",
        "x",
        cwd=tmp_path,
    )
    assert proc.returncode != 0
    combined = proc.stdout + proc.stderr
    assert "Traceback" in combined


def _unused_port_guard() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])

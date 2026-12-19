"""Verify CLI commands work via both `python -m zenith.cli.main` and the `zenith` console script."""

import shutil
import subprocess
import sys
from pathlib import Path
from typing import List

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _commands(tmp_path: Path) -> List[List[str]]:
    audit = tmp_path / "audit.jsonl"
    audit.write_text("", encoding="utf-8")
    return [
        ["demo"],
        ["demo-privacy"],
        ["benchmark"],
        ["bench-latency", "--iterations", "50"],
        ["bench-fp"],
        ["report", "--input", str(audit), "--out", str(tmp_path / "report.html")],
        ["init", "--path", str(tmp_path / "init_zenith.yaml")],
        [
            "explain",
            "--policy",
            str(ROOT / "zenith.yaml"),
            "--tool",
            "send_email",
            "--args",
            '{"to": "a@company.com"}',
        ],
        [
            "test",
            "--policy",
            str(ROOT / "zenith.yaml"),
            "--tool",
            "execute_sql_query",
            "--args",
            '{"query": "SELECT 1"}',
        ],
        ["protect", "--policy", str(ROOT / "privacy.yaml"), "--text", "hello a@example.com"],
    ]


def test_cli_module_entrypoints(tmp_path: Path) -> None:
    for cmd_args in _commands(tmp_path):
        proc = subprocess.run(
            [sys.executable, "-m", "zenith.cli.main", *cmd_args],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        combined = (proc.stdout or "") + (proc.stderr or "")
        assert proc.returncode == 0, f"{cmd_args} failed: {combined}"
        assert "No such command" not in combined
        assert "Error" not in combined, f"Unexpected 'Error' in output for {cmd_args}: {combined}"


def test_cli_console_script_entrypoints(tmp_path: Path) -> None:
    zenith_exe = shutil.which("zenith")
    if zenith_exe is None:
        pytest.skip("zenith console script not installed in PATH")

    for cmd_args in _commands(tmp_path):
        proc = subprocess.run(
            [zenith_exe, *cmd_args],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        combined = (proc.stdout or "") + (proc.stderr or "")
        assert proc.returncode == 0, f"{cmd_args} failed: {combined}"
        assert "No such command" not in combined
        assert "Error" not in combined, f"Unexpected 'Error' in output for {cmd_args}: {combined}"


def test_cli_cp1252_windows_console_encoding(tmp_path: Path) -> None:
    """Rich Unicode output (⚡ ✔ µ) must not crash when PYTHONUTF8=0 and PYTHONIOENCODING=cp1252."""
    import os

    env = os.environ.copy()
    env["PYTHONUTF8"] = "0"
    env["PYTHONIOENCODING"] = "cp1252"

    audit = tmp_path / "audit.jsonl"
    audit.write_text("", encoding="utf-8")
    cmds = [
        [sys.executable, "-m", "zenith.cli.main", "demo"],
        [sys.executable, "-m", "zenith.cli.main", "benchmark"],
        [sys.executable, "-m", "zenith.cli.main", "report", "--input", str(audit), "--out", str(tmp_path / "r.html")],
    ]
    for cmd in cmds:
        proc = subprocess.run(
            cmd,
            cwd=str(tmp_path),
            env=env,
            capture_output=True,
            timeout=60,
        )
        assert proc.returncode == 0, f"{cmd} crashed under cp1252: {proc.stderr.decode('utf-8', errors='replace')}"

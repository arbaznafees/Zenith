"""Tests for v0.7.0 housekeeping: --version flag and plain CLI help text."""

from typer.testing import CliRunner

import zenith
from zenith.cli.main import app

runner = CliRunner()


def test_cli_version_flag() -> None:
    res = runner.invoke(app, ["--version"])
    assert res.exit_code == 0, res.output
    assert f"zenith-ai {zenith.__version__}" in res.output

"""Tests for `zenith doctor` and complete `zenith init` (zenith.yaml, privacy.yaml, .env.example)."""

import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from zenith.cli.main import app

runner = CliRunner()


def test_doctor_passes_after_init(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ZENITH_UPSTREAM_URL", "https://api.openai.com/v1")
    assert runner.invoke(app, ["init", "--template", "minimal", "--dir", str(tmp_path)]).exit_code == 0

    res = runner.invoke(app, ["doctor", "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert isinstance(data, list)
    assert all(item["status"] in ("PASS", "WARN") for item in data)
    assert not any(item["status"] == "FAIL" for item in data)


def test_doctor_fails_when_policy_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    res = runner.invoke(app, ["doctor", "--policy", str(tmp_path / "missing.yaml")])
    assert res.exit_code == 1
    assert "FAIL" in res.output
    assert "zenith init" in res.output


def test_doctor_warns_on_misspelled_policy_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    pol = tmp_path / "zenith.yaml"
    pol.write_text('version: "1.0"\npolicy_id: "t"\ndefault_actoin: "BLOCK"\ntools: {}\n', encoding="utf-8")
    priv = tmp_path / "privacy.yaml"
    priv.write_text('default_action: "tokenise"\nentities:\n  EMAIL: "tokenise"\n', encoding="utf-8")

    res = runner.invoke(app, ["doctor", "--policy", str(pol), "--privacy-policy", str(priv), "--json"])
    assert res.exit_code == 1
    data = json.loads(res.output)
    warns = [c for c in data if c["status"] == "WARN" and "default_actoin" in c["message"]]
    assert warns, data
    assert "default_action" in warns[0]["message"] or "default_action" in (warns[0].get("fix") or "")


def test_doctor_fails_on_invalid_zenith_mode_and_warns_on_monitor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    runner.invoke(app, ["init", "--template", "minimal", "--dir", str(tmp_path)])

    monkeypatch.setenv("ZENITH_MODE", "monitor")
    r_mon = runner.invoke(app, ["doctor", "--json"])
    assert r_mon.exit_code == 0
    mon_checks = {c["name"]: c for c in json.loads(r_mon.output)}
    assert mon_checks["zenith_mode"]["status"] == "WARN"

    monkeypatch.setenv("ZENITH_MODE", "bogus_mode")
    r_bad = runner.invoke(app, ["doctor", "--json"])
    assert r_bad.exit_code == 1
    bad_checks = {c["name"]: c for c in json.loads(r_bad.output)}
    assert bad_checks["zenith_mode"]["status"] == "FAIL"


def test_doctor_fails_on_tampered_signature(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    runner.invoke(app, ["init", "--template", "minimal", "--dir", str(tmp_path)])
    (tmp_path / "zenith.yaml").write_text('version: "1.0"\npolicy_id: "tampered"\ntools: {}\n', encoding="utf-8")

    res = runner.invoke(app, ["doctor", "--json"])
    assert res.exit_code == 1
    checks = {c["name"]: c for c in json.loads(res.output)}
    assert checks["policy_signature"]["status"] == "FAIL"


def test_doctor_fails_on_corrupt_canaries_and_bad_queue_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    pol = tmp_path / "zenith.yaml"
    pol.write_text(
        'version: "1.0"\npolicy_id: "q"\ndefault_action: "BLOCK"\napproval:\n  mode: "queue"\ntools: {}\n',
        encoding="utf-8",
    )
    can_dir = tmp_path / ".zenith"
    can_dir.mkdir(parents=True, exist_ok=True)
    (can_dir / "canaries.json").write_text("{not-json", encoding="utf-8")

    res = runner.invoke(app, ["doctor", "--policy", str(pol), "--json"])
    assert res.exit_code == 1
    checks = {c["name"]: c for c in json.loads(res.output)}
    assert checks["canaries_file"]["status"] == "FAIL"
    assert checks["approval_config"]["status"] == "FAIL"


def test_doctor_warns_on_http_non_localhost_upstream_and_no_network_without_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    runner.invoke(app, ["init", "--template", "minimal", "--dir", str(tmp_path)])
    monkeypatch.setenv("ZENITH_UPSTREAM_URL", "http://api.example.com/v1")

    with patch("urllib.request.urlopen") as mock_open:
        res = runner.invoke(app, ["doctor", "--json"])
        mock_open.assert_not_called()

    assert res.exit_code == 0
    checks = {c["name"]: c for c in json.loads(res.output)}
    assert checks["gateway_upstream"]["status"] == "WARN"
    assert "upstream_connectivity" not in checks


def test_doctor_check_upstream_flag_makes_network_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    runner.invoke(app, ["init", "--template", "minimal", "--dir", str(tmp_path)])
    monkeypatch.setenv("ZENITH_UPSTREAM_URL", "https://127.0.0.1:59999/v1")

    res = runner.invoke(app, ["doctor", "--check-upstream", "--json"])
    assert res.exit_code == 1
    checks = {c["name"]: c for c in json.loads(res.output)}
    assert checks["upstream_connectivity"]["status"] == "FAIL"


def test_doctor_reports_missing_optional_extra(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    runner.invoke(app, ["init", "--template", "minimal", "--dir", str(tmp_path)])

    orig_import = __import__

    def fake_import(name, *args, **kwargs):
        if name == "fastapi":
            raise ImportError("No module named 'fastapi'")
        return orig_import(name, *args, **kwargs)

    with patch("builtins.__import__", side_effect=fake_import):
        res = runner.invoke(app, ["doctor", "--json"])
    checks = {c["name"]: c for c in json.loads(res.output)}
    assert checks["optional_extras"]["status"] in ("WARN", "FAIL")
    assert "zenith-ai[gateway]" in (checks["optional_extras"].get("fix") or "")


def test_init_creates_privacy_yaml_env_example_gitignore_and_next_commands(tmp_path: Path) -> None:
    target = tmp_path / "app"
    res = runner.invoke(app, ["init", "--template", "support", "--dir", str(target)])
    assert res.exit_code == 0, res.output
    assert (target / "zenith.yaml").exists()
    assert (target / "privacy.yaml").exists()
    env_ex = target / ".env.example"
    assert env_ex.exists()
    env_text = env_ex.read_text(encoding="utf-8")
    for var in ("ZENITH_UPSTREAM_URL", "ZENITH_UPSTREAM_API_KEY", "ZENITH_MODE", "ZENITH_SIGNING_KEY"):
        assert var in env_text
    gi_lines = [ln.strip() for ln in (target / ".gitignore").read_text(encoding="utf-8").splitlines()]
    assert ".env" in gi_lines
    assert ".zenith/keys/" in gi_lines
    assert "zenith doctor" in res.output
    assert "zenith demo" in res.output
    assert "zenith gateway" in res.output
    assert sys.version_info >= (3, 10)


@pytest.mark.parametrize(
    "missing_mod,expected_extra",
    [
        ("cryptography", "crypto"),
        ("fastapi", "gateway"),
        ("uvicorn", "gateway"),
        ("httpx", "gateway"),
    ],
)
def test_doctor_optional_extras_maps_each_package_to_pyproject_extra(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing_mod: str, expected_extra: str
) -> None:
    try:
        import tomllib
    except ModuleNotFoundError:  # Python 3.10
        import tomli as tomllib  # type: ignore[no-redef]

    pyproject_path = Path(__file__).resolve().parents[2] / "pyproject.toml"
    pyproject = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    opt_deps = pyproject["project"]["optional-dependencies"]
    assert expected_extra in opt_deps, f"{expected_extra} missing from pyproject.toml optional-dependencies"

    monkeypatch.chdir(tmp_path)
    runner.invoke(app, ["init", "--template", "minimal", "--dir", str(tmp_path)])

    orig_import = __import__

    def fake_import(name, *args, **kwargs):
        if name == missing_mod:
            raise ImportError(f"No module named {name!r}")
        return orig_import(name, *args, **kwargs)

    with patch("builtins.__import__", side_effect=fake_import):
        res = runner.invoke(app, ["doctor", "--json"])

    checks = {c["name"]: c for c in json.loads(res.output)}
    opt = checks["optional_extras"]
    assert opt["status"] == "WARN"
    assert "gateway or signed policies" in opt["message"].lower()
    assert f'pip install "zenith-ai[{expected_extra}]"' in (opt.get("fix") or "")


def test_doctor_optional_extras_groups_packages_by_extra(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    runner.invoke(app, ["init", "--template", "minimal", "--dir", str(tmp_path)])

    orig_import = __import__

    def fake_import(name, *args, **kwargs):
        if name in ("fastapi", "uvicorn", "httpx"):
            raise ImportError(f"No module named {name!r}")
        return orig_import(name, *args, **kwargs)

    with patch("builtins.__import__", side_effect=fake_import):
        res = runner.invoke(app, ["doctor", "--json"])

    checks = {c["name"]: c for c in json.loads(res.output)}
    fix = checks["optional_extras"].get("fix") or ""
    assert fix.count('pip install "zenith-ai[gateway]"') == 1
    for pkg in ("fastapi", "uvicorn", "httpx"):
        assert pkg in fix

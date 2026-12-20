"""Tests for canary token generation, detection (raw/encoded), redaction, monitor mode, and fail-safe loading."""

import base64
import json
import logging
import urllib.parse
from pathlib import Path
from typing import Any, Dict

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from zenith.cli.main import app
from zenith.core.engine import PolicyEngine
from zenith.core.types import Decision
from zenith.gateway import create_app
from zenith.policies.loader import PolicyLoader
from zenith.privacy import InMemoryVault, PrivacyPolicy, Protector

ROOT = Path(__file__).resolve().parents[2]
runner = CliRunner()


def _make_engine(tmp_path: Path, mode: str | None = None) -> PolicyEngine:
    pol = PolicyLoader.load_from_dict(
        {
            "policy_id": "canary-test",
            "default_action": "ALLOW",
            "audit_log": str(tmp_path / "audit.jsonl"),
            "tools": {},
        }
    )
    return PolicyEngine(pol, mode=mode)


def test_canary_generate_cli_and_detection_raw_b64_url_and_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    canary_file = tmp_path / ".zenith" / "canaries.json"
    monkeypatch.setenv("ZENITH_CANARIES_FILE", str(canary_file))

    res = runner.invoke(app, ["canary", "generate", "--type", "generic", "--count", "2", "--file", str(canary_file)])
    assert res.exit_code == 0, res.output
    data = json.loads(canary_file.read_text(encoding="utf-8"))
    tokens = [c["value"] for c in data["canaries"]]
    assert len(tokens) == 2 and all(t.startswith("zn_canary_") for t in tokens)
    tok = tokens[0]

    eng = _make_engine(tmp_path)
    # 1. Raw canary blocked
    r1 = eng.evaluate("send_email", {"body": f"leak {tok}"})
    assert r1.decision == Decision.BLOCK and r1.rule_id == "canary-token-triggered"

    # 2. Base64-encoded canary blocked
    b64_tok = base64.b64encode(tok.encode("utf-8")).decode("ascii")
    r2 = eng.evaluate("send_email", {"body": b64_tok})
    assert r2.decision == Decision.BLOCK and r2.rule_id == "canary-token-triggered"

    # 3. URL-encoded canary blocked
    url_tok = urllib.parse.quote(tok, safe="")
    r3 = eng.evaluate("send_email", {"body": f"q={url_tok}"})
    assert r3.decision == Decision.BLOCK and r3.rule_id == "canary-token-triggered"

    eng.audit_logger.close()
    raw_audit = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert tok not in raw_audit
    assert "[REDACTED:CANARY]" in raw_audit
    recs = [json.loads(ln) for ln in raw_audit.splitlines() if ln.strip()]
    assert all(r.get("canary") is True for r in recs)


def test_canary_monitor_mode_and_gateway_always_enforce(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    canary_file = tmp_path / ".zenith" / "canaries.json"
    monkeypatch.setenv("ZENITH_CANARIES_FILE", str(canary_file))
    runner.invoke(app, ["canary", "generate", "--type", "aws", "--count", "1", "--file", str(canary_file)])
    tok = json.loads(canary_file.read_text(encoding="utf-8"))["canaries"][0]["value"]
    assert tok.startswith("AKIA")

    eng = _make_engine(tmp_path, mode="monitor")
    r_mon1 = eng.evaluate("note", {"text": tok})
    r_mon2 = eng.evaluate("note", {"text": tok})
    assert r_mon1.decision == Decision.ALLOW and r_mon1.would_have == Decision.BLOCK
    assert r_mon1.rule_id == "canary-token-triggered"
    assert r_mon2.decision == Decision.ALLOW
    err = capsys.readouterr().err
    assert err.count("CANARY") == 1  # loud stderr warning once per canary hit

    # Gateway always enforces even in monitor mode
    priv = PrivacyPolicy.from_dict({"default_action": "tokenise", "entities": {"API_SECRET": "block"}})
    prot = Protector(priv, vault=InMemoryVault(), tenant="t1")
    called = []
    client = TestClient(create_app(prot, eng, upstream=lambda req: called.append(req) or {"choices": []}))
    gw_resp = client.post(
        "/v1/chat/completions",
        json={"model": "m", "messages": [{"role": "user", "content": f"key {tok}"}]},
    )
    assert gw_resp.status_code == 403 and not called


def test_canary_corrupt_or_missing_file_fails_safe_and_zero_benign_fp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    bad_file = tmp_path / "corrupt_canaries.json"
    bad_file.write_text("{not valid json", encoding="utf-8")
    monkeypatch.setenv("ZENITH_CANARIES_FILE", str(bad_file))

    with caplog.at_level(logging.WARNING):
        eng = _make_engine(tmp_path)
    assert any("canar" in r.message.lower() for r in caplog.records)
    assert eng.evaluate("note", {"text": "normal text"}).decision == Decision.ALLOW

    # Benign corpus has 0 false positives with generated canaries active
    good_file = tmp_path / "good_canaries.json"
    monkeypatch.setenv("ZENITH_CANARIES_FILE", str(good_file))
    runner.invoke(app, ["canary", "generate", "--type", "github", "--count", "3", "--file", str(good_file)])
    pol = PolicyLoader.load_from_dict(
        {
            "policy_id": "fp-canary",
            "default_action": "ALLOW",
            "audit_log": "disabled",
            "tools": {
                "send_email": {"shields": {"injection": {"fields": ["command"]}}},
                "add_note": {"shields": {"injection": {"fields": ["command"]}}},
            },
        }
    )
    eng2 = PolicyEngine(pol)
    corpus = ROOT / "tests" / "corpus" / "benign.jsonl"
    for ln in corpus.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        item: Dict[str, Any] = json.loads(ln)
        assert eng2.evaluate(item["tool"], item["args"]).decision == Decision.ALLOW

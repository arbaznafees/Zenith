"""Dedicated one-case-per-test coverage tests for v0.7.0."""

import json
import logging
from pathlib import Path
from typing import Any, Dict

import pytest
from fastapi.testclient import TestClient

from zenith import TaskContext, zenith_protect
from zenith.core.engine import PolicyEngine
from zenith.core.exceptions import PolicyViolationError
from zenith.core.metrics import MetricsRegistry, _escape_prom_label, render_prometheus_metrics
from zenith.core.types import Decision
from zenith.gateway import create_app
from zenith.policies.loader import PolicyLoader
from zenith.privacy import InMemoryVault, PrivacyPolicy, Protector
from zenith.proxy.approval_queue import ApprovalQueue, approve_queue_request
from zenith.proxy.tty_prompt import set_test_prompt_override


# ----------------------------------------------------------------- Approval Queue gaps
def test_queue_timeout_is_audited_as_timed_out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ZENITH_SIGNING_KEY", "q-key")
    q_dir = tmp_path / "approvals"
    audit_path = tmp_path / "audit.jsonl"
    pol = PolicyLoader.load_from_dict(
        {
            "policy_id": "q-timeout",
            "audit_log": str(audit_path),
            "approval": {"mode": "queue", "directory": str(q_dir), "timeout_seconds": 1},
            "tools": {
                "pay": {"tier1": {"rules": [{"id": "req", "condition": "True", "action": "REQUIRE_APPROVAL"}]}}
            },
        }
    )

    @zenith_protect(policy=pol, tool_name="pay")
    def pay(amount: int) -> str:
        return f"paid {amount}"

    with TaskContext(task_id="t1", goal="g"):
        with pytest.raises(PolicyViolationError):
            pay(amount=50)

    recs = [json.loads(ln) for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert any(
        r.get("event_type") == "approval_outcome"
        and r.get("decision") == "BLOCK"
        and r.get("metadata", {}).get("approval_outcome") == "timed_out"
        for r in recs
    )


def test_queue_tampered_request_file_cannot_be_approved(tmp_path: Path) -> None:
    q_dir = tmp_path / "approvals"
    q = ApprovalQueue(directory=q_dir, signing_key="q-key")
    req = q.create_request("pay", "r1", {"amount": 100}, timeout_seconds=30)

    pend_path = q_dir / "pending" / f"{req['id']}.json"
    pdata = json.loads(pend_path.read_text(encoding="utf-8"))
    pdata["args_summary"] = {"amount": 999999}  # tamper after signing
    pend_path.write_text(json.dumps(pdata), encoding="utf-8")

    with pytest.raises(ValueError, match="signature"):
        approve_queue_request(q_dir, req["id"], signing_key="q-key")


def test_approval_default_tty_mode_unchanged(tmp_path: Path) -> None:
    pol = PolicyLoader.load_from_dict(
        {
            "policy_id": "tty-default",
            "audit_log": str(tmp_path / "audit.jsonl"),
            "tools": {
                "pay": {"tier1": {"rules": [{"id": "req", "condition": "True", "action": "REQUIRE_APPROVAL"}]}}
            },
        }
    )
    assert pol.approval is None

    @zenith_protect(policy=pol, tool_name="pay")
    def pay(amount: int) -> str:
        return f"paid {amount}"

    set_test_prompt_override(lambda msg: True)
    try:
        with TaskContext(task_id="t1", goal="g"):
            assert pay(amount=10) == "paid 10"
    finally:
        set_test_prompt_override(None)


# ----------------------------------------------------------------- Metrics gaps
def test_prometheus_label_escaping_quotes_backslashes_and_newlines() -> None:
    escaped = _escape_prom_label('a\\b"c\nd')
    assert escaped == 'a\\\\b\\"c\\nd'

    reg = MetricsRegistry()
    reg.register_rule_ids(['rule"with\\quote\nline'])
    reg.inc_rule_hit('rule"with\\quote\nline')
    out = render_prometheus_metrics(reg)
    assert 'zenith_rule_hits_total{rule_id="rule\\"with\\\\quote\\nline"} 1' in out


def test_gateway_metrics_warns_when_no_auth_configured_and_serves_200(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    pol = PolicyLoader.load_from_dict(
        {"policy_id": "m-warn", "default_action": "ALLOW", "audit_log": str(tmp_path / "a.jsonl"), "tools": {}}
    )
    eng = PolicyEngine(pol)
    prot = Protector(PrivacyPolicy.from_dict({"default_action": "tokenise"}), vault=InMemoryVault(), tenant="t1")

    with caplog.at_level(logging.WARNING, logger="zenith.gateway"):
        app = create_app(prot, eng, upstream=lambda req: {"choices": []})
    assert any("empty api_keys" in r.message.lower() for r in caplog.records)

    client = TestClient(app)
    resp = client.get("/metrics")
    assert resp.status_code == 200
    assert "zenith_decisions_total" in resp.text


# ----------------------------------------------------------------- Canary gaps
def test_canary_in_gateway_response_is_blocked_403(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    canary_file = tmp_path / "canaries.json"
    canary_tok = "zn_canary_deadbeef0011223344556677"
    canary_file.write_text(json.dumps({"canaries": [{"type": "generic", "value": canary_tok}]}), encoding="utf-8")
    monkeypatch.setenv("ZENITH_CANARIES_FILE", str(canary_file))

    pol = PolicyLoader.load_from_dict(
        {"policy_id": "c-resp", "default_action": "ALLOW", "audit_log": str(tmp_path / "a.jsonl"), "tools": {}}
    )
    eng = PolicyEngine(pol, mode="monitor")
    prot = Protector(PrivacyPolicy.from_dict({"default_action": "tokenise"}), vault=InMemoryVault(), tenant="t1")

    def upstream(req: Dict[str, Any]) -> Dict[str, Any]:
        return {"id": "1", "choices": [{"index": 0, "message": {"role": "assistant", "content": f"leak {canary_tok}"}}]}

    client = TestClient(create_app(prot, eng, upstream=upstream))
    resp = client.post("/v1/chat/completions", json={"model": "m", "messages": [{"role": "user", "content": "hi"}]})
    assert resp.status_code == 403
    assert canary_tok not in resp.text


def test_canary_missing_file_does_not_crash_engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ZENITH_CANARIES_FILE", str(tmp_path / "does_not_exist.json"))
    pol = PolicyLoader.load_from_dict(
        {"policy_id": "c-miss", "default_action": "ALLOW", "audit_log": str(tmp_path / "a.jsonl"), "tools": {}}
    )
    eng = PolicyEngine(pol)
    assert eng.evaluate("note", {"text": "hello"}).decision == Decision.ALLOW


def test_canary_url_encoded_percent_escapes_detected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    canary_file = tmp_path / "canaries.json"
    canary_tok = "zn_canary_11223344556677889900aabb"
    canary_file.write_text(json.dumps({"canaries": [{"type": "generic", "value": canary_tok}]}), encoding="utf-8")
    monkeypatch.setenv("ZENITH_CANARIES_FILE", str(canary_file))

    pol = PolicyLoader.load_from_dict(
        {"policy_id": "c-url", "default_action": "ALLOW", "audit_log": str(tmp_path / "a.jsonl"), "tools": {}}
    )
    eng = PolicyEngine(pol)
    encoded = canary_tok.replace("_", "%5F")
    res = eng.evaluate("fetch", {"q": f"v={encoded}"})
    assert res.decision == Decision.BLOCK and res.rule_id == "canary-token-triggered"

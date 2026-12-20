"""Tests for local file-based approval queue, HMAC decision verification, and HTTPS webhooks."""

import hashlib
import hmac
import json
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

import pytest
from typer.testing import CliRunner

from zenith.cli.main import app
from zenith.core.exceptions import PolicyLoadError
from zenith.policies.loader import PolicyLoader
from zenith.proxy.approval_queue import (
    ApprovalQueue,
    approve_queue_request,
    send_webhook_notification,
)

runner = CliRunner()
AWS = "AKIAIOSFODNN7EXAMPLE"


def test_webhook_non_https_rejected_at_policy_load(tmp_path: Path) -> None:
    with pytest.raises(PolicyLoadError):
        PolicyLoader.load_from_dict(
            {
                "policy_id": "q-test",
                "approval": {
                    "mode": "queue",
                    "directory": str(tmp_path / "approvals"),
                    "notify_webhook": "http://hooks.example.com/123",
                },
            }
        )


def test_queue_requires_signing_key(tmp_path: Path) -> None:
    q = ApprovalQueue(directory=tmp_path / "approvals", signing_key=None)
    with pytest.raises(ValueError, match="key"):
        q.create_request("payout", "rule-1", {"amount": 500}, timeout_seconds=10)


def test_queue_approve_and_deny_flows_via_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ZENITH_SIGNING_KEY", "queue-secret-key")
    q_dir = tmp_path / "approvals"
    q = ApprovalQueue(directory=q_dir, signing_key="queue-secret-key")

    # 1. Approve flow
    req1 = q.create_request(
        "payout_vendor", "high-payout", {"amount": 500, "api_key": "sk-secret-123"}, timeout_seconds=5
    )
    assert len(req1["id"]) == 32
    assert "sk-secret-123" not in json.dumps(req1)

    res_list = runner.invoke(app, ["approvals", "list", "--dir", str(q_dir)])
    assert res_list.exit_code == 0 and req1["id"] in res_list.output

    res_show = runner.invoke(app, ["approvals", "show", req1["id"], "--dir", str(q_dir)])
    assert res_show.exit_code == 0 and "payout_vendor" in res_show.output

    def _approve_soon() -> None:
        time.sleep(0.1)
        res = runner.invoke(app, ["approvals", "approve", req1["id"], "--dir", str(q_dir), "--reason", "ok"])
        assert res.exit_code == 0, res.output

    t = threading.Thread(target=_approve_soon)
    t.start()
    approved, outcome, _ = q.wait_for_decision(req1, timeout_seconds=3, poll_interval=0.05)
    t.join(5)
    assert approved is True and outcome == "approved"

    # 2. Deny flow
    req2 = q.create_request("payout_vendor", "high-payout", {"amount": 900}, timeout_seconds=5)
    res_deny = runner.invoke(app, ["approvals", "deny", req2["id"], "--dir", str(q_dir), "--reason", "no"])
    assert res_deny.exit_code == 0
    approved2, outcome2, _ = q.wait_for_decision(req2, timeout_seconds=1, poll_interval=0.05)
    assert approved2 is False and outcome2 == "rejected"


def test_queue_timeout_forged_mismatched_replay_and_expired(tmp_path: Path) -> None:
    q_dir = tmp_path / "approvals"
    q = ApprovalQueue(directory=q_dir, signing_key="queue-secret-key")

    # 1. Timeout -> fail closed
    req_to = q.create_request("payout", "r1", {"amount": 10}, timeout_seconds=1)
    ok_to, out_to, _ = q.wait_for_decision(req_to, timeout_seconds=0.15, poll_interval=0.05)
    assert ok_to is False and out_to == "timed_out"

    # 2. Forged/unsigned decision ignored
    req_f = q.create_request("payout", "r1", {"amount": 10}, timeout_seconds=5)
    dec_path = q_dir / "decisions" / f"{req_f['id']}.json"
    dec_path.parent.mkdir(parents=True, exist_ok=True)
    dec_path.write_text(
        json.dumps(
            {
                "id": req_f["id"],
                "request_hash": req_f["request_hash"],
                "decision": "approved",
                "reason": "forged",
                "decided_at": time.time(),
                "signature": "0" * 64,
            }
        ),
        encoding="utf-8",
    )
    ok_f, out_f, _ = q.wait_for_decision(req_f, timeout_seconds=0.15, poll_interval=0.05)
    assert ok_f is False and out_f == "timed_out"

    # 3. Decision for a different request id (validly signed for req_other, copied to req_f2) is ignored
    req_other = q.create_request("payout", "r1", {"amount": 10}, timeout_seconds=5)
    req_f2 = q.create_request("payout", "r1", {"amount": 10}, timeout_seconds=5)
    approve_queue_request(q_dir, req_other["id"], signing_key="queue-secret-key")
    other_dec = (q_dir / "decisions" / f"{req_other['id']}.json").read_text(encoding="utf-8")
    (q_dir / "decisions" / f"{req_f2['id']}.json").write_text(other_dec, encoding="utf-8")
    ok_m, out_m, _ = q.wait_for_decision(req_f2, timeout_seconds=0.15, poll_interval=0.05)
    assert ok_m is False and out_m == "timed_out"

    # 4. Replay of an already-used decision is ignored
    ok_o, out_o, _ = q.wait_for_decision(req_other, timeout_seconds=1, poll_interval=0.05)
    assert ok_o is True and out_o == "approved"
    # Trying to consume req_other again fails closed
    ok_r, out_r, _ = q.wait_for_decision(req_other, timeout_seconds=0.1, poll_interval=0.05)
    assert ok_r is False and out_r == "timed_out"

    # 5. Expired request cannot be approved
    req_exp = q.create_request("payout", "r1", {"amount": 10}, timeout_seconds=1)
    # Backdate expires_at in pending file and re-sign to simulate expiry
    pend_file = q_dir / "pending" / f"{req_exp['id']}.json"
    pdata = json.loads(pend_file.read_text(encoding="utf-8"))
    pdata["expires_at"] = time.time() - 5.0
    core = {k: pdata[k] for k in ("id", "tool_name", "rule_id", "args_summary", "created_at", "expires_at")}
    pdata["request_hash"] = hashlib.sha256(json.dumps(core, sort_keys=True).encode("utf-8")).hexdigest()
    pdata["signature"] = hmac.new(
        b"queue-secret-key", pdata["request_hash"].encode("utf-8"), hashlib.sha256
    ).hexdigest()
    pend_file.write_text(json.dumps(pdata), encoding="utf-8")
    with pytest.raises(ValueError, match="expired"):
        approve_queue_request(q_dir, req_exp["id"], signing_key="queue-secret-key")


def test_webhook_redacts_secrets_and_failure_does_not_approve(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    q = ApprovalQueue(directory=tmp_path / "approvals", signing_key="k1")
    req = q.create_request("send_email", "r1", {"body": f"secret {AWS}", "api_key": "sk-12345"}, timeout_seconds=5)

    captured: List[Dict[str, Any]] = []

    def fake_urlopen(request_obj: Any, timeout: float = 5.0) -> Any:
        captured.append({"url": request_obj.full_url, "body": json.loads(request_obj.data.decode("utf-8"))})
        raise OSError("network unreachable")

    import urllib.request

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    # Failure must not raise or approve
    ok = send_webhook_notification("https://hooks.slack.com/services/T/B/X", req)
    assert ok is False
    assert len(captured) == 2  # 1 initial + 1 retry
    dumped = json.dumps(captured[0]["body"])
    assert AWS not in dumped and "sk-12345" not in dumped
    assert req["id"] in dumped and "send_email" in dumped

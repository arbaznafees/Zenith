"""Tests for Prometheus text metrics rendering, bounded labels, concurrency, and gateway /metrics."""

import re
import threading
from pathlib import Path
from typing import Any, Dict

from fastapi.testclient import TestClient

from zenith.core.engine import PolicyEngine
from zenith.core.metrics import MetricsRegistry, render_prometheus_metrics
from zenith.gateway import GatewayConfig, create_app
from zenith.policies.loader import PolicyLoader
from zenith.privacy import InMemoryVault, PrivacyPolicy, Protector

EMAIL = "aarav@example.com"
VALID_AADHAAR = "234567890124"

PROM_LINE_RE = re.compile(
    r'^(?:# (?:HELP|TYPE) [a-z_]+ .+|'
    r'[a-z_]+(?:\{[a-z_]+="(?:[^"\\]|\\.)*"(?:,[a-z_]+="(?:[^"\\]|\\.)*")*\})? \d+)$'
)


def _make_engine(tmp_path: Path, metrics: MetricsRegistry | None = None) -> PolicyEngine:
    pol = PolicyLoader.load_from_dict(
        {
            "policy_id": "metrics-test",
            "default_action": "BLOCK",
            "audit_log": str(tmp_path / "audit.jsonl"),
            "tools": {
                "read_doc": {"tier1": {"rules": [{"id": "allow-read", "condition": "True", "action": "ALLOW"}]}},
                "payout": {
                    "tier1": {"rules": [{"id": "need-approval", "condition": "True", "action": "REQUIRE_APPROVAL"}]}
                },
            },
        }
    )
    return PolicyEngine(pol, metrics=metrics)


def test_prometheus_text_format_and_bounded_labels(tmp_path: Path) -> None:
    reg = MetricsRegistry()
    eng = _make_engine(tmp_path, metrics=reg)
    eng.evaluate("read_doc", {"q": "hello"})
    eng.evaluate("unknown_tool_with_user_input", {"secret": "x"})
    eng.evaluate("payout", {"amount": 100})

    out = render_prometheus_metrics(reg)
    lines = [ln for ln in out.splitlines() if ln.strip()]
    assert lines
    for ln in lines:
        assert PROM_LINE_RE.match(ln), f"Invalid Prometheus line: {ln}"

    assert "zenith_decisions_total" in out
    assert "zenith_rule_hits_total" in out
    assert "unknown_tool_with_user_input" not in out


def test_metrics_thread_safety_under_concurrent_increments() -> None:
    reg = MetricsRegistry()

    def worker() -> None:
        for _ in range(200):
            reg.inc_decision("ALLOW", "enforce")
            reg.inc_gateway_request("200")

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)

    out = render_prometheus_metrics(reg)
    assert 'zenith_decisions_total{decision="ALLOW",mode="enforce"} 1600' in out
    assert 'zenith_gateway_requests_total{status="200"} 1600' in out


def test_gateway_metrics_auth_counters_and_no_pii(tmp_path: Path) -> None:
    reg = MetricsRegistry()
    eng = _make_engine(tmp_path, metrics=reg)
    priv_pol = PrivacyPolicy.from_dict(
        {"default_action": "tokenise", "entities": {"EMAIL": "tokenise", "AADHAAR": "block"}}
    )
    prot = Protector(priv_pol, vault=InMemoryVault(), tenant="t1")
    cfg = GatewayConfig(api_keys=["metrics-secret"])

    def upstream(req: Dict[str, Any]) -> Dict[str, Any]:
        return {"id": "1", "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}]}

    client = TestClient(create_app(prot, eng, upstream=upstream, config=cfg, metrics=reg))

    # Unauthenticated /metrics -> 401
    assert client.get("/metrics").status_code == 401

    headers = {"Authorization": "Bearer metrics-secret"}
    # Request with EMAIL (200) and AADHAAR (403)
    assert (
        client.post(
            "/v1/chat/completions",
            json={"model": "m", "messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
            headers=headers,
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/v1/chat/completions",
            json={"model": "m", "messages": [{"role": "user", "content": f"id {VALID_AADHAAR}"}]},
            headers=headers,
        ).status_code
        == 403
    )

    m_resp = client.get("/metrics", headers=headers)
    assert m_resp.status_code == 200
    body = m_resp.text
    assert EMAIL not in body
    assert VALID_AADHAAR not in body
    assert 'zenith_gateway_requests_total{status="403"} 1' in body
    assert 'zenith_privacy_entities_total{action="tokenise",entity_type="EMAIL"} 1' in body
    assert 'zenith_privacy_entities_total{action="block",entity_type="AADHAAR"} 1' in body

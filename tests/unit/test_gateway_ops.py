"""Tests for gateway /healthz, /readyz endpoints and `zenith bench-gateway`."""

from typing import Any, Dict

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from zenith.cli.main import app
from zenith.core.engine import PolicyEngine
from zenith.gateway.app import GatewayConfig, create_app
from zenith.policies.loader import PolicyLoader
from zenith.privacy import InMemoryVault, PrivacyPolicy, Protector

runner = CliRunner()


def _make_gateway_client(tmp_path, *, api_keys=(), with_protector=True, with_engine=True):
    prot = (
        Protector(
            PrivacyPolicy.from_dict({"default_action": "tokenise", "entities": {}}),
            vault=InMemoryVault(),
            tenant="t1",
        )
        if with_protector
        else None
    )
    pol = PolicyLoader.load_from_dict(
        {"policy_id": "health", "default_action": "ALLOW", "audit_log": str(tmp_path / "a.jsonl"), "tools": {}}
    )
    eng = PolicyEngine(pol) if with_engine else None
    cfg = GatewayConfig(api_keys=list(api_keys))

    def upstream(req: Dict[str, Any]) -> Dict[str, Any]:
        return {"choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]}

    return TestClient(create_app(prot, eng, upstream=upstream, config=cfg))  # type: ignore[arg-type]


def test_healthz_and_readyz_without_auth_and_no_version_leak(tmp_path) -> None:
    client = _make_gateway_client(tmp_path, api_keys=["secret-key"])
    hz = client.get("/healthz")
    assert hz.status_code == 200
    assert hz.json() == {"status": "ok"}
    assert "0.7" not in hz.text and "0.8" not in hz.text and "policy" not in hz.text

    rz = client.get("/readyz")
    assert rz.status_code == 200
    assert rz.json() == {"status": "ready"}
    assert "0.7" not in rz.text and "0.8" not in rz.text and "secret" not in rz.text


def test_readyz_returns_503_when_policy_or_vault_missing(tmp_path) -> None:
    client_no_prot = _make_gateway_client(tmp_path, with_protector=False, with_engine=True)
    assert client_no_prot.get("/healthz").status_code == 200
    rz = client_no_prot.get("/readyz")
    assert rz.status_code == 503
    assert rz.json() == {"status": "not_ready"}


def test_bench_gateway_cli_prints_concurrency_table() -> None:
    res = runner.invoke(app, ["bench-gateway", "--requests", "16"])
    assert res.exit_code == 0, res.output
    for level in ("1", "8", "32"):
        assert level in res.output
    assert "req/s" in res.output.lower() or "rps" in res.output.lower()
    assert "python" in res.output.lower()

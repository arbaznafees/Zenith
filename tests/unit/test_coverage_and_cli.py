"""Targeted tests for CLI commands, SQLite rate-limit persistence, gateway edge cases, and MCP gates."""

import json

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from zenith.cli.main import app
from zenith.core.audit import AuditLogger
from zenith.core.context import SignedTaskContext
from zenith.core.engine import PolicyEngine
from zenith.core.rate_limit import VelocityCircuitBreaker
from zenith.core.types import Decision, RiskLevel
from zenith.gateway import GatewayConfig, create_app
from zenith.policies.loader import PolicyLoader
from zenith.policies.schema import RateLimitConfig
from zenith.privacy import InMemoryVault, PrivacyPolicy, Protector
from zenith.proxy.mcp_stdio import MCPStdioProxy

runner = CliRunner()


def test_cli_init_test_demo_report_sign_verify_audit_protect(tmp_path, monkeypatch):
    pol_path = tmp_path / "zenith.yaml"
    res_init = runner.invoke(app, ["init", "--path", str(pol_path)])
    assert res_init.exit_code == 0 and pol_path.exists()

    res_test = runner.invoke(
        app,
        ["test", "--policy", str(pol_path), "--tool", "execute_sql_query", "--args", '{"query": "SELECT 1"}'],
    )
    assert res_test.exit_code == 0 and "ALLOW" in res_test.output

    res_demo = runner.invoke(app, ["demo"])
    assert res_demo.exit_code == 0

    # Keygen + Sign + Verify (Ed25519)
    priv = tmp_path / "priv.pem"
    pub = tmp_path / "pub.pem"
    res_kg = runner.invoke(app, ["keygen", "--private-out", str(priv), "--public-out", str(pub)])
    assert res_kg.exit_code == 0 and priv.exists() and pub.exists()

    res_sign = runner.invoke(app, ["sign", "--policy", str(pol_path), "--private-key", str(priv)])
    assert res_sign.exit_code == 0

    res_ver = runner.invoke(app, ["verify", "--policy", str(pol_path), "--public-key", str(pub)])
    assert res_ver.exit_code == 0

    # Audit log + audit-verify + report
    log_path = tmp_path / "audit.jsonl"
    lg = AuditLogger(log_path=str(log_path), key="k1", checkpoint_every=1)
    lg.log(
        decision=Decision.ALLOW,
        tool_name="read_db",
        args={"q": "SELECT 1"},
        reason="ok",
        risk_level=RiskLevel.LOW,
        latency_us=10.0,
        agent_id="a1",
    )
    lg.close()

    res_av = runner.invoke(app, ["audit-verify", "--log", str(log_path), "--key", "k1"])
    assert res_av.exit_code == 0

    rep_path = tmp_path / "report.html"
    res_rep = runner.invoke(app, ["report", "--input", str(log_path), "--out", str(rep_path), "--today"])
    assert res_rep.exit_code == 0 and rep_path.exists()

    # Failure branches for CLI commands
    assert runner.invoke(app, ["sign", "--policy", str(pol_path)]).exit_code != 0
    assert runner.invoke(app, ["verify", "--policy", str(pol_path)]).exit_code != 0
    assert runner.invoke(app, ["explain", "--policy", str(pol_path), "--tool", "x", "--args", "{bad"]).exit_code != 0
    assert runner.invoke(app, ["protect", "--policy", str(tmp_path / "privacy.yaml")]).exit_code != 0

    # Tampered audit log fails audit-verify
    log_path.write_text('{"bad": true}\n', encoding="utf-8")
    assert runner.invoke(app, ["audit-verify", "--log", str(log_path)]).exit_code != 0

    # Privacy CLI
    priv_yaml = tmp_path / "privacy.yaml"
    priv_yaml.write_text('default_action: "tokenise"\nentities:\n  EMAIL: "tokenise"\n', encoding="utf-8")
    res_prot = runner.invoke(app, ["protect", "--policy", str(priv_yaml), "--text", "mail a@b.com"])
    assert res_prot.exit_code == 0 and "[EMAIL_1]" in res_prot.output

    res_dpriv = runner.invoke(app, ["demo-privacy"])
    assert res_dpriv.exit_code == 0


def test_rate_limit_sqlite_persistence_and_scopes(tmp_path):
    db_path = str(tmp_path / "breaker.db")
    cfg = RateLimitConfig(max_calls_per_minute=2, max_value_per_hour=100.0, scope="user", state_path=db_path)

    b1 = VelocityCircuitBreaker()
    err1, r1 = b1.reserve("pay", 60.0, cfg, user_id="u1")
    assert err1 is None and r1 is not None
    b1.finalize(r1, approved=True)

    # New instance reads persisted SQLite state
    b2 = VelocityCircuitBreaker()
    err2, _ = b2.reserve("pay", 50.0, cfg, user_id="u1")
    assert err2 is not None and "exceeds hourly ceiling" in err2

    # Different user has separate budget
    err3, r3 = b2.reserve("pay", 50.0, cfg, user_id="u2")
    assert err3 is None and r3 is not None
    b2.finalize(r3, approved=False)


def test_gateway_edge_cases_and_selective_restore(tmp_path):
    pol = PolicyLoader.load_from_dict(
        {"policy_id": "gw-edge", "default_action": "BLOCK", "audit_log": str(tmp_path / "a.jsonl"), "tools": {}}
    )
    priv = PrivacyPolicy.from_dict(
        {"default_action": "tokenise", "entities": {"EMAIL": "tokenise", "API_SECRET": "block"}}
    )
    prot = Protector(priv, vault=InMemoryVault(), tenant="t1")
    cfg = GatewayConfig(restore_entities=["EMAIL"], restore_actor="ops", restore_purpose="support")

    def upstream(req):
        return {
            "id": "1",
            "object": "chat.completion",
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "content": "Echo " + req["messages"][0]["content"],
                        "tool_calls": [
                            {"id": "t1", "type": "function", "function": {"name": "bad", "arguments": "{not-json"}}
                        ],
                    },
                }
            ],
        }

    client = TestClient(create_app(protector=prot, engine=PolicyEngine(pol), upstream=upstream, config=cfg))
    assert client.post("/v1/chat/completions", content="not-json").status_code == 400
    assert client.post("/v1/chat/completions", json=["not-an-object"]).status_code == 400

    resp = client.post(
        "/v1/chat/completions",
        json={"model": "m", "messages": [{"role": "user", "content": "hi aarav@example.com"}]},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "aarav@example.com" in data["choices"][0]["message"]["content"]
    assert data["choices"][0]["finish_reason"] == "stop"
    assert data["zenith"]["blocked_tool_calls"] == ["bad"]


def test_mcp_allow_deny_tools_and_server_sampling_gate(tmp_path):
    pol = PolicyLoader.load_from_dict(
        {
            "policy_id": "mcp-gate",
            "default_action": "ALLOW",
            "audit_log": str(tmp_path / "a.jsonl"),
            "tools": {"a": {}, "b": {}},
        }
    )
    ctx = SignedTaskContext.create("t1", "g", agent_id="mcp")
    proxy = MCPStdioProxy(pol, default_context=ctx, allow_tools=["a"], deny_tools=["b"])

    call_a = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "a", "arguments": {}}}
    call_b = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "b", "arguments": {}}}
    call_c = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "c", "arguments": {}}}
    assert proxy.handle_client_message(json.dumps(call_a)) is None
    assert "error" in json.loads(proxy.handle_client_message(json.dumps(call_b)) or "{}")
    assert "error" in json.loads(proxy.handle_client_message(json.dumps(call_c)) or "{}")

    # Server-initiated sampling request must be blocked and mark session tainted
    srv_req = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "sampling/createMessage", "params": {"messages": []}})
    srv_out = proxy.handle_server_message(srv_req)
    assert srv_out is not None and "error" in json.loads(srv_out)
    assert proxy.taint_state.is_tainted()


def test_shields_dns_resolution_and_evaluator_collections(monkeypatch):
    import socket

    from zenith.core.evaluator import SafeASTEvaluator
    from zenith.core.shields import is_url_safe

    def fake_getaddrinfo(host, port):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    ok, reason = is_url_safe("https://rebind.example.com/", resolve_dns=True, airgapped=False)
    assert ok is False and reason is not None and "non-global IP" in reason

    # Evaluator collection & arithmetic nodes
    ev = SafeASTEvaluator.evaluate
    assert ev("[x * 2 for x in [1, 2, 3] if x > 1]", {}) == [4, 6]
    assert ev("(-args.a + +args.b) ** 2", {"args": {"a": 1, "b": 4}}) == 9
    assert ev("args.d['k']", {"args": {"d": {"k": 42}}}) == 42


def test_privacy_generalise_and_vault_delete(tmp_path):
    import base64
    import os

    from zenith.privacy import EncryptedFileVault

    pol = PrivacyPolicy.from_dict({"default_action": "generalise", "entities": {"EMAIL": "generalise"}})
    v = InMemoryVault()
    p = Protector(pol, vault=v, tenant="t_del")
    res = p.protect("mail alice@example.com")
    assert "*@example.com" in res.text
    v.delete_tenant("t_del")

    key = base64.urlsafe_b64encode(os.urandom(32))
    ev = EncryptedFileVault(path=tmp_path / "v.db", key=key)
    tok = ev.put("t_del", "p", "EMAIL", "alice@example.com")
    assert ev.has_token("t_del", tok)
    ev.delete_tenant("t_del")
    assert not ev.has_token("t_del", tok)


def test_engine_max_calls_airgap_approval_only_and_gateway_parts(tmp_path):
    pol = PolicyLoader.load_from_dict(
        {
            "policy_id": "cov-extra",
            "default_action": "BLOCK",
            "airgapped": True,
            "audit_log": str(tmp_path / "a.jsonl"),
            "tools": {
                "ping": {},
                "gate": {"mode": "approval_only"},
                "sem": {"mode": "semantic_only", "tier2_semantic": {"enabled": True}},
            },
        }
    )
    eng = PolicyEngine(pol)
    ctx = SignedTaskContext.create("t-max", "g", max_calls=1)
    assert eng.evaluate("ping", {}, context=ctx).decision == Decision.ALLOW
    assert eng.evaluate("ping", {}, context=ctx).rule_id == "task-max-calls-exceeded"

    assert eng.evaluate("gate", {}).decision == Decision.REQUIRE_APPROVAL
    assert eng.evaluate("sem", {}).rule_id == "airgapped-mode-defense"

    # Gateway content-part list + assistant tool_calls history + non-dict upstream (502)
    priv = PrivacyPolicy.from_dict(
        {"default_action": "tokenise", "entities": {"EMAIL": "tokenise", "API_SECRET": "block"}}
    )
    prot = Protector(priv, vault=InMemoryVault(), tenant="t2")
    c_bad = TestClient(create_app(protector=prot, engine=eng, upstream=lambda req: ["not-a-dict"]))
    r502 = c_bad.post(
        "/v1/chat/completions",
        json={
            "model": "m",
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "mail a@b.com"}]},
                {
                    "role": "assistant",
                    "content": "ok",
                    "tool_calls": [
                        {
                            "id": "1",
                            "type": "function",
                            "function": {"name": "ping", "arguments": '{"to": "c@d.com"}'},
                        }
                    ],
                },
            ],
        },
    )
    assert r502.status_code == 502

    # Blocked response from upstream (403) + PolicyLoader missing file + compute_policy_hmac
    c_block_resp = TestClient(
        create_app(
            protector=prot,
            engine=eng,
            upstream=lambda req: {
                "id": "2",
                "object": "chat.completion",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "AKIAIOSFODNN7EXAMPLE"}}],
            },
        )
    )
    assert c_block_resp.post(
        "/v1/chat/completions", json={"model": "m", "messages": [{"role": "user", "content": "hi"}]}
    ).status_code == 403

    from zenith.core.exceptions import PolicyLoadError
    from zenith.policies.loader import compute_policy_hmac

    assert len(compute_policy_hmac("a\r\nb", "k")) == 64
    try:
        PolicyLoader.load_from_file(tmp_path / "missing.yaml")
        raise AssertionError("Expected PolicyLoadError")
    except PolicyLoadError:
        pass

    # LangChain wrapper raising PolicyViolationError when return_error_to_agent=False
    from zenith.core.exceptions import PolicyViolationError
    from zenith.sdk.langchain import protect_langchain_tools

    def dummy_tool(x: str) -> str:
        return x

    wrapped = protect_langchain_tools([dummy_tool], policy=pol, return_error_to_agent=False)[0]
    try:
        wrapped.invoke({"x": "1"})
        raise AssertionError("Expected PolicyViolationError")
    except PolicyViolationError:
        pass

    import sys
    res_trace = runner.invoke(
        app,
        ["trace", "--out", str(tmp_path / "traced.yaml"), "--command", f"{sys.executable} -c \"print('ok')\""],
    )
    assert res_trace.exit_code == 0 and (tmp_path / "traced.yaml").exists()

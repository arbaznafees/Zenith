"""Phase v0.5.0 regression & feature tests: Monitor Mode, zenith init templates, Split-Secret Detection."""

import importlib.resources
import json
import logging
import stat
import sys
import threading
from pathlib import Path
from typing import Any, Dict

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from zenith.cli.main import app
from zenith.core.audit import AuditLogger
from zenith.core.context import SignedTaskContext
from zenith.core.engine import PolicyEngine
from zenith.core.exceptions import PolicyLoadError, PolicyTamperedError
from zenith.core.types import Decision
from zenith.gateway import create_app
from zenith.policies.loader import PolicyLoader, sign_policy, verify_policy_signature
from zenith.privacy import InMemoryVault, PrivacyPolicy, Protector
from zenith.proxy.mcp_stdio import MCPStdioProxy

ROOT = Path(__file__).resolve().parents[2]
runner = CliRunner()

AWS_PART1 = "AKIAIOSFOD"
AWS_PART2 = "NN7EXAMPLE"
AWS_FULL = AWS_PART1 + AWS_PART2
VALID_AADHAAR = "234567890124"


def _make_policy(tmp_path: Path, extra: Dict[str, Any] | None = None) -> Any:
    data: Dict[str, Any] = {
        "version": "1.0",
        "policy_id": "v050-test",
        "default_action": "BLOCK",
        "audit_log": str(tmp_path / "audit.jsonl"),
        "tools": {
            "execute_sql_query": {
                "tier1": {
                    "rules": [
                        {
                            "id": "allow-select",
                            "condition": "sql_is_single_select(args.query)",
                            "action": "ALLOW",
                            "on_violation": "BLOCK",
                        }
                    ]
                }
            },
            "payout_vendor": {
                "value_field": "amount_cents",
                "tier1": {
                    "rules": [
                        {
                            "id": "high-value-approval",
                            "condition": "args.amount_cents > 10000",
                            "action": "REQUIRE_APPROVAL",
                        },
                        {
                            "id": "allow-small",
                            "condition": "args.amount_cents <= 10000",
                            "action": "ALLOW",
                        },
                    ]
                },
            },
        },
    }
    if extra:
        data.update(extra)
    return PolicyLoader.load_from_dict(data)


# ===================================================================== A) MONITOR MODE
def test_monitor_mode_default_is_enforce(tmp_path: Path) -> None:
    eng = PolicyEngine(_make_policy(tmp_path))
    res = eng.evaluate("execute_sql_query", {"query": "DROP TABLE users;"})
    assert res.decision == Decision.BLOCK
    assert res.enforced is True


def test_monitor_mode_returns_allow_with_would_have_block(tmp_path: Path) -> None:
    eng = PolicyEngine(_make_policy(tmp_path), mode="monitor")
    res = eng.evaluate("execute_sql_query", {"query": "DROP TABLE users;"})
    assert res.decision == Decision.ALLOW
    assert res.enforced is False
    assert res.would_have == Decision.BLOCK
    assert res.rule_id is not None


def test_monitor_mode_require_approval_returns_allow_without_prompt(tmp_path: Path) -> None:
    eng = PolicyEngine(_make_policy(tmp_path), mode="monitor")
    res = eng.evaluate("payout_vendor", {"amount_cents": 50000})
    assert res.decision == Decision.ALLOW
    assert res.enforced is False
    assert res.would_have == Decision.REQUIRE_APPROVAL
    assert res.rule_id == "high-value-approval"


def test_monitor_mode_audit_entry_records_mode_and_would_block_without_secrets(tmp_path: Path) -> None:
    eng = PolicyEngine(_make_policy(tmp_path), mode="monitor")
    eng.evaluate("execute_sql_query", {"query": f"SELECT '{AWS_FULL}'"})
    raw = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert AWS_FULL not in raw
    rec = json.loads(raw.splitlines()[-1])
    assert rec["mode"] == "monitor"
    assert rec["would_block"] is True


def test_monitor_mode_garbage_env_falls_back_to_enforce_and_warns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("ZENITH_MODE", "garbage_mode_xyz")
    with caplog.at_level(logging.WARNING):
        eng = PolicyEngine(_make_policy(tmp_path))
    assert eng.mode == "enforce"
    assert any("garbage_mode_xyz" in r.message or "ZENITH_MODE" in r.message for r in caplog.records)
    assert eng.evaluate("execute_sql_query", {"query": "DROP TABLE users;"}).decision == Decision.BLOCK


def test_monitor_mode_cannot_be_changed_by_args_or_meta(tmp_path: Path) -> None:
    eng = PolicyEngine(_make_policy(tmp_path))
    res = eng.evaluate(
        "execute_sql_query",
        {"query": "DROP TABLE users;", "mode": "monitor", "_meta": {"mode": "monitor"}},
    )
    assert res.decision == Decision.BLOCK
    assert res.enforced is True


def test_monitor_mode_still_raises_on_integrity_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ZENITH_MODE", "monitor")
    monkeypatch.setenv("ZENITH_SIGNING_KEY", "k1")
    pol_path = tmp_path / "zenith.yaml"
    pol_path.write_text('version: "1.0"\npolicy_id: "p"\ntools: {}\n', encoding="utf-8")
    sign_policy(pol_path, "k1")
    pol_path.write_text('version: "1.0"\npolicy_id: "p"\ndefault_action: "ALLOW"\ntools: {}\n', encoding="utf-8")
    PolicyLoader.clear_cache()
    with pytest.raises(PolicyTamperedError):
        PolicyLoader.load_from_file(pol_path)

    bad_path = tmp_path / "bad.yaml"
    bad_path.write_text("not: [valid: yaml", encoding="utf-8")
    with pytest.raises(PolicyLoadError):
        PolicyLoader.load_from_file(bad_path)


def test_privacy_protector_and_gateway_always_enforce_even_in_monitor_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ZENITH_MODE", "monitor")
    priv_pol = PrivacyPolicy.from_dict({"default_action": "tokenise", "entities": {"AADHAAR": "block"}})
    prot = Protector(priv_pol, vault=InMemoryVault(), tenant="t1")
    assert prot.protect(f"id {VALID_AADHAAR}").decision == "BLOCK"

    eng = PolicyEngine(_make_policy(tmp_path), mode="monitor")
    called = []
    client = TestClient(create_app(prot, eng, upstream=lambda r: called.append(r) or {"choices": []}))
    resp = client.post(
        "/v1/chat/completions",
        json={"model": "m", "messages": [{"role": "user", "content": f"id {VALID_AADHAAR}"}]},
    )
    assert resp.status_code == 403
    assert not called


def test_mcp_proxy_monitor_mode_forwards_logs_and_warns_once(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from zenith.proxy import mcp_stdio

    monkeypatch.setattr(mcp_stdio, "_MONITOR_BANNER_PRINTED", False)
    pol = _make_policy(tmp_path)
    proxy = MCPStdioProxy(pol, mode="monitor")
    proxy2 = MCPStdioProxy(pol, mode="monitor")
    assert proxy is not None and proxy2 is not None
    err = capsys.readouterr().err
    assert err.count("MONITOR MODE: violations are logged, NOT blocked") == 1

    call = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "execute_sql_query", "arguments": {"query": "DROP TABLE users;"}},
        }
    )
    reply = proxy.handle_client_message(call)
    assert reply is None  # forwarded in monitor mode
    rec = json.loads((tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()[-1])
    assert rec["mode"] == "monitor" and rec["would_block"] is True


def test_monitor_report_cli_counts_by_tool_and_rule(tmp_path: Path) -> None:
    log_path = tmp_path / "mon_audit.jsonl"
    eng = PolicyEngine(_make_policy(tmp_path | {"__unused__": ""} if False else tmp_path), mode="monitor")
    eng.policy.audit_log = str(log_path)
    eng.audit_logger = AuditLogger(log_path=str(log_path))
    eng.evaluate("execute_sql_query", {"query": "DROP TABLE users;"})
    eng.evaluate("execute_sql_query", {"query": "DROP TABLE orders;"})
    eng.evaluate("payout_vendor", {"amount_cents": 50000})
    eng.audit_logger.close()

    res = runner.invoke(app, ["monitor-report", str(log_path)])
    assert res.exit_code == 0, res.output
    assert "execute_sql_query" in res.output
    assert "payout_vendor" in res.output
    assert "high-value-approval" in res.output
    assert "2" in res.output


def test_mode_precedence_and_signed_policy_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pol_path = tmp_path / "zenith.yaml"
    pol_path.write_text('version: "1.0"\npolicy_id: "m"\nmode: "monitor"\ntools: {}\n', encoding="utf-8")
    sign_policy(pol_path, "k1")
    monkeypatch.setenv("ZENITH_SIGNING_KEY", "k1")
    # Tampering with mode in YAML breaks signature
    pol_path.write_text('version: "1.0"\npolicy_id: "m"\nmode: "enforce"\ntools: {}\n', encoding="utf-8")
    PolicyLoader.clear_cache()
    with pytest.raises(PolicyTamperedError):
        PolicyLoader.load_from_file(pol_path)


# ===================================================================== B) ZENITH INIT & TEMPLATES
@pytest.mark.parametrize("template", ["finance", "support", "devops", "minimal"])
def test_zenith_init_templates_create_signed_policy_and_keys(tmp_path: Path, template: str) -> None:
    target = tmp_path / template
    res = runner.invoke(app, ["init", "--template", template, "--dir", str(target)])
    assert res.exit_code == 0, res.output

    pol_file = target / "zenith.yaml"
    sig_file = target / "zenith.yaml.sig"
    priv_file = target / ".zenith" / "keys" / "private.pem"
    pub_file = target / ".zenith" / "keys" / "public.pem"
    gitignore = target / ".gitignore"

    assert pol_file.exists() and sig_file.exists()
    assert priv_file.exists() and pub_file.exists()
    assert verify_policy_signature(pol_file, public_key_pem=pub_file.read_bytes())

    if sys.platform != "win32":
        mode = stat.S_IMODE(priv_file.stat().st_mode)
        assert mode == 0o600

    assert ".zenith/keys/" in gitignore.read_text(encoding="utf-8")
    assert "ZENITH_MODE=monitor" in res.output
    assert "monitor-report" in res.output

    # Golden-call validation
    PolicyLoader.clear_cache()
    pol = PolicyLoader.load_from_file(pol_file, require_signed=True, public_key=pub_file.read_bytes())
    pol.audit_log = "disabled"
    assert pol.default_action == Decision.BLOCK
    eng = PolicyEngine(pol)

    if template == "finance":
        payout = eng.evaluate("payout_vendor", {"amount_cents": 500000, "vendor_id": "V-1"})
        assert payout.decision == Decision.REQUIRE_APPROVAL
        assert eng.evaluate("execute_sql_query", {"query": "DROP TABLE users;"}).decision == Decision.BLOCK
        assert eng.evaluate("execute_sql_query", {"query": "SELECT 1"}).decision == Decision.ALLOW
    elif template == "support":
        assert eng.evaluate("send_email", {"to": "evil@attacker.io"}).decision == Decision.BLOCK
        assert eng.evaluate("send_email", {"to": "help@company.com"}).decision == Decision.ALLOW
    elif template == "devops":
        assert eng.evaluate("run_command", {"command": "ls; rm -rf /"}).decision == Decision.BLOCK
        assert eng.evaluate("read_file", {"path": "../../.env"}).decision == Decision.BLOCK
        assert eng.evaluate("run_command", {"command": "git status"}).decision == Decision.ALLOW
    elif template == "minimal":
        assert eng.evaluate("any_tool", {"url": "http://169.254.169.254/latest/"}).decision == Decision.BLOCK
        assert eng.evaluate("any_tool", {"path": "../../etc/passwd"}).decision == Decision.BLOCK


def test_zenith_init_refuses_overwrite_without_force_and_no_duplicate_gitignore(tmp_path: Path) -> None:
    target = tmp_path / "proj"
    assert runner.invoke(app, ["init", "--template", "minimal", "--dir", str(target)]).exit_code == 0
    r2 = runner.invoke(app, ["init", "--template", "minimal", "--dir", str(target)])
    assert r2.exit_code != 0
    assert "force" in r2.output.lower() or "exists" in r2.output.lower()

    r3 = runner.invoke(app, ["init", "--template", "minimal", "--dir", str(target), "--force"])
    assert r3.exit_code == 0
    gi_lines = [ln.strip() for ln in (target / ".gitignore").read_text(encoding="utf-8").splitlines()]
    assert gi_lines.count(".zenith/keys/") == 1


def test_zenith_init_unknown_template_exits_nonzero_with_valid_names(tmp_path: Path) -> None:
    res = runner.invoke(app, ["init", "--template", "unknown_xyz", "--dir", str(tmp_path)])
    assert res.exit_code != 0
    for valid in ("finance", "support", "devops", "minimal"):
        assert valid in res.output


def test_templates_accessible_via_importlib_resources() -> None:
    for name in ("finance.yaml", "support.yaml", "devops.yaml", "minimal.yaml"):
        text = importlib.resources.files("zenith.templates").joinpath(name).read_text(encoding="utf-8")
        assert "policy_id" in text


# ===================================================================== C) SPLIT-SECRET DETECTION
def test_split_secret_across_calls_is_blocked(tmp_path: Path) -> None:
    eng = PolicyEngine(_make_policy(tmp_path, {"default_action": "ALLOW", "tools": {}}))
    ctx = SignedTaskContext.create("t1", "g", agent_id="agent-split")
    r1 = eng.evaluate("note", {"text": AWS_PART1}, context=ctx)
    assert r1.decision == Decision.ALLOW
    r2 = eng.evaluate("note", {"text": AWS_PART2}, context=ctx)
    assert r2.decision == Decision.BLOCK
    assert "split" in (r2.metadata.get("threat_category", "") + r2.reason).lower()
    last_audit_line = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()[-1]
    assert AWS_PART1 not in last_audit_line and AWS_PART2 not in last_audit_line


def test_split_secret_across_two_fields_in_one_call_is_blocked(tmp_path: Path) -> None:
    eng = PolicyEngine(_make_policy(tmp_path, {"default_action": "ALLOW", "tools": {}}))
    ctx = SignedTaskContext.create("t1", "g", agent_id="agent-one-call")
    r = eng.evaluate("note", {"a": AWS_PART1, "b": AWS_PART2}, context=ctx)
    assert r.decision == Decision.BLOCK


def test_split_secret_isolates_sessions_by_agent_id(tmp_path: Path) -> None:
    eng = PolicyEngine(_make_policy(tmp_path, {"default_action": "ALLOW", "tools": {}}))
    ctx_a = SignedTaskContext.create("t1", "g", agent_id="agent-A")
    ctx_b = SignedTaskContext.create("t2", "g", agent_id="agent-B")
    assert eng.evaluate("note", {"text": AWS_PART1}, context=ctx_a).decision == Decision.ALLOW
    assert eng.evaluate("note", {"text": AWS_PART2}, context=ctx_b).decision == Decision.ALLOW


def test_split_secret_window_caps_and_ttl_expiry() -> None:
    from zenith.core.split_secret import SplitSecretDetector

    now = [100.0]
    det = SplitSecretDetector(max_calls=20, max_bytes=8192, ttl_seconds=600.0, clock=lambda: now[0])
    # Fill 20 calls of 500 bytes (> 8192 bytes total) -> earlier fragment evicted
    assert det.inspect_and_record("s1", {"text": AWS_PART1}) is None
    for i in range(20):
        assert det.inspect_and_record("s1", {"text": f"pad-{i}-" + ("X" * 450)}) is None
    assert len(det._sessions["s1"].buffer) <= 8192
    # Now AWS_PART2 arrives after AWS_PART1 was evicted by call/byte cap
    assert det.inspect_and_record("s1", {"text": AWS_PART2}) is None

    # TTL expiration
    assert det.inspect_and_record("s2", {"text": AWS_PART1}) is None
    now[0] += 601.0
    assert det.inspect_and_record("s2", {"text": AWS_PART2}) is None


def test_split_secret_zero_false_positives_on_benign_corpus(tmp_path: Path) -> None:
    corpus_path = ROOT / "tests" / "corpus" / "benign.jsonl"
    tools = {
        "send_email": {"shields": {"injection": {"fields": ["command"]}}},
        "add_note": {"shields": {"injection": {"fields": ["command"]}}},
    }
    eng = PolicyEngine(_make_policy(tmp_path, {"default_action": "ALLOW", "tools": tools}))
    ctx = SignedTaskContext.create("t-benign", "g", agent_id="benign-session")
    for line in corpus_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        res = eng.evaluate(item["tool"], item["args"], context=ctx)
        assert res.decision == Decision.ALLOW, f"False positive on benign item: {item} -> {res.reason}"


def test_split_secret_thread_safety(tmp_path: Path) -> None:
    eng = PolicyEngine(_make_policy(tmp_path, {"default_action": "ALLOW", "tools": {}}))
    errors: list[Exception] = []

    def worker(idx: int) -> None:
        try:
            ctx = SignedTaskContext.create(f"t-{idx}", "g", agent_id=f"thread-agent-{idx}")
            for j in range(15):
                r = eng.evaluate("note", {"text": f"safe message {idx}-{j}"}, context=ctx)
                assert r.decision == Decision.ALLOW
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert not errors


def test_zenith_init_windows_icacls_and_no_0600_claim(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-specific icacls permission test")
    import shutil
    import subprocess

    if shutil.which("icacls") is None:
        pytest.skip("icacls not available")

    target = tmp_path / "win_proj"
    res = runner.invoke(app, ["init", "--template", "minimal", "--dir", str(target)])
    assert res.exit_code == 0, res.output
    assert "0600" not in res.output

    priv_file = target / ".zenith" / "keys" / "private.pem"
    out = subprocess.check_output(["icacls", str(priv_file)], text=True, encoding="utf-8", errors="replace")
    # Inheritance disabled and no BUILTIN\Users or Everyone access
    assert "BUILTIN\\Users" not in out and "Everyone" not in out


def test_zenith_init_no_args_uses_minimal_in_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    res = runner.invoke(app, ["init"])
    assert res.exit_code == 0, res.output
    assert (tmp_path / "zenith.yaml").exists()
    assert (tmp_path / "zenith.yaml.sig").exists()
    assert (tmp_path / ".zenith" / "keys" / "private.pem").exists()
    assert "ZENITH_MODE=monitor" in res.output


def test_monitor_report_attributes_builtin_threat_shield_for_destructive_sql(tmp_path: Path) -> None:
    log_path = tmp_path / "real_mon.jsonl"
    pol = _make_policy(tmp_path, {"audit_log": str(log_path)})
    eng = PolicyEngine(pol, mode="monitor")
    res_eval = eng.evaluate("execute_sql_query", {"query": "DROP TABLE users;"})
    eng.audit_logger.close()

    assert res_eval.rule_id == "builtin-threat-shield"
    rec = json.loads(log_path.read_text(encoding="utf-8").splitlines()[-1])
    assert rec["rule_id"] == "builtin-threat-shield"

    res = runner.invoke(app, ["monitor-report", str(log_path)])
    assert res.exit_code == 0, res.output
    assert "builtin-threat-shield" in res.output
    assert "allow-readonly-select" not in res.output


def test_monitor_mode_engine_logs_warning_once_across_evaluations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import zenith.core.engine as engine_mod

    monkeypatch.setattr(engine_mod, "_MONITOR_WARNING_EMITTED", False)
    pol = _make_policy(tmp_path)

    with caplog.at_level(logging.WARNING, logger="zenith.mode"):
        eng_enforce = PolicyEngine(pol, mode="enforce")
        eng_enforce.evaluate("execute_sql_query", {"query": "SELECT 1"})
    assert not any("MONITOR mode" in r.message for r in caplog.records)

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="zenith.mode"):
        eng1 = PolicyEngine(pol, mode="monitor")
        eng1.evaluate("execute_sql_query", {"query": "DROP TABLE users;"})
        eng1.evaluate("execute_sql_query", {"query": "DROP TABLE orders;"})
        eng2 = PolicyEngine(pol, mode="monitor")
        eng2.evaluate("execute_sql_query", {"query": "DROP TABLE logs;"})

    msg = "Zenith is in MONITOR mode: violations are logged, NOT blocked."
    warnings = [r for r in caplog.records if msg in r.message]
    assert len(warnings) == 1


def test_conftest_isolates_outer_zenith_mode_env(tmp_path: Path) -> None:
    import os
    import subprocess

    env = os.environ.copy()
    env["ZENITH_MODE"] = "monitor"

    # 1. Without conftest fixture, outer ZENITH_MODE=monitor causes enforce expectation to fail
    raw_script = (
        "from zenith.policies.loader import PolicyLoader; "
        "from zenith.core.engine import PolicyEngine; "
        "from zenith.core.types import Decision; "
        "p = PolicyLoader.load_from_dict({'policy_id':'x','default_action':'BLOCK','audit_log':'disabled'}); "
        "r = PolicyEngine(p).evaluate('t', {}); "
        "assert r.decision == Decision.BLOCK"
    )
    without_fixture = subprocess.run([sys.executable, "-c", raw_script], env=env, capture_output=True, text=True)
    assert without_fixture.returncode != 0

    # 2. With conftest fixture, enforce-expecting test passes despite outer ZENITH_MODE=monitor
    with_fixture = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "tests/unit/test_monitor_init_split_secret.py",
            "-k",
            "test_monitor_mode_default_is_enforce",
            "-q",
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    assert with_fixture.returncode == 0, with_fixture.stdout + with_fixture.stderr


def test_demo_monitor_mode_output_and_exact_three_audit_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_path = tmp_path / "demo_monitor.jsonl"
    monkeypatch.setenv("ZENITH_MODE", "monitor")
    monkeypatch.setenv("ZENITH_AUDIT_LOG_PATH", str(log_path))

    res = runner.invoke(app, ["demo"])
    assert res.exit_code == 0, res.output
    assert "WOULD BLOCK" in res.output
    assert "WOULD REQUIRE APPROVAL" in res.output
    assert "Transferred" not in res.output
    assert "Zero Malicious Mutations" not in res.output
    assert "Monitor mode: 2 actions would have been blocked; nothing was enforced." in res.output

    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 3
    recs = [json.loads(ln) for ln in lines]
    assert sum(1 for r in recs if r.get("would_block") is True) == 2


def test_demo_enforce_mode_output_and_exact_three_audit_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_path = tmp_path / "demo_enforce.jsonl"
    monkeypatch.setenv("ZENITH_MODE", "enforce")
    monkeypatch.setenv("ZENITH_AUDIT_LOG_PATH", str(log_path))

    res = runner.invoke(app, ["demo"])
    assert res.exit_code == 0, res.output
    assert "ALLOW" in res.output
    assert "BLOCK" in res.output
    assert "Transferred $500.00 USD to ACC-9921" in res.output
    assert "Zero Malicious Mutations Executed" in res.output
    assert "WOULD BLOCK" not in res.output

    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 3

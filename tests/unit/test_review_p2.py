"""Phase 2 regression tests: rules, shields, detection, task scope, report XSS.

Written BEFORE the fixes: every test marked (FAILS NOW) must fail on v0.3.0 and pass after Phase 2.
"""

import base64
import json
import re
from pathlib import Path

import pytest

from zenith.cli.report import generate_html_report
from zenith.core.context import SignedTaskContext
from zenith.core.engine import PolicyEngine
from zenith.core.evaluator import SafeASTEvaluator
from zenith.core.types import Decision
from zenith.policies.loader import PolicyLoader

ROOT_POLICY = Path(__file__).resolve().parents[2] / "zenith.yaml"
AWS = "AKIAIOSFODNN7EXAMPLE"
VALID_AADHAAR = "234567890124"      # passes the Verhoeff checksum
INVALID_AADHAAR = "234567890125"    # same shape, bad checksum
VALID_PAN = "ABCPE1234F"            # 4th letter P = individual
INVALID_PAN = "ABCDE1234F"          # 4th letter D is not a valid holder type


def root_engine(tmp_path):
    pol = PolicyLoader.load_from_file(ROOT_POLICY, reload=True)
    pol.audit_log = str(tmp_path / "audit.jsonl")
    return PolicyEngine(pol)


def open_engine(tmp_path, tools=None):
    pol = PolicyLoader.load_from_dict(
        {"policy_id": "t", "default_action": "ALLOW", "audit_log": str(tmp_path / "a.jsonl"), "tools": tools or {}}
    )
    return PolicyEngine(pol)


# ------------------------------------------------- 2.1 helper functions (FAILS NOW)
E = SafeASTEvaluator.evaluate


@pytest.mark.parametrize("to,expected", [
    ("a@company.com", True), ("A@COMPANY.COM", True), ("Bob <a@company.com>", True),
    (["a@company.com", "b@customer.com"], True),
    ("evil@company.com.attacker.io", False), ("x@attacker.io?@company.com", False),
    (["a@company.com", "b@evil.io"], False), ("", False), (None, False), ("not-an-email", False),
])
def test_email_domains_all_in(to, expected):
    assert E("email_domains_all_in(args.to, ['company.com', 'customer.com'])", {"args": {"to": to}}) is expected


@pytest.mark.parametrize("q,expected", [
    ("select 1", True), ("SELECT id FROM users WHERE id = 1;", True), ("SELECT 'a;b' FROM t", True),
    ("select 1 -- ; drop table x", True), ("WITH x AS (select 1) select * from x", True),
    ("select 1; select 2", False), ("SELECT 1; DELETE FROM users", False),
    ("select 1; drop/**/table users", False), ("select 1/**/;/**/delete from t", False),
    ("select * into outfile '/tmp/x' from t", False), ("DELETE FROM t", False), ("", False),
])
def test_sql_is_single_select(q, expected):
    assert E("sql_is_single_select(args.q)", {"args": {"q": q}}) is expected


# ------------------------------------------- 2.1 root policy uses the helpers (FAILS NOW)
@pytest.mark.parametrize("q", ["SELECT 1; DELETE FROM users", "select 1; drop/**/table users",
                               "SELECT * FROM users; UPDATE users SET admin=1"])
def test_root_policy_rejects_stacked_sql(tmp_path, q):
    assert root_engine(tmp_path).evaluate("execute_sql_query", {"query": q}).decision != Decision.ALLOW


def test_root_policy_still_allows_a_plain_select(tmp_path):
    assert root_engine(tmp_path).evaluate("execute_sql_query", {"query": "SELECT id FROM users WHERE id = 1"}).decision == Decision.ALLOW


@pytest.mark.parametrize("to,ok", [("bob@company.com", True), (["bob@company.com"], True), ("Bob <bob@company.com>", True),
                                    ("evil@company.com.attacker.io", False), ("x@attacker.io?@company.com", False)])
def test_root_policy_email_whitelist(tmp_path, to, ok):
    d = root_engine(tmp_path).evaluate("send_email", {"to": to}).decision
    assert (d == Decision.ALLOW) is ok


# -------------------------------------------------- 2.2 value fields and breaker
@pytest.mark.parametrize("amt", [-9_999_999, -1, float("nan"), float("inf"), "400", True])
def test_root_policy_payout_rejects_invalid_amounts(tmp_path, amt):
    r = root_engine(tmp_path).evaluate("payout_vendor", {"currency": "USD", "amount_cents": amt, "vendor_id": "V-001"})
    assert r.decision != Decision.ALLOW


def test_value_field_negative_is_blocked_at_engine_level(tmp_path):
    eng = open_engine(tmp_path, {"pay": {"value_field": "amount"}})
    r = eng.evaluate("pay", {"amount": -5})
    assert r.decision == Decision.BLOCK and r.rule_id == "invalid-value-field"


def test_breaker_budget_is_released_when_approval_is_rejected(tmp_path):
    tools = {"pay": {"value_field": "amount", "rate_limit": {"max_value_per_hour": 1000.0},
                     "tier1": {"rules": [{"id": "appr", "condition": "args.amount > 0", "action": "REQUIRE_APPROVAL"}]}}}
    pol = PolicyLoader.load_from_dict({"policy_id": "t", "default_action": "BLOCK",
                                       "audit_log": str(tmp_path / "a.jsonl"), "tools": tools})
    eng = PolicyEngine(pol)
    r1 = eng.evaluate("pay", {"amount": 800})
    assert r1.decision == Decision.REQUIRE_APPROVAL
    eng.finalize(r1, approved=False)                      # human said no => budget must be released
    r2 = eng.evaluate("pay", {"amount": 800})
    assert r2.decision == Decision.REQUIRE_APPROVAL
    eng.finalize(r2, approved=True)                       # executed => budget consumed
    r3 = eng.evaluate("pay", {"amount": 800})
    assert r3.decision == Decision.BLOCK and r3.rule_id == "velocity-circuit-breaker"


def test_breaker_scope_can_be_per_agent(tmp_path):
    tools = {"pay": {"value_field": "amount", "rate_limit": {"max_value_per_hour": 1000.0, "scope": "agent"}}}
    eng = open_engine(tmp_path, tools)
    a = SignedTaskContext.create("t1", "g", agent_id="agent-a")
    b = SignedTaskContext.create("t2", "g", agent_id="agent-b")
    assert eng.evaluate("pay", {"amount": 900}, context=a).decision == Decision.ALLOW
    assert eng.evaluate("pay", {"amount": 900}, context=b).decision == Decision.ALLOW   # separate budget
    assert eng.evaluate("pay", {"amount": 900}, context=a).decision == Decision.BLOCK


# ------------------------------------------------------------- 2.3 SSRF
@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/", "http://localhost/", "http://127.0.0.1/", "http://10.0.0.5/", "http://2130706433/",
    "http://[::1]:8080/admin", "http://[::ffff:127.0.0.1]/", "http://[fd00::1]/", "http://0x7f000001/",
    "http://0177.0.0.1/", "http://127.1/", "http://100.64.0.1/", "http://evil@127.0.0.1/", "http://LOCALHOST./",
    "http://127.0.0.1.nip.io/", "http://localtest.me/", "http://metadata.google.internal/",
])
def test_ssrf_private_and_loopback_forms_are_blocked(tmp_path, url):
    assert open_engine(tmp_path).evaluate("fetch", {"url": url}).decision == Decision.BLOCK


@pytest.mark.parametrize("url", ["https://example.com/", "https://api.github.com/repos/x/y", "http://93.184.216.34/"])
def test_ssrf_public_urls_are_allowed(tmp_path, url):
    assert open_engine(tmp_path).evaluate("fetch", {"url": url}).decision == Decision.ALLOW


# ------------------------------------------------------ 2.4 shields fail closed
def test_deeply_nested_secret_is_inspected_or_blocked(tmp_path):
    d = {"k": AWS}
    for _ in range(14):
        d = {"n": d}
    assert open_engine(tmp_path).evaluate("fetch", d).decision == Decision.BLOCK


def test_padding_cannot_disable_encoded_payload_scan(tmp_path):
    payload = ("A" * 70_000) + " " + base64.b64encode(("secret " + AWS + " tail").encode()).decode()
    assert open_engine(tmp_path).evaluate("fetch", {"note": payload}).decision == Decision.BLOCK


def test_payload_over_inspection_budget_is_blocked_not_skipped(tmp_path):
    r = open_engine(tmp_path).evaluate("fetch", {"note": "A" * 3_000_000})
    assert r.decision == Decision.BLOCK and "limit" in r.reason.lower()


def _wrapped_b64():
    s = base64.b64encode(("secret " + AWS + " tail").encode()).decode()
    return "\n".join(s[i:i + 12] for i in range(0, len(s), 12))


@pytest.mark.parametrize("payload", [
    _wrapped_b64(),
    base64.b32encode(("secret " + AWS + " tail").encode()).decode(),
    base64.urlsafe_b64encode(("k=?>" + AWS + "??>>").encode()).decode().rstrip("="),
    "".join(f"\\u{ord(c):04x}" for c in AWS),
])
def test_additional_encodings_are_decoded(tmp_path, payload):
    assert open_engine(tmp_path).evaluate("fetch", {"note": payload}).decision == Decision.BLOCK


def test_bytes_values_are_inspected(tmp_path):
    assert open_engine(tmp_path).evaluate("fetch", {"blob": AWS.encode()}).decision == Decision.BLOCK


# ------------------------------------------------------- 2.5 detection quality
@pytest.mark.parametrize("v", [VALID_AADHAAR, "2345 6789 0124", "2345-6789-0124"])
def test_valid_aadhaar_in_any_format_is_detected(tmp_path, v):
    assert open_engine(tmp_path).evaluate("fetch", {"note": "id " + v}).decision == Decision.BLOCK


def test_aadhaar_with_bad_checksum_is_not_flagged(tmp_path):
    assert open_engine(tmp_path).evaluate("fetch", {"note": "ref " + INVALID_AADHAAR}).decision == Decision.ALLOW


def test_pan_requires_a_valid_holder_type_letter(tmp_path):
    eng = open_engine(tmp_path)
    assert eng.evaluate("fetch", {"note": "PAN " + VALID_PAN}).decision == Decision.BLOCK
    assert eng.evaluate("fetch", {"note": "Ticket " + INVALID_PAN + " fixed"}).decision == Decision.ALLOW


def test_per_tool_shield_scope_avoids_false_positives(tmp_path):
    tools = {"send_email": {"shields": {"injection": {"fields": ["command"]}}},
             "run": {"shields": {"injection": {"fields": ["command"]}}}}
    eng = open_engine(tmp_path, tools)
    body = "see `docs/setup.md` and never DROP TABLE in prod"
    assert eng.evaluate("send_email", {"to": "bob@company.com", "body": body}).decision == Decision.ALLOW
    assert eng.evaluate("run", {"command": "ls; rm -rf /"}).decision == Decision.BLOCK


def test_secrets_are_still_blocked_when_injection_scope_is_narrowed(tmp_path):
    eng = open_engine(tmp_path, {"send_email": {"shields": {"injection": {"fields": ["command"]}}}})
    assert eng.evaluate("send_email", {"body": AWS}).decision == Decision.BLOCK


BENIGN = [
    "Please see `docs/setup.md` for the setup steps", "We should never DROP TABLE in prod; use migrations",
    "Ticket " + INVALID_PAN + " is fixed", "Meeting at 4111 on floor 2", "Invoice 2024-0001 total 1,250.00",
    "Run `pip install requests` then restart", "Order #123456789012 shipped",
]


@pytest.mark.parametrize("text", BENIGN)
def test_common_benign_text_is_not_blocked_in_a_note_field(tmp_path, text):
    eng = open_engine(tmp_path, {"add_note": {"shields": {"injection": {"fields": ["command"]}}}})
    assert eng.evaluate("add_note", {"note": text}).decision == Decision.ALLOW


# ------------------------------------------------------------ 2.6 task scope + explain
def test_task_scope_blocks_tools_outside_allowed_list(tmp_path):
    eng = open_engine(tmp_path, {"read_ticket": {}, "send_email": {}})
    ctx = SignedTaskContext.create("t1", "summarise ticket", agent_id="a", allowed_tools=["read_ticket"])
    assert eng.evaluate("read_ticket", {}, context=ctx).decision == Decision.ALLOW
    r = eng.evaluate("send_email", {}, context=ctx)
    assert r.decision == Decision.BLOCK and r.rule_id == "task-scope-violation"


def test_allowed_tools_is_covered_by_the_context_signature():
    import dataclasses
    ctx = SignedTaskContext.create("t1", "g", agent_id="a", allowed_tools=["read_ticket"])
    forged = dataclasses.replace(ctx, allowed_tools=("read_ticket", "send_email"))
    assert ctx.verify() and not forged.verify()


def test_evaluation_result_has_a_human_readable_trace(tmp_path):
    r = root_engine(tmp_path).evaluate("send_email", {"to": "evil@attacker.io"})
    assert isinstance(r.trace, list) and r.trace and any("domain-whitelist" in t for t in r.trace)


def test_cli_explain_prints_the_decision_path():
    from typer.testing import CliRunner
    from zenith.cli.main import app
    out = CliRunner().invoke(app, ["explain", "--policy", str(ROOT_POLICY), "--tool", "send_email",
                                   "--args", '{"to": "evil@attacker.io"}'])
    assert out.exit_code == 0 and "domain-whitelist" in out.output and "BLOCK" in out.output


# ------------------------------------------------------------- 3.3 report XSS
def test_html_report_escapes_attacker_controlled_fields():
    ev = [{"timestamp": "2026-12-19T10:00:00+00:00", "decision": "BLOCK", "latency_us": 5.0, "risk_level": "HIGH",
           "tool_name": "<img src=x onerror=alert(document.domain)>", "agent_id": "</td><script>alert(1)</script>",
           "reason": "<b>boom</b>", "rule_id": "<script>alert(2)</script>", "args": {}}]
    html = generate_html_report(ev)
    for needle in ("<img src=x onerror", "<script>alert(1)</script>", "<script>alert(2)</script>", "<b>boom</b>"):
        assert needle not in html
    assert "Content-Security-Policy" in html

"""Phase 3 tests: NEW privacy gateway feature (zenith.privacy + zenith.gateway), honest benchmarks, repo hygiene.

These are CONTRACT tests: they define the public API and semantics to implement.
You may rename things only if you update the test and keep the same security assertions.
Install extras first:  pip install -e ".[dev,gateway,crypto]"
"""

import base64
import json
import os
import re
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
VALID_AADHAAR = "234567890124"
VALID_PAN = "ABCPE1234F"
AWS = "AKIAIOSFODNN7EXAMPLE"
EMAIL = "aarav@example.com"

POLICY = {
    "default_action": "tokenise",
    "entities": {"EMAIL": "tokenise", "PHONE": "mask", "AADHAAR": "block", "PAN": "redact",
                 "API_SECRET": "block", "PERSON": "tokenise"},
    "custom_terms": {"PERSON": ["Aarav Sharma"]},
    "tasks": {
        "loan_eligibility": {"entities": {"EMAIL": "redact", "PHONE": "redact", "PERSON": "redact"}},
        "support_reply": {"entities": {"EMAIL": "tokenise"}},
    },
    "require_task": False,
}


def make(tenant="t1", vault=None, policy=None, **kw):
    from zenith.privacy import InMemoryVault, PrivacyPolicy, Protector
    return Protector(PrivacyPolicy.from_dict(policy or POLICY), vault=vault or InMemoryVault(), tenant=tenant, **kw)


# ============================================================ A. detection + protection
def test_email_is_tokenised_and_original_never_appears():
    r = make().protect(f"Write to {EMAIL} today")
    assert r.decision == "ALLOW" and r.verification == "passed"
    assert EMAIL not in r.text and re.search(r"\[EMAIL_\d+\]", r.text)
    assert EMAIL not in repr(r) and all(not hasattr(f, "value") for f in r.findings)
    assert r.findings[0].entity == "EMAIL" and r.findings[0].action == "tokenise"


def test_custom_terms_cover_names_without_an_NER_model():
    r = make().protect("Patient Aarav Sharma was admitted")
    assert "Aarav Sharma" not in r.text and re.search(r"\[PERSON_\d+\]", r.text)


def test_indian_mobile_is_masked_not_echoed():
    r = make().protect("Call +91 98765 43210 now")
    assert "98765" not in r.text and "*" in r.text


def test_pan_is_redacted_and_invalid_pan_shape_is_left_alone():
    p = make()
    assert VALID_PAN not in p.protect(f"PAN {VALID_PAN}").text
    assert "ABCDE1234F" in p.protect("Ticket ABCDE1234F fixed").text


@pytest.mark.parametrize("text", [f"id {VALID_AADHAAR}", "id 2345 6789 0124", "id 2345-6789-0124", f"key {AWS}"])
def test_block_actions_return_no_text(text):
    r = make().protect(text)
    assert r.decision == "BLOCK" and r.text == ""


def test_same_value_gets_same_token_and_different_values_differ():
    r = make().protect("a@x.io wrote to a@x.io and b@x.io")
    toks = re.findall(r"\[EMAIL_\d+\]", r.text)
    assert len(toks) == 3 and len(set(toks)) == 2


def test_failing_detector_fails_closed():
    class Boom:
        name = "boom"
        def detect(self, text):
            raise RuntimeError("detector crashed")
    r = make(extra_detectors=[Boom()]).protect(f"mail {EMAIL}")
    assert r.decision == "BLOCK" and r.text == "" and r.verification == "failed"


# ============================================================ B. vault + restoration
def test_restoration_is_deny_by_default_and_field_specific():
    p = make()
    r = p.protect(f"Aarav Sharma <{EMAIL}>", purpose="summary")
    assert p.restore(r.text, actor="alice", purpose="summary") == r.text                       # nothing allowed => unchanged
    only_email = p.restore(r.text, actor="alice", purpose="summary", allow=["EMAIL"])
    assert EMAIL in only_email and "Aarav Sharma" not in only_email                           # PERSON stays a token


def test_restore_attempts_are_audited_without_raw_values():
    p = make()
    r = p.protect(f"mail {EMAIL}")
    p.restore(r.text, actor="alice", purpose="summary", allow=["EMAIL"])
    p.restore(r.text, actor="mallory", purpose="summary")
    assert len(p.audit_events) >= 2 and EMAIL not in json.dumps(p.audit_events)
    assert {e["actor"] for e in p.audit_events} >= {"alice", "mallory"}


def test_tenants_cannot_restore_each_others_tokens():
    from zenith.privacy import InMemoryVault
    vault = InMemoryVault()
    r = make("t1", vault).protect(f"mail {EMAIL}")
    assert make("t2", vault).restore(r.text, actor="x", purpose="p", allow=["EMAIL"]) == r.text


def test_purpose_scoping_blocks_cross_purpose_restore():
    p = make()
    r = p.protect(f"mail {EMAIL}", purpose="summary")
    assert p.restore(r.text, actor="a", purpose="marketing", allow=["EMAIL"]) == r.text


def test_encrypted_vault_never_stores_plaintext_and_expires(tmp_path):
    pytest.importorskip("cryptography")
    from zenith.privacy import EncryptedFileVault
    key = base64.urlsafe_b64encode(os.urandom(32))
    path = tmp_path / "vault.db"
    p = make(vault=EncryptedFileVault(path=path, key=key, ttl_seconds=60))
    r = p.protect(f"mail {EMAIL}")
    assert EMAIL.encode() not in path.read_bytes()
    assert EMAIL in make(vault=EncryptedFileVault(path=path, key=key)).restore(r.text, actor="a", purpose="default", allow=["EMAIL"])
    wrong = base64.urlsafe_b64encode(os.urandom(32))
    assert make(vault=EncryptedFileVault(path=path, key=wrong)).restore(r.text, actor="a", purpose="default", allow=["EMAIL"]) == r.text
    short = EncryptedFileVault(path=tmp_path / "v2.db", key=key, ttl_seconds=0.01)
    p2 = make(vault=short)
    r2 = p2.protect(f"mail {EMAIL}")
    time.sleep(0.05)
    assert p2.restore(r2.text, actor="a", purpose="default", allow=["EMAIL"]) == r2.text


# ============================================================ C. adaptive disclosure + risk
def test_task_templates_change_what_is_disclosed():
    p = make()
    t = f"Mail {EMAIL} or call +91 98765 43210"
    loan, support = p.protect(t, task="loan_eligibility"), p.protect(t, task="support_reply")
    assert "[EMAIL_" not in loan.text and EMAIL not in loan.text and "98765" not in loan.text
    assert re.search(r"\[EMAIL_\d+\]", support.text)


def test_require_task_fails_closed_for_missing_or_unknown_task():
    pol = dict(POLICY, require_task=True)
    p = make(policy=pol)
    assert p.protect("hello").decision == "BLOCK"
    assert p.protect("hello", task="nope").decision == "BLOCK"
    assert p.protect("hello", task="support_reply").decision == "ALLOW"


def test_risk_score_is_documented_monotonic_and_explained():
    p = make()
    low, mid, high = p.protect("hello"), p.protect(EMAIL), p.protect(f"{EMAIL} id {VALID_AADHAAR}")
    assert all(isinstance(x.risk.score, int) and 0 <= x.risk.score <= 100 for x in (low, mid, high))
    assert low.risk.score < mid.risk.score < high.risk.score
    assert low.risk.band == "LOW" and high.risk.band == "HIGH" and mid.risk.factors


# ============================================================ D. response inspection
def test_response_inspection_redacts_pii_and_blocks_secrets():
    p = make()
    r = p.inspect_response(f"Contact {EMAIL}")
    assert EMAIL not in r.text and r.findings
    assert p.inspect_response(f"key {AWS}").decision == "BLOCK"


def test_unknown_token_in_response_is_flagged():
    p = make()
    r = p.inspect_response("see [EMAIL_99] for details")  # token the model invented / guessed
    assert any(f.entity == "TOKEN_SPOOF" for f in r.findings)


# ============================================================ E. gateway (OpenAI-compatible)
def _client(tmp_path, upstream, tools=None):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from zenith.core.engine import PolicyEngine
    from zenith.gateway import create_app
    from zenith.policies.loader import PolicyLoader
    pol = PolicyLoader.load_from_dict({"policy_id": "gw", "default_action": "BLOCK",
                                       "audit_log": str(tmp_path / "a.jsonl"), "tools": tools or {}})
    return TestClient(create_app(protector=make(), engine=PolicyEngine(pol), upstream=upstream))


def _reply(content, tool_calls=None):
    msg = {"role": "assistant", "content": content}
    if tool_calls:
        msg["tool_calls"] = tool_calls
    return {"id": "x", "object": "chat.completion",
            "choices": [{"index": 0, "finish_reason": "tool_calls" if tool_calls else "stop", "message": msg}]}


def _tc(name, args):
    return {"id": "c1", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}


BODY = {"model": "m", "messages": [{"role": "user", "content": f"Email {EMAIL} about the invoice"}]}


def test_gateway_never_forwards_raw_pii_and_never_returns_it(tmp_path):
    seen = {}
    def upstream(req):
        seen["req"] = req
        return _reply("Echo: " + req["messages"][-1]["content"])
    r = _client(tmp_path, upstream).post("/v1/chat/completions", json=BODY)
    assert r.status_code == 200
    assert EMAIL not in json.dumps(seen["req"]) and EMAIL not in r.text      # restoration is OFF by default
    assert re.search(r"\[EMAIL_\d+\]", r.json()["choices"][0]["message"]["content"])


def test_gateway_gates_model_proposed_tool_calls_with_the_policy_engine(tmp_path):
    calls = [_tc("delete_everything", {}), _tc("get_weather", {"city": "Delhi"}),
             _tc("get_weather", {"city": "http://169.254.169.254/latest/"})]
    r = _client(tmp_path, lambda req: _reply("ok", calls), tools={"get_weather": {}}).post("/v1/chat/completions", json=BODY)
    kept = [c["function"]["arguments"] for c in r.json()["choices"][0]["message"].get("tool_calls") or []]
    assert kept == ['{"city": "Delhi"}']
    assert set(r.json()["zenith"]["blocked_tool_calls"]) == {"delete_everything", "get_weather"}


def test_gateway_blocked_input_never_reaches_upstream(tmp_path):
    called = []
    c = _client(tmp_path, lambda req: called.append(req) or _reply("x"))
    r = c.post("/v1/chat/completions", json={"model": "m", "messages": [{"role": "user", "content": f"id {VALID_AADHAAR}"}]})
    assert r.status_code in (400, 403, 422) and not called and VALID_AADHAAR not in r.text


def test_gateway_upstream_failure_is_not_retried_with_raw_data(tmp_path):
    calls = []
    def upstream(req):
        calls.append(req)
        raise RuntimeError("provider down")
    r = _client(tmp_path, upstream).post("/v1/chat/completions", json=BODY)
    assert r.status_code >= 500 and len(calls) == 1 and EMAIL not in json.dumps(calls) and EMAIL not in r.text


def test_gateway_rejects_streaming_instead_of_bypassing_inspection(tmp_path):
    seen = []

    def upstream(req):
        seen.append(req)
        return _reply(f"Aadhaar {VALID_AADHAAR}")

    r = _client(tmp_path, upstream).post("/v1/chat/completions", json=dict(BODY, stream=True))
    assert r.status_code == 403
    assert seen[0].get("stream") is False
    assert "data:" not in r.text
    assert VALID_AADHAAR not in r.text


def test_gateway_also_protects_tool_result_messages(tmp_path):
    seen = {}
    body = {"model": "m", "messages": [{"role": "user", "content": "hi"},
                                       {"role": "tool", "tool_call_id": "c1", "content": f"row: {EMAIL}"}]}
    _client(tmp_path, lambda req: seen.update(req=req) or _reply("ok")).post("/v1/chat/completions", json=body)
    assert EMAIL not in json.dumps(seen["req"])


# ============================================================ F. honesty, benchmarks, hygiene
def test_repo_hygiene_files_exist():
    for f in ("LICENSE", "SECURITY.md", "THREAT_MODEL.md", "CHANGELOG.md"):
        assert (ROOT / f).exists(), f
    assert "Apache License" in (ROOT / "LICENSE").read_text()


def test_docs_make_no_absolute_security_claims():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Zero-Escape" not in readme and "100%" not in readme and "Limitations" in readme
    assert "Zero-Escape" not in (ROOT / "src/zenith/cli/benchmark.py").read_text(encoding="utf-8")


def test_version_is_bumped():
    try:
        import tomllib
    except ModuleNotFoundError:
        import tomli as tomllib  # type: ignore[no-redef]

    import zenith

    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    v = data["project"]["version"]
    assert tuple(int(x) for x in v.split(".")) >= (0, 4, 0)
    assert zenith.__version__ == v


def _run(*args):
    from typer.testing import CliRunner
    from zenith.cli.main import app
    return CliRunner().invoke(app, list(args))


def test_benchmark_is_labelled_honestly_and_reports_evasions():
    out = _run("benchmark")
    assert out.exit_code == 0
    assert "Attack Regression Suite" in out.output and "Evasion Corpus" in out.output and "Zero-Escape" not in out.output


def test_bench_fp_reports_false_positive_rate():
    out = _run("bench-fp")
    assert out.exit_code == 0 and "false-positive rate" in out.output.lower()


def test_bench_latency_reports_percentiles_with_and_without_audit():
    out = _run("bench-latency", "--iterations", "200")
    text = out.output.lower()
    assert out.exit_code == 0 and all(k in text for k in ("p50", "p95", "p99", "audit on", "audit off"))

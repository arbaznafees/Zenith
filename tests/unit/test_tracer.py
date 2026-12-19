"""Unit tests for PolicyTracer (Learn Mode) and policy synthesis."""

import os
import tempfile

from zenith.policies.loader import PolicyLoader
from zenith.proxy.tracer import PolicyTracer


def test_tracer_records_and_synthesizes_rules():
    tracer = PolicyTracer(policy_id="test-synthesized-policy")

    # Record repeated tool calls
    tracer.record("execute_sql_query", {"query": "SELECT id, name FROM users;"})
    tracer.record("execute_sql_query", {"query": "SELECT count(*) FROM orders;"})

    tracer.record("transfer_funds", {"amount": 100, "currency": "USD"})
    tracer.record("transfer_funds", {"amount": 400, "currency": "USD"})

    tracer.record("send_email", {"to": "alice@company.com", "subject": "Hello"})
    tracer.record("send_email", {"to": "bob@company.com", "subject": "Welcome"})

    tracer.record("update_ticket_status", {"status": "open"})
    tracer.record("update_ticket_status", {"status": "closed"})
    tracer.record("update_ticket_status", {"status": "pending"})

    policy = tracer.generate_policy()

    assert policy.policy_id == "test-synthesized-policy"
    assert "execute_sql_query" in policy.tools
    assert "transfer_funds" in policy.tools
    assert "send_email" in policy.tools
    assert "update_ticket_status" in policy.tools

    # SQL tool must have safe single-SELECT rule
    sql_rules = policy.tools["execute_sql_query"].tier1.rules
    assert any("sql_is_single_select" in r.condition for r in sql_rules)

    # transfer_funds must infer numeric upper bound: 400 * 1.25 = 500
    payout_rules = policy.tools["transfer_funds"].tier1.rules
    amount_rule = next(r for r in payout_rules if "amount" in r.id)
    assert "args.amount <= 500" in amount_rule.condition

    # send_email must infer domain whitelist: ['company.com']
    email_rules = policy.tools["send_email"].tier1.rules
    domain_rule = next(r for r in email_rules if "domains" in r.id)
    assert "company.com" in domain_rule.condition and "email_domains_all_in" in domain_rule.condition

    # update_ticket_status must infer categorical enum values
    status_rules = policy.tools["update_ticket_status"].tier1.rules
    cat_rule = next(r for r in status_rules if "values" in r.id)
    assert "['closed', 'open', 'pending']" in cat_rule.condition


def test_tracer_write_yaml():
    with tempfile.NamedTemporaryFile(suffix=".yaml", delete=False) as tmp:
        yaml_out = tmp.name

    try:
        tracer = PolicyTracer(policy_id="file-test-policy")
        tracer.record("fetch_data", {"limit": 50})
        tracer.write_yaml(yaml_out)

        # Must parse cleanly back as ZenithPolicy
        loaded = PolicyLoader.load_from_file(yaml_out)
        assert loaded.policy_id == "file-test-policy"
        assert "fetch_data" in loaded.tools
    finally:
        if os.path.exists(yaml_out):
            os.remove(yaml_out)


def test_tracer_ignores_blocked_tainted_and_malicious_calls():
    from zenith.core.types import Decision

    tracer = PolicyTracer(policy_id="clean-learn")
    assert tracer.record("send_email", {"to": "evil@attacker.io"}, decision=Decision.BLOCK) is False
    assert tracer.record("send_email", {"to": "a@company.com"}, tainted=True) is False
    assert tracer.record("send_email", {"body": "AKIAIOSFODNN7EXAMPLE"}) is False
    assert tracer.record("send_email", {"to": "a@company.com"}) is True
    assert len(tracer.observed_calls["send_email"]) == 1

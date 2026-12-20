"""Property-based tests using Hypothesis for evaluator, shields, audit chain, and privacy."""

import json

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from zenith.core.audit import AuditLogger, verify_audit_log
from zenith.core.evaluator import SafeASTEvaluator
from zenith.core.exceptions import PolicyLoadError, UnsafeExpressionError
from zenith.core.export import render_audit_export
from zenith.core.shields import AutonomousThreatShield, normalize_text
from zenith.core.types import Decision, RiskLevel
from zenith.policies.loader import PolicyLoader
from zenith.policies.schema import ZenithPolicy
from zenith.privacy import InMemoryVault, PrivacyPolicy, Protector
from zenith.privacy.detectors import BuiltinRegexDetector


@given(st.text(max_size=120))
@settings(max_examples=50)
def test_property_evaluator_only_raises_unsafe_or_succeeds(expr):
    scope = {"args": {"x": 1, "s": "hello"}}
    try:
        SafeASTEvaluator.evaluate(expr, scope)
    except UnsafeExpressionError:
        pass


def test_evaluator_rejects_null_bytes() -> None:
    try:
        SafeASTEvaluator.evaluate("\x00", {"args": {}})
        raise AssertionError("Expected UnsafeExpressionError for null byte")
    except UnsafeExpressionError:
        pass


@given(st.sampled_from([
    "__import__('os').system('id')",
    "args.__class__.__mro__",
    "open('/etc/passwd').read()",
    "eval('1+1')",
    "exec('x=1')",
]))
def test_property_evaluator_always_blocks_forbidden_nodes(expr):
    try:
        SafeASTEvaluator.evaluate(expr, {"args": {}})
        raise AssertionError(f"Expected UnsafeExpressionError for {expr}")
    except UnsafeExpressionError:
        pass


@given(st.text(max_size=200))
@settings(max_examples=50)
def test_property_normalize_text_is_idempotent_and_shields_never_crash(text):
    once = normalize_text(text)
    twice = normalize_text(once)
    assert once == twice

    shield = AutonomousThreatShield()
    shield.inspect_arguments({"payload": text})


@given(st.lists(st.integers(min_value=10, max_value=6000), min_size=1, max_size=8))
@settings(max_examples=15, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_property_audit_chain_verifies_random_entry_sizes(tmp_path, sizes):
    log_path = tmp_path / "prop_audit.jsonl"
    if log_path.exists():
        log_path.unlink()
    head_path = tmp_path / "prop_audit.jsonl.head"
    if head_path.exists():
        head_path.unlink()

    logger = AuditLogger(log_path=str(log_path), checkpoint_every=3)
    for idx, sz in enumerate(sizes):
        logger.log(
            decision=Decision.ALLOW,
            tool_name="prop_tool",
            args={"data": "X" * sz},
            reason="ok",
            risk_level=RiskLevel.LOW,
            latency_us=1.0,
            rule_id=f"r{idx}",
        )
    logger.close()
    ok, count, err = verify_audit_log(log_path)
    assert ok and count == len(sizes), err


@given(
    user=st.from_regex(r"[a-z]{3,8}", fullmatch=True),
    domain=st.from_regex(r"[a-z]{3,8}\.com", fullmatch=True),
    prefix=st.from_regex(r"[A-Za-z ]{0,20}", fullmatch=True),
)
@settings(max_examples=25)
def test_property_privacy_protect_and_full_restore_roundtrip(user, domain, prefix):
    email = f"{user}@{domain}"
    text = f"{prefix} {email}".strip()
    pol = PrivacyPolicy.from_dict({"default_action": "tokenise", "entities": {"EMAIL": "tokenise"}})
    prot = Protector(pol, vault=InMemoryVault(), tenant="prop")
    res = prot.protect(text, purpose="roundtrip")
    assert res.decision == "ALLOW"
    assert email not in res.text
    restored = prot.restore(res.text, actor="tester", purpose="roundtrip", allow=["EMAIL"])
    assert restored == text


@given(
    user=st.from_regex(r"[a-z]{3,8}", fullmatch=True),
    domain=st.from_regex(r"[a-z]{3,8}\.com", fullmatch=True),
    wrong_tenant=st.from_regex(r"[a-z]{3,8}", fullmatch=True).filter(lambda t: t != "tenant_a"),
    wrong_purpose=st.from_regex(r"[a-z]{3,8}", fullmatch=True).filter(lambda p: p != "purpose_a"),
)
@settings(max_examples=25)
def test_property_privacy_wrong_tenant_or_purpose_never_restores(
    user, domain, wrong_tenant, wrong_purpose
):
    email = f"{user}@{domain}"
    pol = PrivacyPolicy.from_dict({"default_action": "tokenise", "entities": {"EMAIL": "tokenise"}})
    vault = InMemoryVault()
    prot_a = Protector(pol, vault=vault, tenant="tenant_a")
    res = prot_a.protect(f"contact {email}", purpose="purpose_a")
    assert res.decision == "ALLOW"
    assert email not in res.text

    # Wrong purpose on same tenant must never restore
    restored_wrong_purpose = prot_a.restore(
        res.text, actor="tester", purpose=wrong_purpose, allow=["EMAIL"]
    )
    assert email not in restored_wrong_purpose

    # Wrong tenant with same purpose must never restore
    prot_b = Protector(pol, vault=vault, tenant=wrong_tenant)
    restored_wrong_tenant = prot_b.restore(
        res.text, actor="tester", purpose="purpose_a", allow=["EMAIL"]
    )
    assert email not in restored_wrong_tenant


@given(st.text(max_size=200))
@settings(max_examples=50)
def test_property_policy_loader_only_returns_policy_or_raises_policy_load_error(raw_yaml):
    try:
        pol = PolicyLoader.load_from_yaml_string(raw_yaml)
        assert isinstance(pol, ZenithPolicy)
    except PolicyLoadError:
        pass


@given(st.text(max_size=300))
@settings(max_examples=50)
def test_property_detectors_never_raise_on_arbitrary_unicode(text):
    det = BuiltinRegexDetector()
    spans = det.detect(text)
    assert isinstance(spans, list)


@given(
    st.lists(
        st.fixed_dictionaries(
            {
                "timestamp": st.just("2026-01-01T00:00:00Z"),
                "event_id": st.text(min_size=1, max_size=24),
                "decision": st.sampled_from(["ALLOW", "BLOCK", "REQUIRE_APPROVAL"]),
                "tool_name": st.text(min_size=1, max_size=32),
                "rule_id": st.text(max_size=32),
                "reason": st.text(max_size=80),
                "args": st.dictionaries(st.text(min_size=1, max_size=12), st.text(max_size=40), max_size=3),
            }
        ),
        min_size=1,
        max_size=10,
    )
)
@settings(max_examples=25)
def test_property_audit_export_jsonl_roundtrips(entries):
    rendered = render_audit_export(entries, "jsonl", verified=True)
    lines = [line for line in rendered.splitlines() if line.strip()]
    assert len(lines) == len(entries)
    for src, line in zip(entries, lines):
        parsed = json.loads(line)
        for key, val in src.items():
            assert parsed[key] == val
        assert parsed["verified"] is True

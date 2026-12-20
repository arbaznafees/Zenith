"""Property-based tests using Hypothesis for evaluator, shields, audit chain, and privacy."""

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from zenith.core.audit import AuditLogger, verify_audit_log
from zenith.core.evaluator import SafeASTEvaluator
from zenith.core.exceptions import UnsafeExpressionError
from zenith.core.shields import AutonomousThreatShield, normalize_text
from zenith.core.types import Decision, RiskLevel
from zenith.privacy import InMemoryVault, PrivacyPolicy, Protector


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

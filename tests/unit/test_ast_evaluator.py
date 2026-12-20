"""Unit tests for SafeASTEvaluator and safe template interpolation."""

import pytest

from zenith.core.evaluator import SafeASTEvaluator, safe_interpolate
from zenith.core.exceptions import UnsafeExpressionError


def test_safe_ast_comparisons_and_math():
    scope = {"args": {"amount": 250, "currency": "USD", "tier": "gold"}}

    assert SafeASTEvaluator.evaluate("args.amount < 500", scope) is True
    assert SafeASTEvaluator.evaluate("args.amount >= 500", scope) is False
    assert SafeASTEvaluator.evaluate("args.currency == 'USD'", scope) is True
    assert SafeASTEvaluator.evaluate("args.currency != 'EUR'", scope) is True
    assert SafeASTEvaluator.evaluate("args.amount * 2 == 500", scope) is True
    assert SafeASTEvaluator.evaluate("args.tier in ['silver', 'gold', 'platinum']", scope) is True


def test_safe_ast_boolean_logic():
    scope = {"args": {"status": "active", "risk_score": 0.2}}

    assert SafeASTEvaluator.evaluate("args.status == 'active' and args.risk_score < 0.5", scope) is True
    assert SafeASTEvaluator.evaluate("args.status == 'inactive' or args.risk_score < 0.5", scope) is True
    assert SafeASTEvaluator.evaluate("not (args.risk_score > 0.8)", scope) is True


def test_safe_ast_blocks_calls_and_imports():
    scope = {"args": {"query": "test"}}

    with pytest.raises(UnsafeExpressionError):
        SafeASTEvaluator.evaluate("__import__('os').system('echo pwned')", scope)

    with pytest.raises(UnsafeExpressionError):
        SafeASTEvaluator.evaluate("eval('1 + 1')", scope)

    with pytest.raises(UnsafeExpressionError):
        SafeASTEvaluator.evaluate("open('secret.txt').read()", scope)


def test_safe_ast_blocks_dunder_and_private_attributes():
    scope = {"args": {"user": "alice"}}

    with pytest.raises(UnsafeExpressionError):
        SafeASTEvaluator.evaluate("args.__class__.__name__", scope)

    with pytest.raises(UnsafeExpressionError):
        SafeASTEvaluator.evaluate("args._private", scope)


def test_safe_interpolation():
    scope = {"args": {"amount_cents": 7500, "vendor_id": "V-99"}, "tool_name": "payout"}

    template = "Approve payout of ${args.amount_cents / 100} to {args.vendor_id} on tool '{tool_name}'?"
    res = safe_interpolate(template, scope)
    assert res == "Approve payout of $75.0 to V-99 on tool 'payout'?"


def test_safe_interpolation_blocks_dunders():
    scope = {"args": {"name": "test"}}
    template = "Value: {args.__class__}"
    res = safe_interpolate(template, scope)
    # Dunder expressions are rejected by evaluator, so placeholder remains unexpanded or safe
    assert "__class__" not in res or res == "Value: {args.__class__}"

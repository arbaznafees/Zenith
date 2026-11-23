"""Unit tests for Velocity and Cumulative Spend Circuit Breakers."""

import pytest
from zenith.core.rate_limit import VelocityCircuitBreaker
from zenith.policies.schema import RateLimitConfig


def test_velocity_frequency_limit():
    """Verify circuit breaker trips when invocation rate exceeds max_calls_per_minute."""
    breaker = VelocityCircuitBreaker()
    config = RateLimitConfig(max_calls_per_minute=3)

    # First 3 calls succeed
    assert breaker.check_and_record("query_api", None, config) is None
    assert breaker.check_and_record("query_api", None, config) is None
    assert breaker.check_and_record("query_api", None, config) is None

    # 4th call within same minute trips the circuit breaker
    err = breaker.check_and_record("query_api", None, config)
    assert err is not None
    assert "exceeded frequency limit of 3 calls/min" in err

    # Another tool has separate isolated quota
    assert breaker.check_and_record("other_tool", None, config) is None


def test_cumulative_financial_spend_limit():
    """Verify circuit breaker trips when cumulative spend exceeds hourly ceiling."""
    breaker = VelocityCircuitBreaker()
    config = RateLimitConfig(max_value_per_hour=500.0)

    # First spend: $200 (cumulative: $200 <= $500)
    assert breaker.check_and_record("wire_transfer", 200.0, config) is None

    # Second spend: $250 (cumulative: $450 <= $500)
    assert breaker.check_and_record("wire_transfer", 250.0, config) is None

    # Third spend: $100 (cumulative: $550 > $500 -> trips circuit breaker!)
    err = breaker.check_and_record("wire_transfer", 100.0, config)
    assert err is not None
    assert "cumulative spend ($550.00) exceeds hourly ceiling of $500.00" in err


def test_circuit_breaker_reset():
    """Verify circuit breaker resets properly."""
    breaker = VelocityCircuitBreaker()
    config = RateLimitConfig(max_calls_per_minute=1)

    assert breaker.check_and_record("test_tool", None, config) is None
    assert breaker.check_and_record("test_tool", None, config) is not None

    breaker.reset()
    assert breaker.check_and_record("test_tool", None, config) is None

"""Unit tests for @zenith_protect decorator (sync & async)."""

import pytest
from zenith.core.context import TaskContext
from zenith.core.exceptions import PolicyViolationError
from zenith.policies.loader import PolicyLoader
from zenith.proxy.tty_prompt import set_test_prompt_override
from zenith.sdk.decorators import zenith_protect

TEST_POLICY_YAML = """
version: "1.0"
policy_id: "decorator-test"
default_action: "BLOCK"

tools:
  sample_sql:
    mode: "deterministic"
    tier1:
      rules:
        - id: "block-drop"
          condition: "'drop' in args.query.lower()"
          action: "BLOCK"
          message: "DROP statement forbidden."
        - id: "allow-select"
          condition: "args.query.lower().startswith('select')"
          action: "ALLOW"

  critical_payout:
    mode: "deterministic"
    tier1:
      rules:
        - id: "require-approval"
          condition: "args.amount > 100"
          action: "REQUIRE_APPROVAL"
          approval:
            prompt: "Approve payment of ${args.amount}?"
            fallback: "BLOCK"
        - id: "allow-micro"
          condition: "args.amount <= 100"
          action: "ALLOW"
"""

policy = PolicyLoader.load_from_yaml_string(TEST_POLICY_YAML)


@zenith_protect(policy=policy, tool_name="sample_sql")
def execute_sql(query: str) -> str:
    return f"Executed: {query}"


@zenith_protect(policy=policy, tool_name="sample_sql")
async def execute_sql_async(query: str) -> str:
    return f"Async Executed: {query}"


@zenith_protect(policy=policy, tool_name="critical_payout")
def issue_payout(amount: float) -> str:
    return f"Paid: ${amount}"


def test_sync_decorator_allow_and_block():
    with TaskContext(task_id="t1", goal="Query customer records"):
        # ALLOW
        res = execute_sql(query="SELECT * FROM users")
        assert res == "Executed: SELECT * FROM users"

        # BLOCK
        with pytest.raises(PolicyViolationError) as exc_info:
            execute_sql(query="DROP TABLE users")
        assert "DROP statement forbidden" in str(exc_info.value)


def _run_coro(coro):
    try:
        coro.send(None)
    except StopIteration as e:
        return e.value


def test_async_decorator_allow_and_block():
    async def _run():
        with TaskContext(task_id="t2", goal="Async query"):
            coro_allow = execute_sql_async(query="SELECT count(*) FROM orders")
            res = _run_coro(coro_allow)
            assert res == "Async Executed: SELECT count(*) FROM orders"

            with pytest.raises(PolicyViolationError) as exc_info:
                coro_block = execute_sql_async(query="DROP DATABASE production")
                _run_coro(coro_block)
            assert "DROP statement forbidden" in str(exc_info.value)

    _run_coro(_run())


def test_decorator_require_approval_flow():
    with TaskContext(task_id="t3", goal="Issue payout"):
        # Small amount: ALLOW
        assert issue_payout(amount=50) == "Paid: $50"

        # Large amount: User Approves (override returns True)
        set_test_prompt_override(lambda msg: True)
        assert issue_payout(amount=500) == "Paid: $500"

        # Large amount: User Rejects (override returns False)
        set_test_prompt_override(lambda msg: False)
        with pytest.raises(PolicyViolationError) as exc_info:
            issue_payout(amount=500)
        assert "rejected by human operator" in str(exc_info.value)

        set_test_prompt_override(None)

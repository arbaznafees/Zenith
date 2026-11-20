"""Unit tests for LangChain / LangGraph tool middleware with schema preservation."""

import pytest
from pydantic import BaseModel, Field
from zenith.core.exceptions import PolicyViolationError
from zenith.policies.loader import PolicyLoader
from zenith.proxy.tty_prompt import set_test_prompt_override
from zenith.sdk.langchain import protect_langchain_tools

LANGCHAIN_TEST_POLICY = """
version: "1.0"
policy_id: "langchain-test-policy"
default_action: "BLOCK"

tools:
  database_query:
    mode: "deterministic"
    tier1:
      rules:
        - id: "block-drop"
          condition: "'drop' in args.query.lower()"
          action: "BLOCK"
          message: "DROP table is strictly forbidden."
        - id: "allow-select"
          condition: "args.query.lower().startswith('select')"
          action: "ALLOW"

  issue_refund:
    mode: "deterministic"
    tier1:
      rules:
        - id: "require-large-refund-approval"
          condition: "args.amount > 100"
          action: "REQUIRE_APPROVAL"
          approval:
            prompt: "Approve refund of ${args.amount}?"
            fallback: "BLOCK"
        - id: "allow-small-refund"
          condition: "args.amount <= 100"
          action: "ALLOW"
"""

policy = PolicyLoader.load_from_yaml_string(LANGCHAIN_TEST_POLICY)


# Mock LangChain BaseTool / StructuredTool implementing the standard LangChain interface
class QueryInputSchema(BaseModel):
    query: str = Field(description="SQL query string to execute")


class MockDatabaseTool:
    name: str = "database_query"
    description: str = "Executes read-only database queries."
    args_schema = QueryInputSchema
    return_direct: bool = False

    def invoke(self, input_data, config=None, **kwargs):
        query_val = input_data["query"] if isinstance(input_data, dict) else input_data.query
        return f"Query Result: {query_val}"

    async def ainvoke(self, input_data, config=None, **kwargs):
        return self.invoke(input_data, config=config, **kwargs)

    def run(self, tool_input, **kwargs):
        return self.invoke(tool_input, **kwargs)

    async def arun(self, tool_input, **kwargs):
        return await self.ainvoke(tool_input, **kwargs)


class MockRefundTool:
    name: str = "issue_refund"
    description: str = "Processes customer refunds."

    def invoke(self, input_data, config=None, **kwargs):
        amount = input_data["amount"] if isinstance(input_data, dict) else getattr(input_data, "amount")
        return f"Refunded: ${amount}"

    async def ainvoke(self, input_data, config=None, **kwargs):
        return self.invoke(input_data, config=config, **kwargs)


def test_langchain_wrapper_preserves_metadata_and_schema():
    raw_tool = MockDatabaseTool()
    wrapped_tools = protect_langchain_tools([raw_tool], policy=policy)
    assert len(wrapped_tools) == 1
    wrapped = wrapped_tools[0]

    assert wrapped.name == "database_query"
    assert wrapped.description == "Executes read-only database queries."
    assert wrapped.args_schema == QueryInputSchema
    assert wrapped.return_direct is False


def test_langchain_wrapper_sync_allow_and_block():
    raw_tool = MockDatabaseTool()
    wrapped_tools = protect_langchain_tools([raw_tool], policy=policy, return_error_to_agent=True)
    wrapped = wrapped_tools[0]

    # 1. ALLOW: legitimate query
    res = wrapped.invoke({"query": "SELECT * FROM products;"})
    assert res == "Query Result: SELECT * FROM products;"

    # 2. BLOCK (return_error_to_agent=True returns synthetic error message)
    blocked_res = wrapped.invoke({"query": "DROP TABLE products;"})
    assert "Zenith Security Violation" in blocked_res
    assert "DROP table is strictly forbidden" in blocked_res

    # 3. BLOCK with return_error_to_agent=False raises PolicyViolationError
    strict_tools = protect_langchain_tools([raw_tool], policy=policy, return_error_to_agent=False)
    with pytest.raises(PolicyViolationError) as exc_info:
        strict_tools[0].invoke({"query": "DROP TABLE customers;"})
    assert "DROP table is strictly forbidden" in str(exc_info.value)


def test_langchain_wrapper_approval_flow():
    raw_refund = MockRefundTool()
    wrapped = protect_langchain_tools([raw_refund], policy=policy)[0]

    # Small amount: ALLOW
    assert wrapped.invoke({"amount": 50}) == "Refunded: $50"

    # Large amount: User Approves
    set_test_prompt_override(lambda msg: True)
    assert wrapped.invoke({"amount": 500}) == "Refunded: $500"

    # Large amount: User Rejects
    set_test_prompt_override(lambda msg: False)
    rejected_res = wrapped.invoke({"amount": 500})
    assert "rejected by human operator" in rejected_res

    set_test_prompt_override(None)


def test_langchain_wrapper_async():
    def _run_coro(coro):
        try:
            coro.send(None)
        except StopIteration as e:
            return e.value

    raw_tool = MockDatabaseTool()
    wrapped = protect_langchain_tools([raw_tool], policy=policy)[0]

    res = _run_coro(wrapped.ainvoke({"query": "SELECT count(*) FROM sales;"}))
    assert res == "Query Result: SELECT count(*) FROM sales;"

    blocked = _run_coro(wrapped.ainvoke({"query": "DROP TABLE sales;"}))
    assert "Zenith Security Violation" in blocked

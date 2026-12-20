# Use Zenith with LangChain

Wrap existing LangChain tools (`BaseTool` / `StructuredTool` or plain functions) with `protect_langchain_tools`.

```python
from zenith import TaskContext, protect_langchain_tools
from zenith.policies.loader import PolicyLoader

policy = PolicyLoader.load_from_file("zenith.yaml")

def execute_sql_query(query: str) -> str:
    """Run a read-only SQL query."""
    return f"Result for: {query}"

protected_tools = protect_langchain_tools([execute_sql_query], policy=policy)

with TaskContext(task_id="lc-1", goal="Query catalog", allowed_tools=["execute_sql_query"]):
    print(protected_tools[0].invoke({"query": "SELECT id FROM products"}))
```

By default (`return_error_to_agent=True`), blocked calls return the Zenith violation message string to the agent so it can recover without crashing the loop. Set `return_error_to_agent=False` to raise `PolicyViolationError`.

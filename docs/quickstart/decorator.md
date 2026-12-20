# Quickstart: Python Decorator

Use `@zenith_protect` to enforce `zenith.yaml` rules on Python functions bound to a `TaskContext`.

```python
from zenith import TaskContext, zenith_protect

@zenith_protect(policy="zenith.yaml", tool_name="execute_sql_query")
def execute_sql_query(query: str) -> str:
    return f"Executed: {query}"

with TaskContext(task_id="T-101", goal="Read catalog", allowed_tools=["execute_sql_query"]):
    print(execute_sql_query(query="SELECT id, name FROM products"))
```

If an argument triggers a built-in shield (for example `DROP TABLE users;`) or violates a policy rule, `@zenith_protect` raises `PolicyViolationError` before the wrapped function executes.

See the runnable script in `examples/decorator_basic.py`.

"""Basic @zenith_protect decorator example.

Shows how to bind a Python function to a TaskContext and enforce zenith.yaml
rules and built-in threat shields at runtime.

Run from the repository root:
    python examples/decorator_basic.py
"""

from pathlib import Path

from zenith import PolicyViolationError, TaskContext, zenith_protect

POLICY_PATH = Path(__file__).resolve().parents[1] / "zenith.yaml"


@zenith_protect(policy=str(POLICY_PATH), tool_name="execute_sql_query")
def execute_sql_query(query: str) -> str:
    return f"Executed: {query}"


def main() -> None:
    with TaskContext(task_id="T-101", goal="Read catalog", allowed_tools=["execute_sql_query"]):
        print(execute_sql_query(query="SELECT id, name FROM products"))
        try:
            execute_sql_query(query="DROP TABLE users;")
        except PolicyViolationError as exc:
            print(f"Blocked as expected: {exc}")


if __name__ == "__main__":
    main()

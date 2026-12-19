"""LangChain / LangGraph Tool Middleware with zero schema degradation."""

from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union

from zenith.core.engine import PolicyEngine
from zenith.core.exceptions import PolicyViolationError
from zenith.core.types import Decision
from zenith.policies.loader import PolicyLoader
from zenith.policies.schema import ZenithPolicy
from zenith.proxy.tty_prompt import resolve_approval


def _extract_args_dict(tool_input: Any) -> Dict[str, Any]:
    """Normalize tool input (Pydantic model, dictionary, or primitive) to a dict."""
    if isinstance(tool_input, dict):
        return dict(tool_input)
    if hasattr(tool_input, "model_dump"):
        return dict(tool_input.model_dump())
    if hasattr(tool_input, "dict"):
        return dict(tool_input.dict())
    if isinstance(tool_input, (str, int, float, bool)):
        return {"input": tool_input}
    return {"raw_input": tool_input}


class ZenithLangChainToolWrapper:
    """Transparent proxy wrapping LangChain BaseTool / StructuredTool with runtime security."""

    def __init__(
        self,
        tool: Any,
        engine: PolicyEngine,
        return_error_to_agent: bool = True,
    ):
        self._tool = tool
        self._engine = engine
        self._return_error_to_agent = return_error_to_agent

    @property
    def name(self) -> str:
        return getattr(self._tool, "name", getattr(self._tool, "__name__", "unknown_tool"))

    @property
    def description(self) -> str:
        return getattr(self._tool, "description", getattr(self._tool, "__doc__", "") or "")

    @property
    def args_schema(self) -> Any:
        return getattr(self._tool, "args_schema", None)

    @property
    def return_direct(self) -> bool:
        return getattr(self._tool, "return_direct", False)

    def __getattr__(self, name: str) -> Any:
        # Transparently delegate all other attributes and methods to the underlying tool
        return getattr(self._tool, name)

    def _enforce(self, tool_input: Any) -> Optional[str]:
        args_dict = _extract_args_dict(tool_input)
        result = self._engine.evaluate(tool_name=self.name, args=args_dict)

        if result.decision == Decision.BLOCK:
            err_msg = f"Zenith Security Violation: Action '{self.name}' was BLOCKED. Reason: {result.reason}"
            if self._return_error_to_agent:
                return err_msg
            raise PolicyViolationError(err_msg, rule_id=result.rule_id, tool_name=self.name)

        if result.decision == Decision.REQUIRE_APPROVAL:
            prompt_msg = result.prompt_message or f"Approve tool '{self.name}' execution?"
            timeout_s = int(result.metadata.get("timeout_seconds", 60))
            fallback = Decision(result.metadata.get("fallback", Decision.BLOCK.value))
            approved, outcome, app_latency = resolve_approval(
                prompt_msg,
                timeout_seconds=timeout_s,
                fallback=fallback,
                tool_name=self.name,
                rule_id=result.rule_id,
                args=args_dict,
            )
            self._engine.finalize(
                result, approved=approved if outcome != "timed_out" else (True if approved else None)
            )
            self._engine.audit_logger.log_approval_outcome(
                tool_name=self.name,
                outcome=outcome,
                decision=Decision.ALLOW if approved else Decision.BLOCK,
                latency_us=app_latency,
                rule_id=result.rule_id,
                policy_id=self._engine.policy.policy_id,
                policy_sha256=self._engine.policy.policy_sha256,
            )
            if not approved:
                err_msg = f"Zenith Security Violation: Action '{self.name}' was rejected by human operator."
                if self._return_error_to_agent:
                    return err_msg
                raise PolicyViolationError(err_msg, rule_id=result.rule_id, tool_name=self.name)

        return None

    def invoke(self, input: Any, config: Any = None, **kwargs: Any) -> Any:
        """Synchronous LangChain invoke."""
        block_msg = self._enforce(input)
        if block_msg is not None:
            return block_msg

        if hasattr(self._tool, "invoke"):
            if config is not None:
                return self._tool.invoke(input, config=config, **kwargs)
            return self._tool.invoke(input, **kwargs)
        if hasattr(self._tool, "run"):
            return self._tool.run(input, **kwargs)
        if callable(self._tool):
            return self._tool(input, **kwargs)
        raise TypeError(f"Underlying tool {self._tool} is not callable.")

    async def ainvoke(self, input: Any, config: Any = None, **kwargs: Any) -> Any:
        """Asynchronous LangChain ainvoke."""
        block_msg = self._enforce(input)
        if block_msg is not None:
            return block_msg

        if hasattr(self._tool, "ainvoke"):
            if config is not None:
                return await self._tool.ainvoke(input, config=config, **kwargs)
            return await self._tool.ainvoke(input, **kwargs)
        if hasattr(self._tool, "arun"):
            return await self._tool.arun(input, **kwargs)
        if hasattr(self._tool, "invoke"):
            return self._tool.invoke(input, config=config, **kwargs)
        if callable(self._tool):
            return self._tool(input, **kwargs)
        raise TypeError(f"Underlying tool {self._tool} is not callable.")

    def run(self, *args: Any, **kwargs: Any) -> Any:
        """Compatibility for legacy LangChain run."""
        input_data = args[0] if args else kwargs
        return self.invoke(input_data)

    async def arun(self, *args: Any, **kwargs: Any) -> Any:
        """Compatibility for legacy LangChain arun."""
        input_data = args[0] if args else kwargs
        return await self.ainvoke(input_data)


def protect_langchain_tools(
    tools: Sequence[Any],
    policy: Union[str, Path, ZenithPolicy] = "zenith.yaml",
    return_error_to_agent: bool = True,
) -> List[ZenithLangChainToolWrapper]:
    """Wrap a list of LangChain tools with Zenith runtime security policies.

    Args:
        tools: Sequence of LangChain BaseTool, StructuredTool, or callable tools.
        policy: Path to zenith.yaml or loaded ZenithPolicy instance.
        return_error_to_agent: If True, blocked calls return error strings to the agent loop
                               instead of raising exceptions, allowing recovery.
    """
    if isinstance(policy, ZenithPolicy):
        loaded_policy = policy
    else:
        loaded_policy = PolicyLoader.load_from_file(policy)

    engine = PolicyEngine(loaded_policy)
    return [
        ZenithLangChainToolWrapper(tool, engine=engine, return_error_to_agent=return_error_to_agent)
        for tool in tools
    ]

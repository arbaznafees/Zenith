"""@zenith_protect decorator for synchronous and asynchronous tool functions."""

import asyncio
import functools
import inspect
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Union

from zenith.core.engine import PolicyEngine
from zenith.core.exceptions import PolicyViolationError
from zenith.core.taint import mark_session_tainted
from zenith.core.types import Decision
from zenith.policies.loader import PolicyLoader
from zenith.policies.schema import ZenithPolicy
from zenith.proxy.tty_prompt import resolve_approval


def zenith_protect(
    policy: Union[str, Path, ZenithPolicy] = "zenith.yaml",
    tool_name: Optional[str] = None,
    require_context: bool = False,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator to intercept tool calls and enforce Zenith security policies.

    Args:
        policy: File path to zenith.yaml or preloaded ZenithPolicy instance.
        tool_name: Override tool name (defaults to decorated function name).
        require_context: If True, reject invocation if no active TaskContext is set.
    """
    if isinstance(policy, ZenithPolicy):
        loaded_policy = policy
    else:
        loaded_policy = PolicyLoader.load_from_file(policy)

    engine = PolicyEngine(loaded_policy)

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        target_name = tool_name or fn.__name__
        sig = inspect.signature(fn)

        def _bind_args(*args: Any, **kwargs: Any) -> Dict[str, Any]:
            bound = sig.bind(*args, **kwargs)
            bound.apply_defaults()
            return dict(bound.arguments)

        def _enforce(call_args: Dict[str, Any]) -> None:
            res = engine.evaluate(
                tool_name=target_name,
                args=call_args,
                require_context=require_context,
            )

            if res.decision == Decision.BLOCK:
                raise PolicyViolationError(
                    f"Zenith Security Violation: Action '{target_name}' was BLOCKED. Reason: {res.reason}",
                    rule_id=res.rule_id,
                    tool_name=target_name,
                )

            if res.decision == Decision.REQUIRE_APPROVAL:
                prompt_msg = res.prompt_message or f"Approve execution of tool '{target_name}'?"
                timeout_s = int(res.metadata.get("timeout_seconds", 60))
                fallback = Decision(res.metadata.get("fallback", Decision.BLOCK.value))
                approver = None
                if getattr(engine.policy, "approval", None) is not None and engine.policy.approval is not None:
                    if engine.policy.approval.mode == "queue":
                        from zenith.proxy.approval_queue import QueueApprover

                        approver = QueueApprover(
                            directory=engine.policy.approval.directory,
                            timeout_seconds=engine.policy.approval.timeout_seconds,
                            notify_webhook=engine.policy.approval.notify_webhook,
                        )
                        timeout_s = engine.policy.approval.timeout_seconds
                approved, outcome, app_latency = resolve_approval(
                    prompt_msg,
                    timeout_seconds=timeout_s,
                    fallback=fallback,
                    tool_name=target_name,
                    rule_id=res.rule_id,
                    args=call_args,
                    approver=approver,
                )
                engine.finalize(res, approved=approved if outcome != "timed_out" else (True if approved else None))
                engine.audit_logger.log_approval_outcome(
                    tool_name=target_name,
                    outcome=outcome,
                    decision=Decision.ALLOW if approved else Decision.BLOCK,
                    latency_us=app_latency,
                    rule_id=res.rule_id,
                    policy_id=engine.policy.policy_id,
                    policy_sha256=engine.policy.policy_sha256,
                )
                if not approved:
                    raise PolicyViolationError(
                        f"Zenith Security Violation: Action '{target_name}' rejected by human operator.",
                        rule_id=res.rule_id,
                        tool_name=target_name,
                    )

        if asyncio.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                call_args = _bind_args(*args, **kwargs)
                _enforce(call_args)
                result = await fn(*args, **kwargs)
                taint = engine.taint_detector.scan_output(result)
                if taint:
                    mark_session_tainted(f"Indirect prompt injection ({taint.pattern_name}): [MASKED]")
                return result

            return async_wrapper
        else:
            @functools.wraps(fn)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                call_args = _bind_args(*args, **kwargs)
                _enforce(call_args)
                result = fn(*args, **kwargs)
                taint = engine.taint_detector.scan_output(result)
                if taint:
                    mark_session_tainted(f"Indirect prompt injection ({taint.pattern_name}): [MASKED]")
                return result

            return sync_wrapper

    return decorator

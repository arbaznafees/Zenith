"""HMAC-signed, tamper-proof TaskContext with ContextVar propagation."""

import hashlib
import hmac
import os
import secrets
import time
import uuid
from contextvars import ContextVar, Token
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Optional, Tuple

from zenith.core.exceptions import ContextMissingError, ContextTamperedError

# Ephemeral secret for signing task contexts in this process
_PROCESS_SECRET: bytes = os.environ.get("ZENITH_CONTEXT_SECRET", secrets.token_hex(32)).encode("utf-8")


def get_process_secret() -> bytes:
    """Return current process ephemeral secret (internal use)."""
    return _PROCESS_SECRET


def set_process_secret(secret: bytes) -> None:
    """Set process secret (for deterministic testing)."""
    global _PROCESS_SECRET
    _PROCESS_SECRET = secret


@dataclass(frozen=True)
class SignedTaskContext:
    """Immutable, cryptographically sealed task execution context."""
    task_id: str
    goal: str
    agent_id: str
    user_id: Optional[str]
    nonce: str
    timestamp: float
    signature: str
    allowed_tools: Optional[Tuple[str, ...]] = None
    max_calls: Optional[int] = None

    @classmethod
    def create(
        cls,
        task_id: str,
        goal: str,
        agent_id: str = "default",
        user_id: Optional[str] = None,
        secret: Optional[bytes] = None,
        allowed_tools: Optional[Iterable[str]] = None,
        max_calls: Optional[int] = None,
    ) -> "SignedTaskContext":
        """Create a new signed task context with a fresh cryptographic signature."""
        active_secret = secret or _PROCESS_SECRET
        nonce = uuid.uuid4().hex
        ts = time.time()
        tools_tuple = tuple(allowed_tools) if allowed_tools is not None else None
        canonical = cls._canonical_bytes(
            task_id, goal, agent_id, user_id, nonce, ts, tools_tuple, max_calls
        )
        sig = hmac.new(active_secret, canonical, hashlib.sha256).hexdigest()
        return cls(
            task_id=task_id,
            goal=goal,
            agent_id=agent_id,
            user_id=user_id,
            nonce=nonce,
            timestamp=ts,
            signature=sig,
            allowed_tools=tools_tuple,
            max_calls=max_calls,
        )

    @staticmethod
    def _canonical_bytes(
        task_id: str,
        goal: str,
        agent_id: str,
        user_id: Optional[str],
        nonce: str,
        timestamp: float,
        allowed_tools: Optional[Tuple[str, ...]] = None,
        max_calls: Optional[int] = None,
    ) -> bytes:
        tools_str = "<none>" if allowed_tools is None else ",".join(allowed_tools)
        calls_str = "<none>" if max_calls is None else str(max_calls)
        return (
            f"{task_id}\0{goal}\0{agent_id}\0{user_id or ''}\0{nonce}\0"
            f"{timestamp:.6f}\0{tools_str}\0{calls_str}"
        ).encode("utf-8")

    def verify(self, secret: Optional[bytes] = None) -> bool:
        """Verify HMAC-SHA256 signature against the canonical fields."""
        active_secret = secret or _PROCESS_SECRET
        expected_bytes = self._canonical_bytes(
            self.task_id,
            self.goal,
            self.agent_id,
            self.user_id,
            self.nonce,
            self.timestamp,
            self.allowed_tools,
            self.max_calls,
        )
        expected_sig = hmac.new(active_secret, expected_bytes, hashlib.sha256).hexdigest()
        return hmac.compare_digest(self.signature, expected_sig)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to safe dictionary for policy evaluation."""
        return {
            "task_id": self.task_id,
            "goal": self.goal,
            "agent_id": self.agent_id,
            "user_id": self.user_id,
            "timestamp": self.timestamp,
            "allowed_tools": list(self.allowed_tools) if self.allowed_tools is not None else None,
            "max_calls": self.max_calls,
        }


# ContextVar holding the active task context for the current async task or thread
_ACTIVE_CONTEXT: ContextVar[Optional[SignedTaskContext]] = ContextVar(
    "zenith_active_task_context", default=None
)


def get_current_context(require_context: bool = True) -> Optional[SignedTaskContext]:
    """Retrieve and verify active TaskContext.

    Raises:
        ContextMissingError: If require_context is True and no context is active.
        ContextTamperedError: If active context fails HMAC signature verification.
    """
    ctx = _ACTIVE_CONTEXT.get()
    if ctx is None:
        if require_context:
            raise ContextMissingError(
                "Execution rejected: No active TaskContext found. "
                "Wrap your agent execution in 'with TaskContext(...):'."
            )
        return None

    if not ctx.verify():
        raise ContextTamperedError(
            f"Security Violation: TaskContext for task '{ctx.task_id}' failed cryptographic integrity check. "
            "Context tampering detected."
        )
    return ctx


class TaskContext:
    """Context manager for establishing trusted task boundaries across sync & async code."""

    def __init__(
        self,
        task_id: str,
        goal: str,
        agent_id: str = "default",
        user_id: Optional[str] = None,
        allowed_tools: Optional[Iterable[str]] = None,
        max_calls: Optional[int] = None,
    ):
        self.signed_context = SignedTaskContext.create(
            task_id=task_id,
            goal=goal,
            agent_id=agent_id,
            user_id=user_id,
            allowed_tools=allowed_tools,
            max_calls=max_calls,
        )
        self._token: Optional[Token[Optional[SignedTaskContext]]] = None

    def __enter__(self) -> SignedTaskContext:
        self._token = _ACTIVE_CONTEXT.set(self.signed_context)
        return self.signed_context

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        if self._token is not None:
            _ACTIVE_CONTEXT.reset(self._token)
            self._token = None

    async def __aenter__(self) -> SignedTaskContext:
        return self.__enter__()

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.__exit__(exc_type, exc_val, exc_tb)

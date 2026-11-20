"""Zenith: Developer-first runtime security & task-bound authorization for AI agents."""

from zenith.core.types import Decision, RiskLevel
from zenith.core.exceptions import (
    ZenithSecurityError,
    PolicyViolationError,
    ContextTamperedError,
    ContextMissingError,
    PolicyLoadError,
)
from zenith.core.context import TaskContext, get_current_context
from zenith.core.audit import AuditLogger
from zenith.proxy.tracer import PolicyTracer
from zenith.sdk.decorators import zenith_protect
from zenith.sdk.langchain import protect_langchain_tools
from zenith.policies.loader import PolicyLoader
from zenith.policies.schema import ZenithPolicy

__version__ = "0.1.0"
__all__ = [
    "Decision",
    "RiskLevel",
    "ZenithSecurityError",
    "PolicyViolationError",
    "ContextTamperedError",
    "ContextMissingError",
    "PolicyLoadError",
    "TaskContext",
    "get_current_context",
    "AuditLogger",
    "PolicyTracer",
    "zenith_protect",
    "protect_langchain_tools",
    "PolicyLoader",
    "ZenithPolicy",
]

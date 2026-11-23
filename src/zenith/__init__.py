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

from zenith.core.shields import AutonomousThreatShield
from zenith.core.taint import TaintDetector, is_session_tainted, mark_session_tainted, clear_session_taint

__version__ = "0.2.0"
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
    "AutonomousThreatShield",
    "TaintDetector",
    "is_session_tainted",
    "mark_session_tainted",
    "clear_session_taint",
    "zenith_protect",
    "protect_langchain_tools",
    "PolicyLoader",
    "ZenithPolicy",
]

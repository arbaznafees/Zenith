"""Zenith: Developer-first runtime security & task-bound authorization for AI agents."""

from zenith.core.audit import AuditLogger, verify_audit_log
from zenith.core.context import TaskContext, get_current_context
from zenith.core.exceptions import (
    ContextMissingError,
    ContextTamperedError,
    PolicyLoadError,
    PolicyTamperedError,
    PolicyViolationError,
    ZenithSecurityError,
)
from zenith.core.rate_limit import VelocityCircuitBreaker
from zenith.core.shields import AutonomousThreatShield
from zenith.core.taint import TaintDetector, clear_session_taint, is_session_tainted, mark_session_tainted
from zenith.core.types import Decision, RiskLevel
from zenith.policies.loader import PolicyLoader, sign_policy, verify_policy_signature
from zenith.policies.schema import RateLimitConfig, ZenithPolicy
from zenith.proxy.tracer import PolicyTracer
from zenith.sdk.decorators import zenith_protect
from zenith.sdk.langchain import protect_langchain_tools

__version__ = "0.10.0"
__all__ = [
    "Decision",
    "RiskLevel",
    "ZenithSecurityError",
    "PolicyViolationError",
    "ContextTamperedError",
    "ContextMissingError",
    "PolicyLoadError",
    "PolicyTamperedError",
    "TaskContext",
    "get_current_context",
    "AuditLogger",
    "verify_audit_log",
    "VelocityCircuitBreaker",
    "PolicyTracer",
    "AutonomousThreatShield",
    "TaintDetector",
    "is_session_tainted",
    "mark_session_tainted",
    "clear_session_taint",
    "zenith_protect",
    "protect_langchain_tools",
    "PolicyLoader",
    "sign_policy",
    "verify_policy_signature",
    "ZenithPolicy",
    "RateLimitConfig",
]

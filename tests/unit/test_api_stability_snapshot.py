"""API stability snapshot tests for zenith.__all__, CLI commands, and ZenithPolicy fields.

Fails if any public Python export, CLI command, or top-level policy field is
removed or renamed without deliberately updating the snapshot and CHANGELOG.
"""

import zenith
from zenith.cli.main import app
from zenith.policies.schema import ZenithPolicy

EXPECTED_PYTHON_EXPORTS = [
    "AuditLogger",
    "AutonomousThreatShield",
    "ContextMissingError",
    "ContextTamperedError",
    "Decision",
    "PolicyLoadError",
    "PolicyLoader",
    "PolicyTamperedError",
    "PolicyTracer",
    "PolicyViolationError",
    "RateLimitConfig",
    "RiskLevel",
    "TaintDetector",
    "TaskContext",
    "VelocityCircuitBreaker",
    "ZenithPolicy",
    "ZenithSecurityError",
    "clear_session_taint",
    "get_current_context",
    "is_session_tainted",
    "mark_session_tainted",
    "protect_langchain_tools",
    "sign_policy",
    "verify_audit_log",
    "verify_policy_signature",
    "zenith_protect",
]

EXPECTED_CLI_COMMANDS = [
    "approvals",
    "audit-export",
    "audit-verify",
    "bench-fp",
    "bench-gateway",
    "bench-latency",
    "benchmark",
    "canary",
    "demo",
    "demo-privacy",
    "doctor",
    "explain",
    "gateway",
    "init",
    "keygen",
    "monitor-report",
    "protect",
    "report",
    "sign",
    "test",
    "trace",
    "verify",
]

EXPECTED_POLICY_FIELDS = [
    "airgapped",
    "approval",
    "audit_log",
    "audit_max_bytes",
    "audit_max_segments",
    "builtin_shields",
    "default_action",
    "max_inspect_bytes",
    "mcp",
    "mode",
    "policy_id",
    "require_signed_policy",
    "resolve_dns",
    "strict_taint_block",
    "tools",
    "version",
]


def test_python_all_snapshot() -> None:
    actual = sorted(zenith.__all__)
    missing = sorted(set(EXPECTED_PYTHON_EXPORTS) - set(actual))
    assert not missing, f"Removed/renamed exports in zenith.__all__: {missing}"
    assert actual == EXPECTED_PYTHON_EXPORTS


def test_cli_commands_snapshot() -> None:
    actual = sorted(
        [c.name or c.callback.__name__ for c in app.registered_commands if c.callback is not None]
        + [g.name for g in app.registered_groups if g.name]
    )
    missing = sorted(set(EXPECTED_CLI_COMMANDS) - set(actual))
    assert not missing, f"Removed/renamed CLI commands: {missing}"
    assert actual == EXPECTED_CLI_COMMANDS


def test_policy_schema_top_level_fields_snapshot() -> None:
    actual = sorted(ZenithPolicy.model_fields.keys())
    missing = sorted(set(EXPECTED_POLICY_FIELDS) - set(actual))
    assert not missing, f"Removed/renamed ZenithPolicy fields: {missing}"
    assert actual == EXPECTED_POLICY_FIELDS

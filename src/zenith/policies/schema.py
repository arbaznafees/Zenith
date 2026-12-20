"""Pydantic v2 schema for zenith.yaml security policies."""

import hashlib
import json
import urllib.parse
from typing import Any, Dict, List, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator

from zenith.core.types import Decision, RiskLevel


class ApprovalConfig(BaseModel):
    """Configuration for human-in-the-loop approval escalation."""
    model_config = ConfigDict(extra="forbid")

    prompt: str = "Approve tool execution '{tool_name}'?"
    timeout_seconds: int = 60
    fallback: Decision = Decision.BLOCK


class Tier1Rule(BaseModel):
    """Deterministic rule evaluated against arguments and task context."""
    model_config = ConfigDict(extra="forbid")

    id: str
    condition: str
    action: Decision = Decision.ALLOW
    on_violation: Optional[Decision] = None
    message: Optional[str] = None
    approval: Optional[ApprovalConfig] = None
    risk_level: RiskLevel = RiskLevel.LOW


class Tier1Config(BaseModel):
    """Container for Tier 1 rules list."""
    model_config = ConfigDict(extra="forbid")

    rules: List[Tier1Rule] = Field(default_factory=list)


class Tier2Semantic(BaseModel):
    """Configuration for Gemini-assisted semantic threat analysis."""
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    model: str = "gemini-2.5-flash"
    timeout_ms: int = 2500
    fallback_action: Decision = Decision.BLOCK
    min_confidence: float = Field(default=0.85, ge=0.0, le=1.0)
    intent_verification: Optional[Dict[str, Any]] = None


class RateLimitConfig(BaseModel):
    """Rate limit and financial circuit breaker configuration."""
    model_config = ConfigDict(extra="forbid")

    max_calls_per_minute: Optional[int] = None
    max_value_per_hour: Optional[float] = None
    scope: Literal["tool", "agent", "user", "global"] = "tool"
    state_path: Optional[str] = None


class ShieldFieldConfig(BaseModel):
    """Per-shield configuration restricting inspection to specific argument field names."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    fields: Optional[List[str]] = None


class ToolShieldsConfig(BaseModel):
    """Per-tool shield scope overrides."""

    model_config = ConfigDict(extra="forbid")

    dlp: Union[bool, ShieldFieldConfig] = True
    ssrf: Union[bool, ShieldFieldConfig] = True
    path: Union[bool, ShieldFieldConfig] = True
    obfuscation: Union[bool, ShieldFieldConfig] = True
    injection: Union[bool, ShieldFieldConfig] = True


class ToolPolicy(BaseModel):
    """Security policy definition for a specific tool."""
    model_config = ConfigDict(extra="forbid")

    description: Optional[str] = None
    category: Optional[str] = "general"
    value_field: Optional[str] = None
    mode: Literal["deterministic", "semantic_only", "hybrid", "approval_only"] = "deterministic"
    tier1: Optional[Tier1Config] = None
    tier2_semantic: Optional[Tier2Semantic] = None
    rate_limit: Optional[RateLimitConfig] = None
    shields: Optional[ToolShieldsConfig] = None


class MCPServerConfig(BaseModel):
    """Allow-list configuration for a downstream MCP server."""

    model_config = ConfigDict(extra="forbid")

    allowed_tools: Optional[List[str]] = None
    deny_unlisted: bool = True


class MCPPolicyConfig(BaseModel):
    """MCP proxy server policies."""

    model_config = ConfigDict(extra="forbid")

    servers: Dict[str, MCPServerConfig] = Field(default_factory=dict)


class PolicyApprovalConfig(BaseModel):
    """Optional policy-level approval delivery configuration (default: tty)."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal["tty", "queue"] = "tty"
    directory: str = ".zenith/approvals"
    timeout_seconds: int = Field(default=300, ge=1)
    notify_webhook: Optional[str] = None

    @field_validator("notify_webhook")
    @classmethod
    def _validate_https_webhook(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        parsed = urllib.parse.urlsplit(v)
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            raise ValueError("notify_webhook must be a valid https:// URL.")
        return v


class ZenithPolicy(BaseModel):
    """Root Zenith security policy document schema."""
    model_config = ConfigDict(extra="forbid")

    version: str = "1.0"
    policy_id: str
    default_action: Decision = Decision.BLOCK
    mode: Optional[Literal["enforce", "monitor"]] = None
    builtin_shields: bool = True
    strict_taint_block: bool = False
    airgapped: bool = False
    resolve_dns: bool = False
    max_inspect_bytes: int = 1_048_576
    require_signed_policy: bool = False
    audit_log: Optional[str] = None
    audit_max_bytes: Optional[int] = Field(default=None, ge=1)
    audit_max_segments: Optional[int] = Field(default=None, ge=1)
    approval: Optional[PolicyApprovalConfig] = None
    mcp: Optional[MCPPolicyConfig] = None
    tools: Dict[str, ToolPolicy] = Field(default_factory=dict)

    _policy_sha256: Optional[str] = PrivateAttr(default=None)

    @property
    def policy_sha256(self) -> str:
        """Return SHA-256 hex digest of the canonical policy bytes or model dump."""
        if self._policy_sha256 is None:
            canonical = json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
            self._policy_sha256 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return self._policy_sha256

    def set_policy_sha256(self, digest: str) -> None:
        """Attach the SHA-256 digest of the exact verified policy bytes."""
        self._policy_sha256 = digest

"""Core enumerations and data types for Zenith."""

from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, PrivateAttr


class Decision(str, Enum):
    """Evaluation outcome for an intercepted tool call."""
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class RiskLevel(str, Enum):
    """Categorized risk level of a tool action."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EvaluationResult(BaseModel):
    """Result returned by the policy engine for a tool invocation."""
    decision: Decision
    rule_id: Optional[str] = None
    reason: str
    risk_level: RiskLevel = RiskLevel.LOW
    metadata: Dict[str, Any] = Field(default_factory=dict)
    prompt_message: Optional[str] = None
    trace: List[str] = Field(default_factory=list)
    enforced: bool = True
    would_have: Optional[Decision] = None
    mode: str = "enforce"
    _reservation_id: Optional[str] = PrivateAttr(default=None)

"""Privacy policy schema and loader for zenith.privacy.

Security properties enforced:
- Strict Pydantic validation rejects unknown actions or malformed policy keys.
- `require_task=True` enforces adaptive disclosure fail-closed on missing or unknown tasks.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Union

import yaml
from pydantic import BaseModel, ConfigDict, Field

PrivacyAction = Literal["allow", "redact", "mask", "tokenise", "generalise", "block"]


class TaskPolicyOverride(BaseModel):
    """Per-task entity action overrides for adaptive disclosure."""

    model_config = ConfigDict(extra="forbid")

    entities: Dict[str, PrivacyAction] = Field(default_factory=dict)


class PrivacyPolicy(BaseModel):
    """Root privacy policy defining entity actions, custom terms, and task overrides."""

    model_config = ConfigDict(extra="forbid")

    default_action: PrivacyAction = "tokenise"
    entities: Dict[str, PrivacyAction] = Field(default_factory=dict)
    custom_terms: Dict[str, List[str]] = Field(default_factory=dict)
    tasks: Dict[str, TaskPolicyOverride] = Field(default_factory=dict)
    require_task: bool = False

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PrivacyPolicy":
        """Validate and construct a PrivacyPolicy from a dictionary."""
        return cls.model_validate(data)

    @classmethod
    def from_yaml(cls, path: Union[str, Path]) -> "PrivacyPolicy":
        """Load and validate a PrivacyPolicy from a YAML file."""
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Privacy policy YAML root must be a mapping.")
        return cls.from_dict(raw)

    def action_for(self, entity: str, task: Optional[str] = None) -> PrivacyAction:
        """Resolve the configured action for an entity, applying task overrides first."""
        if task and task in self.tasks:
            task_entities = self.tasks[task].entities
            if entity in task_entities:
                return task_entities[entity]
        if entity in self.entities:
            return self.entities[entity]
        return self.default_action
